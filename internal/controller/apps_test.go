// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

const labAppID = "0b5f3c1e-6a2d-4f0e-9c1b-2d3e4f5a6b7c"

func newAppsLab(t *testing.T) *joinLab {
	t.Helper()
	l := newTransferLab(t)
	l.master.inv.Managed.Apps = &protocol.AppsReport{Generation: 4, Orchestration: true, Managers: 1,
		Hosts:        []protocol.AppsHostStatus{{HostID: l.master.id, Enabled: true, Node: protocol.AppNodeReady}},
		Applications: []protocol.AppStatus{{State: protocol.AppStateRunning, Running: 1, Wanted: 1, Application: protocol.Application{ID: labAppID, Desired: protocol.AppRunning, Revision: 2, Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: "services: {}", Settings: protocol.AppSettings{Name: "Feeds", Copies: 1, Answers: map[string]string{"ADMIN_PASSWORD": ""}}}}}}
	l.send(&l.master, nil)
	return l
}

func (l *joinLab) appsPath(suffix string) string {
	return "/api/v1/clusters/" + l.master.cluster + "/apps" + suffix
}

func (l *joinLab) staleMaster() {
	l.a.c.mu.Lock()
	delete(l.a.c.seen, l.master.id)
	l.a.c.mu.Unlock()
}

// ask runs one request while the master answers the brokered apps request from its reports.
func (l *joinLab) ask(method, path string, body any, answer func(protocol.ClusterRequest) protocol.ClusterResult) *httptest.ResponseRecorder {
	l.t.Helper()
	return l.broker(l.a, &l.master, method, path, body, answer)
}

func (l *joinLab) askAs(client *testClient, method, path string, body any, answer func(protocol.ClusterRequest) protocol.ClusterResult) *httptest.ResponseRecorder {
	l.t.Helper()
	return l.broker(client, &l.master, method, path, body, answer)
}

func appsAnswer(request protocol.ClusterRequest, answer protocol.AppsAnswer) protocol.ClusterResult {
	return protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "succeeded", ObservedAt: time.Now().UTC(), Apps: &answer}
}

func TestAppsViewShowsTheMastersReport(t *testing.T) {
	l := newTransferLab(t)
	var view clusterAppsView
	read(t, l.a.call("GET", l.appsPath(""), nil, nil, 200), &view)
	if view.Detail != "The cluster master has not reported its applications yet." || view.Stale || view.Hosts == nil || view.Applications == nil {
		t.Fatalf("unreported view = %+v", view)
	}

	l = newAppsLab(t)
	view = clusterAppsView{}
	read(t, l.a.call("GET", l.appsPath(""), nil, nil, 200), &view)
	if view.Stale || view.Connection != "fresh" || view.ObservedAt == "" || !reflect.DeepEqual(view.AppsReport, *l.master.inv.Managed.Apps) {
		t.Fatalf("view = %+v", view)
	}
	if view.Applications[0].Application.Settings.Answers["ADMIN_PASSWORD"] != "" {
		t.Fatal("a password answer appeared that Core had redacted")
	}
	// Just after Core restarts, the master reports, but does not know yet where anything runs.
	observed := l.master.inv.Managed.Apps
	restarted := *observed
	restarted.Unobserved, restarted.Orchestration = true, false
	l.master.inv.Managed.Apps = &restarted
	l.send(&l.master, nil)
	view = clusterAppsView{}
	read(t, l.a.call("GET", l.appsPath(""), nil, nil, 200), &view)
	if view.Stale || !view.Unobserved || view.Connection != "fresh" || len(view.Applications) != 1 {
		t.Fatalf("unobserved view = %+v", view)
	}
	l.master.inv.Managed.Apps = observed
	l.send(&l.master, nil)
	view = clusterAppsView{}
	read(t, l.a.call("GET", l.appsPath(""), nil, nil, 200), &view)
	if view.Stale || view.Unobserved {
		t.Fatalf("observed view = %+v", view)
	}
	l.staleMaster()
	view = clusterAppsView{}
	read(t, l.a.call("GET", l.appsPath(""), nil, nil, 200), &view)
	if !view.Stale || view.Connection == "fresh" || len(view.Applications) != 1 {
		t.Fatalf("stale view = %+v", view)
	}
	// A member's report is not the cluster's.
	l.member.inv.Managed.Apps = &protocol.AppsReport{Generation: 99}
	l.send(&l.member, nil)
	read(t, l.a.call("GET", l.appsPath(""), nil, nil, 200), &view)
	if view.Generation != 4 {
		t.Fatalf("member report shown: %+v", view)
	}
	l.a.call("GET", "/api/v1/clusters/missing/apps", nil, nil, 404)
	(&testClient{t: t, c: l.a.c}).call("GET", l.appsPath(""), nil, nil, 401)
}

func TestAppsCommandsRelayToTheMaster(t *testing.T) {
	l := newAppsLab(t)
	settings := map[string]any{"name": "Reader", "copies": 1, "answers": map[string]string{"ADMIN_PASSWORD": "s3cret"},
		"networks": []map[string]any{{"network_id": "lan", "service": "web", "mode": "static", "address": "192.0.2.50/24", "no_gateway": true}}}
	cases := []struct {
		method, path, kind, audit string
		body, invalid             map[string]any
		check                     func(*protocol.AppsCommand) bool
	}{
		{"PUT", l.appsPath("/hosts/" + l.member.id), protocol.AppsHostKind, l.member.id,
			map[string]any{"enabled": false, "expected_generation": 4}, nil,
			func(c *protocol.AppsCommand) bool {
				return c.HostID == l.member.id && !c.Enabled && c.ExpectedGeneration == 4
			}},
		{"POST", l.appsPath(""), protocol.AppInstallKind, l.master.cluster,
			map[string]any{"source": map[string]any{"kind": "custom"}, "compose": "services:\n  web:\n    image: nginx:1\n", "logo": []byte("<svg/>"), "logo_type": "image/svg+xml", "settings": settings},
			map[string]any{"source": map[string]any{"kind": "custom"}, "settings": settings},
			func(c *protocol.AppsCommand) bool {
				return c.Source.Kind == "custom" && strings.Contains(c.Compose, "nginx") && string(c.Logo) == "<svg/>" && c.Settings != nil && c.Settings.Name == "Reader" &&
					len(c.Settings.Networks) == 1 && c.Settings.Networks[0] == protocol.AppNetwork{NetworkID: "lan", Service: "web", Mode: "static", Address: "192.0.2.50/24", NoGateway: true}
			}},
		{"PATCH", l.appsPath("/" + labAppID), protocol.AppUpdateKind, labAppID,
			map[string]any{"expected_revision": 2, "catalogue_digest": strings.Repeat("ab", 32)},
			map[string]any{"expected_revision": 2},
			func(c *protocol.AppsCommand) bool {
				return c.AppID == labAppID && c.ExpectedRevision == 2 && c.CatalogueDigest == strings.Repeat("ab", 32)
			}},
		{"POST", l.appsPath("/" + labAppID + "/power"), protocol.AppPowerKind, labAppID,
			map[string]any{"action": "restart"}, map[string]any{"action": "reboot"},
			func(c *protocol.AppsCommand) bool { return c.AppID == labAppID && c.Action == "restart" }},
		{"POST", l.appsPath("/" + labAppID + "/move"), protocol.AppMoveKind, labAppID,
			map[string]any{"expected_revision": 2, "host_id": l.member.id}, map[string]any{"expected_revision": 2},
			func(c *protocol.AppsCommand) bool {
				return c.AppID == labAppID && c.ExpectedRevision == 2 && c.HostID == l.member.id
			}},
		{"DELETE", l.appsPath("/" + labAppID), protocol.AppRemoveKind, labAppID,
			map[string]any{"delete_data": false}, nil,
			func(c *protocol.AppsCommand) bool { return c.AppID == labAppID && !c.DeleteData }},
	}
	for i, tc := range cases {
		requestID := "apps-" + tc.kind
		body := map[string]any{"request_id": requestID}
		for k, v := range tc.body {
			body[k] = v
		}
		(&testClient{t: t, c: l.a.c}).call(tc.method, tc.path, body, nil, 401)
		(&testClient{t: t, c: l.a.c, cookie: l.a.cookie, csrf: "not-the-token"}).call(tc.method, tc.path, body, nil, 403)
		l.a.call(tc.method, tc.path, tc.body, nil, 400) // no request_id
		if tc.invalid != nil {
			tc.invalid["request_id"] = "invalid"
			l.a.call(tc.method, tc.path, tc.invalid, nil, 400)
		}
		var op, replay protocol.Operation
		read(t, l.a.call(tc.method, tc.path, body, nil, 202), &op)
		read(t, l.a.call(tc.method, tc.path, body, nil, 200), &replay)
		if op.ID == "" || replay.ID != op.ID || op.Kind != tc.kind || op.HostID != l.master.id {
			t.Fatalf("%s: op %+v replay %+v", tc.kind, op, replay)
		}
		cmds := l.send(&l.master, nil).Commands
		if len(cmds) != 1 || cmds[0].Kind != tc.kind || cmds[0].OperationID != op.ID || cmds[0].Apps == nil || cmds[0].Apps.ClusterID != l.master.cluster || !tc.check(cmds[0].Apps) {
			t.Fatalf("%s (%d): commands %+v", tc.kind, i, cmds)
		}
		l.send(&l.master, func(r *protocol.ReportRequest) {
			r.Results = []protocol.Result{{OperationID: op.ID, Status: "succeeded"}}
		})
		var audited int
		l.a.c.db.QueryRow("SELECT count(*) FROM audit WHERE action=? AND resource_id=?", tc.kind, tc.audit).Scan(&audited)
		if audited != 1 {
			t.Fatalf("%s: %d audit rows for %s", tc.kind, audited, tc.audit)
		}
	}
	// A malformed network attachment never reaches Core.
	l.a.call("POST", l.appsPath(""), map[string]any{"request_id": "bad-network", "source": map[string]any{"kind": "custom"}, "compose": "services:\n  web:\n    image: nginx:1\n",
		"settings": map[string]any{"name": "Reader", "copies": 1, "networks": []map[string]any{{"network_id": "lan", "service": "web", "mode": "static", "address": "192.0.2.0/24"}}}}, nil, 400)
	// The same request_id with another payload is refused.
	l.a.call("POST", l.appsPath("/"+labAppID+"/power"), map[string]any{"request_id": "apps-" + protocol.AppPowerKind, "action": "stop"}, nil, 409)
	var payload string
	l.a.c.db.QueryRow("SELECT payload FROM managed_resources WHERE kind=?", protocol.AppInstallKind).Scan(&payload)
	if strings.Contains(payload, "s3cret") || strings.Contains(payload, "nginx") {
		t.Fatalf("the replay record copies the request: %s", payload)
	}

	viewer := scopedAccessClient(t, l.a, "viewer", false, viewerAt(accessScope{ClusterID: l.master.cluster}))
	operator := scopedAccessClient(t, l.a, "operator", false, operatorAt(accessScope{ClusterID: l.master.cluster}))
	for _, client := range []*testClient{viewer, operator} {
		client.call("GET", l.appsPath(""), nil, nil, 403)
		client.call("POST", l.appsPath("/"+labAppID+"/power"), map[string]any{"request_id": "scoped", "action": "start"}, nil, 403)
	}
}

func TestAppsRefusedWithoutAFreshMaster(t *testing.T) {
	l := newAppsLab(t)
	l.staleMaster()
	power := map[string]any{"request_id": "power-one", "action": "start"}
	w := l.a.call("POST", l.appsPath("/"+labAppID+"/power"), power, nil, 409)
	if !strings.Contains(w.Body.String(), "online and reporting") {
		t.Fatal(w.Body.String())
	}
	l.a.call("GET", l.appsPath("/catalogue"), nil, nil, 409)
	l.a.call("POST", "/api/v1/clusters/missing/apps/"+labAppID+"/power", power, nil, 404)
	var rows int
	l.a.c.db.QueryRow("SELECT count(*) FROM managed_resources WHERE kind=?", protocol.AppPowerKind).Scan(&rows)
	if rows != 0 {
		t.Fatalf("%d commands queued without a fresh master", rows)
	}
}

func TestAppsCatalogueDigestRelay(t *testing.T) {
	l := newAppsLab(t)
	digest := strings.Repeat("ab", 32)
	installPath, describePath := l.appsPath(""), l.appsPath("/describe")
	source := protocol.AppSource{Kind: protocol.AppSourceCatalogue, CatalogueID: protocol.OfficialCatalogueID, AppID: "reader"}
	install := map[string]any{"request_id": "legacy-install", "source": source, "settings": map[string]any{"name": "Reader", "copies": 1}}
	query := map[string]any{"catalogue_id": source.CatalogueID, "app_id": source.AppID}

	// A caller may still install and describe without a catalogue digest.
	var legacy protocol.Operation
	read(t, l.a.call("POST", installPath, install, nil, 202), &legacy)
	if cmds := l.send(&l.master, nil).Commands; len(cmds) != 1 || cmds[0].Apps == nil || cmds[0].Apps.CatalogueDigest != "" {
		t.Fatalf("legacy install relay: %+v", cmds)
	}
	l.send(&l.master, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: legacy.ID, Status: "succeeded"}}
	})
	answer := func(request protocol.ClusterRequest) protocol.ClusterResult {
		want, _ := query["catalogue_digest"].(string)
		if request.Action != protocol.AppsRequestDescribe || request.Apps == nil || request.Apps.CatalogueDigest != want {
			t.Errorf("unexpected describe request: %+v", request)
		}
		return appsAnswer(request, protocol.AppsAnswer{Form: &protocol.AppForm{Name: "Reader"}})
	}
	if w := l.ask("POST", describePath, query, answer); w.Code != 200 {
		t.Fatalf("legacy describe: %d %s", w.Code, w.Body.String())
	}

	install["request_id"] = "exact-install"
	for _, badDigest := range []any{nil, ""} {
		install["catalogue_digest"] = badDigest
		query["catalogue_digest"] = badDigest
		l.a.call("POST", installPath, install, nil, 400)
		l.a.call("POST", describePath, query, nil, 400)
	}
	query["catalogue_digest"] = digest
	l.a.call("POST", describePath, map[string]any{"compose": "services: {}", "catalogue_digest": digest}, nil, 400)
	install["source"] = protocol.AppSource{Kind: protocol.AppSourceCatalogueExact, CatalogueID: source.CatalogueID, AppID: source.AppID}
	l.a.call("POST", installPath, install, nil, 400)
	install["source"] = source
	install["catalogue_digest"] = "invalid"
	l.a.call("POST", installPath, install, nil, 400)
	install["catalogue_digest"] = digest
	var guarded protocol.Operation
	read(t, l.a.call("POST", installPath, install, nil, 202), &guarded)

	preview := protocol.ClusterRequest{RequestID: "pending-preview", HostID: l.master.id, ClusterID: l.master.cluster,
		Action: protocol.AppsRequestDescribe, Apps: &protocol.AppsQuery{CatalogueID: source.CatalogueID, AppID: source.AppID, CatalogueDigest: digest}}
	broker := l.a.c.joinBroker()
	broker.mu.Lock()
	broker.pending[preview.RequestID] = clusterJoinPending{request: preview, result: make(chan protocol.ClusterResult, 1)}
	broker.mu.Unlock()
	response := l.send(&l.master, nil)
	wireSource := source
	wireSource.Kind = protocol.AppSourceCatalogueExact
	if cmds := response.Commands; len(cmds) != 1 || cmds[0].OperationID != guarded.ID || cmds[0].Apps == nil || cmds[0].Apps.CatalogueDigest != digest || cmds[0].Apps.Source != wireSource {
		t.Fatalf("guarded install relay: %+v", cmds)
	}
	if requests := response.ClusterRequests; len(requests) != 1 || !reflect.DeepEqual(requests[0], preview) {
		t.Fatalf("guarded preview delivery: %+v", requests)
	}
	l.a.call("POST", installPath, install, nil, 200)
	install["catalogue_digest"] = strings.Repeat("cd", 32)
	l.a.call("POST", installPath, install, nil, 409)
	if w := l.ask("POST", describePath, query, answer); w.Code != 200 {
		t.Fatalf("guarded describe: %d %s", w.Code, w.Body.String())
	}
}

func TestAppRemoveWithDataNeedsTheNameTyped(t *testing.T) {
	l := newAppsLab(t)
	path := l.appsPath("/" + labAppID)
	w := l.a.call("DELETE", path, map[string]any{"request_id": "remove", "delete_data": true}, nil, 400)
	if !strings.Contains(w.Body.String(), "Feeds") {
		t.Fatal(w.Body.String())
	}
	l.a.call("DELETE", path, map[string]any{"request_id": "remove", "delete_data": true, "confirmation": "Other"}, nil, 400)
	l.a.call("DELETE", l.appsPath("/1b5f3c1e-6a2d-4f0e-9c1b-2d3e4f5a6b7c"), map[string]any{"request_id": "remove-missing", "delete_data": true, "confirmation": "Feeds"}, nil, 404)
	l.a.call("DELETE", path, map[string]any{"request_id": "remove", "delete_data": true, "confirmation": " feeds "}, nil, 202)
	cmds := l.send(&l.master, nil).Commands
	if len(cmds) != 1 || cmds[0].Apps == nil || !cmds[0].Apps.DeleteData || cmds[0].Apps.AppID != labAppID {
		t.Fatalf("commands %+v", cmds)
	}
}

func TestAppRemoveKeptForgetAndDeleteData(t *testing.T) {
	l := newAppsLab(t)
	const keptID = "6a0e8b6d-1f7c-4e5d-8b6a-7c8d9e0f1a2b"
	removed := time.Date(2026, 12, 28, 10, 17, 11, 123456789, time.UTC)
	l.master.inv.Managed.Apps.Kept = []protocol.AppKept{{RemovedAt: removed, Application: protocol.Application{ID: keptID, Settings: protocol.AppSettings{Name: "Darkroom", Copies: 1}}}}
	l.send(&l.master, nil)
	keptPath := l.appsPath("/" + keptID)
	viewer := scopedAccessClient(t, l.a, "clear-viewer", false, viewerAt(accessScope{ClusterID: l.master.cluster}))
	viewer.call("DELETE", keptPath, map[string]any{"request_id": "clear-kept", "expected_removed_at": removed}, nil, 403)
	for _, invalid := range []any{nil, "", "bad", time.Time{}} {
		l.a.call("DELETE", l.appsPath("/"+labAppID), map[string]any{"request_id": "invalid-clear", "expected_removed_at": invalid}, nil, 400)
	}

	// Clearing from the kept list without deleting folders needs no typed confirmation and replays safely.
	l.a.call("DELETE", keptPath, map[string]any{"request_id": "clear-kept", "expected_removed_at": removed, "delete_data": false}, nil, 202)
	l.a.call("DELETE", keptPath, map[string]any{"request_id": "clear-kept", "expected_removed_at": removed, "delete_data": false}, nil, 200)
	l.a.call("DELETE", keptPath, map[string]any{"request_id": "clear-kept", "expected_removed_at": removed.Add(time.Nanosecond)}, nil, 409)
	cmds := l.send(&l.master, nil).Commands
	if len(cmds) != 1 || cmds[0].Apps == nil || cmds[0].Apps.DeleteData || cmds[0].Apps.AppID != keptID || cmds[0].Kind != protocol.AppClearKeptKind || !cmds[0].Apps.ExpectedRemovedAt.Equal(removed) {
		t.Fatalf("clear-kept commands %+v", cmds)
	}
	l.send(&l.master, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: cmds[0].OperationID, Status: "succeeded"}}
	})

	// Clearing with delete_data: true requires the kept application's name typed as confirmation.
	l.a.call("DELETE", keptPath, map[string]any{"request_id": "purge-kept", "expected_removed_at": removed, "delete_data": true}, nil, 400)
	l.a.call("DELETE", keptPath, map[string]any{"request_id": "purge-kept", "expected_removed_at": removed, "delete_data": true, "confirmation": "Wrong"}, nil, 400)
	l.a.call("DELETE", keptPath, map[string]any{"request_id": "purge-kept", "expected_removed_at": removed, "delete_data": true, "confirmation": "darkroom"}, nil, 202)
	cmds = l.send(&l.master, nil).Commands
	if len(cmds) != 1 || cmds[0].Apps == nil || !cmds[0].Apps.DeleteData || cmds[0].Apps.AppID != keptID || cmds[0].Kind != protocol.AppClearKeptKind || !cmds[0].Apps.ExpectedRemovedAt.Equal(removed) {
		t.Fatalf("purge-kept commands %+v", cmds)
	}
}

func TestAppsRoundTripsReturnCoresAnswerAndStoreNothing(t *testing.T) {
	l := newAppsLab(t)
	form := protocol.AppForm{Name: "Feeds", Services: []string{"web"}, Fields: []protocol.AppField{{Variable: "DATA", Label: "Data", Kind: protocol.AppFieldStorage}},
		StorageTargets: []protocol.AppStorageTarget{{ID: protocol.AppStorageHost, Name: "This host", Kind: "host"}}, Hosts: []protocol.AppFormHost{{ID: l.master.id, Name: "core", Enabled: true}}}
	query := map[string]any{"catalogue_id": "official", "app_id": "miniflux"}
	w := l.ask("POST", l.appsPath("/describe"), query, func(request protocol.ClusterRequest) protocol.ClusterResult {
		if request.Action != protocol.AppsRequestDescribe || request.HostID != l.master.id || request.Apps == nil || request.Apps.AppID != "miniflux" {
			t.Errorf("unexpected request %+v", request)
		}
		return appsAnswer(request, protocol.AppsAnswer{Form: &form})
	})
	var got protocol.AppForm
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	read(t, w, &got)
	if !reflect.DeepEqual(got, form) {
		t.Fatalf("form = %+v", got)
	}
	w = l.ask("POST", l.appsPath("/describe"), query, func(request protocol.ClusterRequest) protocol.ClusterResult {
		return protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "failed", Error: "the catalogue has no such app", ObservedAt: time.Now().UTC()}
	})
	if w.Code != 409 || !strings.Contains(w.Body.String(), "the catalogue has no such app") {
		t.Fatalf("refusal: %d %s", w.Code, w.Body.String())
	}
	l.a.call("POST", l.appsPath("/describe"), map[string]any{"compose": "x", "application_id": labAppID}, nil, 400)

	catalogue := protocol.AppsCatalogue{Sources: []protocol.CatalogueStatus{{ID: "official", Name: "Nex catalogue", Official: true}}, Entries: []protocol.CatalogueEntry{{CatalogueID: "official", AppID: "miniflux", Name: "Miniflux", Digest: strings.Repeat("cd", 32)}}}
	w = l.ask("GET", l.appsPath("/catalogue"), nil, func(request protocol.ClusterRequest) protocol.ClusterResult {
		return appsAnswer(request, protocol.AppsAnswer{Catalogue: &catalogue})
	})
	var gotCatalogue protocol.AppsCatalogue
	read(t, w, &gotCatalogue)
	if w.Code != 200 || !reflect.DeepEqual(gotCatalogue, catalogue) {
		t.Fatalf("catalogue: %d %+v", w.Code, gotCatalogue)
	}

	var lines int
	logText := strings.Repeat("<", 40<<10) + "\nLog output truncated.\n"
	w = l.ask("GET", l.appsPath("/"+labAppID+"/logs"), nil, func(request protocol.ClusterRequest) protocol.ClusterResult {
		lines = request.Apps.Lines
		return appsAnswer(request, protocol.AppsAnswer{Logs: logText})
	})
	var logs map[string]string
	read(t, w, &logs)
	if w.Code != 200 || logs["logs"] != logText || lines != 200 {
		t.Fatalf("logs: HTTP %d, %d bytes, %d requested lines", w.Code, len(logs["logs"]), lines)
	}
	l.a.call("GET", l.appsPath("/"+labAppID+"/logs?lines=0"), nil, nil, 400)
	l.a.call("GET", l.appsPath("/"+labAppID+"/logs?lines=many"), nil, nil, 400)

	// An answer carrying something other than what was asked is dropped, not passed on.
	if appsResultValid(protocol.AppsRequestLogs, appsAnswer(protocol.ClusterRequest{}, protocol.AppsAnswer{Form: &form})) ||
		appsResultValid(protocol.AppsRequestDescribe, protocol.ClusterResult{Status: "succeeded", ObservedAt: time.Now(), Apps: &protocol.AppsAnswer{Form: &form}, VMMove: &protocol.ClusterVMMovePreview{}}) {
		t.Fatal("a mismatched answer was accepted")
	}
	var rows int
	l.a.c.db.QueryRow("SELECT count(*) FROM managed_resources WHERE kind LIKE 'app%'").Scan(&rows)
	if rows != 0 {
		t.Fatalf("round trips stored %d rows", rows)
	}
}

func TestAppDescribeReturnsRedactedComposeToScopedReader(t *testing.T) {
	l := newAppsLab(t)
	core, err := agent.OpenStore(t.TempDir() + "/core")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = core.Close() })
	core.State.HostID, core.State.ClusterID = l.master.id, l.master.cluster
	if err := agent.EnsureClusterMembership(core); err != nil {
		t.Fatal(err)
	}
	scope := accessScope{ClusterID: l.master.cluster}
	reader := scopedAccessClient(t, l.a, "preview-reader", false, accessEntry{Scope: scope, Permissions: withRequirements("app.read")})
	viewer := scopedAccessClient(t, l.a, "preview-viewer", false, viewerAt(scope))
	foreign := l.a.clusterOf(l.a.enroll(l.a.token(l.a.site(), ""), csr(t)).HostID)
	query := protocol.AppsQuery{
		Compose: `x-nex:
  options:
    PASSWORD: {type: password}
    OPTIONAL: {type: password}
    EMPTY: {type: password}
services:
  web:
    image: example/web:1
    environment:
      PASSWORD: ${PASSWORD}
      OPTIONAL: ${OPTIONAL-example-default}
      EMPTY: ${EMPTY-}
      VISIBLE: ${VISIBLE}
`,
		Settings: &protocol.AppSettings{Name: "Preview", Copies: 1, Answers: map[string]string{"PASSWORD": "pw", "VISIBLE": "keep-pw"}},
	}
	path := l.appsPath("/describe")
	viewer.call("POST", path, query, nil, http.StatusForbidden)
	reader.call("POST", "/api/v1/clusters/"+foreign+"/apps/describe", query, nil, http.StatusNotFound)
	for _, c := range []struct {
		name, wantOptional string
		empty              bool
	}{
		{"omitted", "********", false},
		{"explicit empty", "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.empty {
				query.Settings.Answers["OPTIONAL"] = ""
				query.Settings.Answers["EMPTY"] = ""
			}
			w := l.askAs(reader, "POST", path, query, func(request protocol.ClusterRequest) protocol.ClusterResult {
				return agent.ExecuteAppsRequest(t.Context(), core, request)
			})
			var form protocol.AppForm
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &form) != nil || len(form.Problems) != 0 {
				t.Fatalf("expected a checked Describe form, HTTP %d", w.Code)
			}
			var doc struct {
				Services map[string]struct{ Environment map[string]string }
			}
			if yaml.Unmarshal([]byte(form.Rendered), &doc) != nil || len(doc.Services) != 1 {
				t.Fatal("expected a Compose preview with one service")
			}
			for _, service := range doc.Services {
				env := service.Environment
				want := map[string]string{"PASSWORD": "********", "OPTIONAL": c.wantOptional, "EMPTY": "", "VISIBLE": "keep-pw"}
				if !reflect.DeepEqual(env, want) {
					t.Fatal("Describe returned unexpected environment values")
				}
			}
		})
	}
}

func TestAppScreenshotPassesOnlyImages(t *testing.T) {
	l := newAppsLab(t)
	path := l.appsPath("/catalogue/official/miniflux/screenshots/feeds.png")
	png := []byte("\x89PNG\r\n\x1a\nlab")
	w := l.ask("GET", path, nil, func(request protocol.ClusterRequest) protocol.ClusterResult {
		if request.Apps == nil || request.Apps.Path != "screenshots/feeds.png" || request.Apps.CatalogueID != "official" {
			t.Errorf("unexpected request %+v", request)
		}
		return appsAnswer(request, protocol.AppsAnswer{Asset: png, AssetType: "image/png"})
	})
	if w.Code != 200 || w.Body.String() != string(png) || w.Header().Get("Content-Type") != "image/png" || w.Header().Get("Cache-Control") != "private, max-age=3600" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("screenshot: %d %q %v", w.Code, w.Body.String(), w.Header())
	}
	w = l.ask("GET", path, nil, func(request protocol.ClusterRequest) protocol.ClusterResult {
		return appsAnswer(request, protocol.AppsAnswer{Asset: []byte("<svg onload=alert(1)/>"), AssetType: "image/svg+xml"})
	})
	if w.Code != http.StatusBadGateway || strings.Contains(w.Body.String(), "svg") {
		t.Fatalf("an SVG passed: %d %s", w.Code, w.Body.String())
	}
	l.a.call("GET", l.appsPath("/catalogue/official/Bad_App/screenshots/a.png"), nil, nil, 400)
}

func TestAppAnswersAreScrubbedOnceCoreAnswers(t *testing.T) {
	l := newAppsLab(t)
	body := map[string]any{"request_id": "install-secret", "source": map[string]any{"kind": "catalogue", "catalogue_id": "official", "app_id": "miniflux"},
		"settings": map[string]any{"name": "Reader", "copies": 1, "answers": map[string]string{"ADMIN_PASSWORD": "s3cret"},
			"advanced": map[string]any{"env": []map[string]string{{"service": "web", "name": "TOKEN", "value": "t0ken"}}}}}
	var op protocol.Operation
	read(t, l.a.call("POST", l.appsPath(""), body, nil, 202), &op)
	stored := func() string {
		var raw string
		l.a.c.db.QueryRow("SELECT command FROM managed_resources WHERE operation_id=?", op.ID).Scan(&raw)
		return raw
	}
	l.a.c.scrubAppAnswers()
	if !strings.Contains(stored(), "s3cret") {
		t.Fatal("answers scrubbed before Core had them")
	}
	cmds := l.send(&l.master, nil).Commands
	if len(cmds) != 1 || cmds[0].Apps.Settings.Answers["ADMIN_PASSWORD"] != "s3cret" {
		t.Fatalf("commands %+v", cmds)
	}
	l.a.c.scrubAppAnswers()
	if !strings.Contains(stored(), "s3cret") {
		t.Fatal("answers scrubbed while the command may still be redelivered")
	}
	l.send(&l.master, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: op.ID, Status: "succeeded"}}
	})
	l.a.c.scrubClusterJoinInvitations()
	var cmd protocol.Command
	if raw := stored(); strings.Contains(raw, "s3cret") || strings.Contains(raw, "t0ken") || json.Unmarshal([]byte(raw), &cmd) != nil || cmd.Apps.Settings.Name != "Reader" {
		t.Fatalf("stored command after outcome: %s", raw)
	}

	// A reinstall's new answers are scrubbed the same way.
	const kept = "6a0e8b6d-1f7c-4e5d-8b6a-7c8d9e0f1a2b"
	l.master.inv.Managed.Apps.Kept = []protocol.AppKept{{Application: protocol.Application{ID: kept, Settings: protocol.AppSettings{Name: "Old reader", Copies: 1}}}}
	l.send(&l.master, nil)
	read(t, l.a.call("POST", l.appsPath("/"+kept+"/reinstall"), map[string]any{"request_id": "reinstall-secret", "settings": body["settings"]}, nil, 202), &op)
	l.send(&l.master, nil)
	l.send(&l.master, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: op.ID, Status: "succeeded"}}
	})
	l.a.c.scrubAppAnswers()
	if raw := stored(); strings.Contains(raw, "s3cret") || strings.Contains(raw, "t0ken") || !strings.Contains(raw, kept) {
		t.Fatalf("stored reinstall after outcome: %s", raw)
	}
}

func TestAppsCatalogueSourcesCannotBeChanged(t *testing.T) {
	l := newAppsLab(t)
	l.a.call("PUT", l.appsPath("/catalogues"), map[string]any{
		"request_id": "source-change", "catalogues": []map[string]any{{"id": "official", "url": "https://example.com/"}},
	}, nil, 404)
	for _, source := range []map[string]any{
		{"kind": "catalogue", "catalogue_id": "external", "app_id": "notes"},
		{"kind": "catalogue", "catalogue_id": "../official", "app_id": "notes"},
		{"kind": "catalogue", "catalogue_id": "official", "app_id": "../notes"},
		{"kind": "catalogue", "catalogue_id": "official", "app_id": "notes", "url": "https://example.com/"},
		{"kind": "custom", "catalogue_id": "external", "app_id": "notes"},
	} {
		l.a.call("POST", l.appsPath(""), map[string]any{
			"request_id": "bad-source", "source": source, "settings": map[string]any{"name": "Notes", "copies": 1},
		}, nil, 400)
	}
	var rows int
	if err := l.a.c.db.QueryRow("SELECT count(*) FROM managed_resources WHERE kind IN (?,?)", "apps-catalogues", protocol.AppInstallKind).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("queued %d forbidden commands: %v", rows, err)
	}
}

// An application task names the application as the master reports it, and keeps the name it had
// when asked once the application is gone.
func TestAppTasksNameTheApplication(t *testing.T) {
	l := newAppsLab(t)
	task := func(id string) protocol.Operation {
		t.Helper()
		var ops []protocol.Operation
		read(t, l.a.call("GET", "/api/v1/operations", nil, nil, 200), &ops)
		for _, o := range ops {
			if o.ID == id {
				return o
			}
		}
		t.Fatalf("task %s not listed", id)
		return protocol.Operation{}
	}
	power := map[string]any{"request_id": "restart-feeds", "action": "restart"}
	var restart, install protocol.Operation
	read(t, l.a.call("POST", l.appsPath("/"+labAppID+"/power"), power, nil, 202), &restart)
	read(t, l.a.call("POST", l.appsPath(""), map[string]any{"request_id": "install-reader", "source": map[string]any{"kind": "custom"},
		"compose": "services:\n  web:\n    image: nginx:1\n", "settings": map[string]any{"name": "Reader", "copies": 1}}, nil, 202), &install)
	if o := task(restart.ID); o.AppID != labAppID || o.AppName != "Feeds" || o.Action != "restart" {
		t.Fatalf("restart task %+v", o)
	}
	if o := task(install.ID); o.AppID != "" || o.AppName != "Reader" {
		t.Fatalf("install task %+v", o)
	}
	// The master names the application the install made, so its task names it too.
	const installed = "5f9d7a5c-0e6b-4d4c-9a5f-6b7c8d9e0f1a"
	l.master.inv.Managed.Apps.OperationApps = map[string]string{install.ID: installed}
	l.master.inv.Managed.Apps.Applications = append(l.master.inv.Managed.Apps.Applications, protocol.AppStatus{Application: protocol.Application{ID: installed, Settings: protocol.AppSettings{Name: "Reader two", Copies: 1}}})
	l.send(&l.master, nil)
	if o := task(install.ID); o.AppID != installed || o.AppName != "Reader two" {
		t.Fatalf("install task once installed %+v", o)
	}

	// A rename shows at once, and a retry of the earlier request is still the same request.
	l.master.inv.Managed.Apps.Applications[0].Application.Settings.Name = "News"
	l.send(&l.master, nil)
	if o := task(restart.ID); o.AppName != "News" {
		t.Fatalf("renamed task %+v", o)
	}
	l.a.call("POST", l.appsPath("/"+labAppID+"/power"), power, nil, 200)

	l.master.inv.Managed.Apps.Applications = nil
	l.send(&l.master, nil)
	if o := task(restart.ID); o.AppID != "" || o.AppName != "Feeds" {
		t.Fatalf("task of a removed application %+v", o)
	}
	// Removed with its data kept, it is still the application its tasks name.
	l.master.inv.Managed.Apps.Kept = []protocol.AppKept{{Application: protocol.Application{ID: labAppID, Settings: protocol.AppSettings{Name: "Old news", Copies: 1}}}}
	l.send(&l.master, nil)
	if o := task(restart.ID); o.AppID != labAppID || o.AppName != "Old news" {
		t.Fatalf("task of a kept application %+v", o)
	}

	// A task a fresh Controller adopts from Core's outcomes is matched by Core's own operation ID.
	l.master.inv.Managed.Outcomes = append(l.master.inv.Managed.Outcomes, protocol.ManagedOutcome{OperationID: "core-install-1", Kind: protocol.AppInstallKind, ID: installed, Status: "succeeded"})
	l.master.inv.Managed.Apps.OperationApps = map[string]string{"core-install-1": installed}
	l.master.inv.Managed.Apps.Applications = []protocol.AppStatus{{Application: protocol.Application{ID: installed, Settings: protocol.AppSettings{Name: "Reader two", Copies: 1}}}}
	l.send(&l.master, nil)
	var ops []protocol.Operation
	read(t, l.a.call("GET", "/api/v1/operations", nil, nil, 200), &ops)
	i := slices.IndexFunc(ops, func(o protocol.Operation) bool { return o.RequestID == "adopt-outcome:"+l.master.id+":core-install-1" })
	if i < 0 || ops[i].AppID != installed || ops[i].AppName != "Reader two" {
		t.Fatalf("adopted install task %+v", ops)
	}
}

func TestAppHardwareSettingsRequireMasterCapability(t *testing.T) {
	l := newAppsLab(t)
	hardware := []map[string]any{{"service": "web", "host_id": l.master.id, "devices": []map[string]any{{"address": "0000:01:00.0", "vendor_id": "1234", "device_id": "5678"}}}}
	body := map[string]any{"request_id": "hardware-settings-test", "expected_revision": 1, "settings": map[string]any{"name": "Reader", "copies": 1, "hardware": hardware}}
	l.a.call("PATCH", l.appsPath("/"+labAppID), body, nil, 409)
	l.master.caps = append(l.master.caps, protocol.AppHardwareCapability)
	l.send(&l.master, nil)
	l.a.call("PATCH", l.appsPath("/"+labAppID), body, nil, 202)
	l.a.call("PATCH", l.appsPath("/"+labAppID), body, nil, 200)
}

func TestAppFilesProxyContract(t *testing.T) {
	l := newAppsLab(t)
	path := l.appsPath("/" + labAppID + "/files")
	for role, entry := range map[string]accessEntry{"viewer": viewerAt(accessScope{ClusterID: l.master.cluster}), "operator": operatorAt(accessScope{ClusterID: l.master.cluster})} {
		client := scopedAccessClient(t, l.a, "files-"+role, false, entry)
		client.call("POST", path, protocol.AppFilesRequest{Operation: "list", Volume: "CONFIG"}, nil, 403)
	}
	l.send(&l.master, nil)
	w := l.ask("POST", path, protocol.AppFilesRequest{Operation: "download", Volume: "CONFIG", Path: "settings.json"}, func(r protocol.ClusterRequest) protocol.ClusterResult {
		if r.HostID != l.master.id || r.Action != protocol.AppsRequestFiles || r.Apps.ApplicationID != labAppID || r.Apps.Files.Path != "settings.json" {
			t.Errorf("wrong request %+v", r)
		}
		return appsAnswer(r, protocol.AppsAnswer{Files: &protocol.AppFilesResult{Content: []byte("settings"), Identity: "observed"}})
	})
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var out protocol.AppFilesResult
	read(t, w, &out)
	if string(out.Content) != "settings" || out.Identity != "observed" {
		t.Fatal(out)
	}
	l.a.call("POST", path, protocol.AppFilesRequest{Operation: "write", Volume: "CONFIG", Path: "../escape"}, nil, 400)
	unauth := httptest.NewRecorder()
	l.a.c.Handler().ServeHTTP(unauth, httptest.NewRequest(http.MethodPost, path, nil))
	if unauth.Code != 401 {
		t.Fatal("unauthenticated files request", unauth.Code)
	}
	var count int
	l.a.c.db.QueryRow("SELECT count(*) FROM managed_resources WHERE kind LIKE 'app%'").Scan(&count)
	if count != 0 {
		t.Fatal("file content persisted by Controller", count)
	}
}

func TestAppsCatalogueRefreshAsksForADownload(t *testing.T) {
	l := newAppsLab(t)
	l.send(&l.master, nil)
	catalogue := protocol.AppsCatalogue{Sources: []protocol.CatalogueStatus{{ID: "official", Name: "Nex catalogue", Official: true, Error: "catalogue host unreachable"}}, Entries: []protocol.CatalogueEntry{}}
	var asked protocol.AppsQuery
	w := l.ask("POST", l.appsPath("/catalogue/refresh"), nil, func(request protocol.ClusterRequest) protocol.ClusterResult {
		if request.Action != protocol.AppsRequestCatalogue || request.Apps == nil {
			t.Errorf("unexpected request %+v", request)
		} else {
			asked = *request.Apps
		}
		return appsAnswer(request, protocol.AppsAnswer{Catalogue: &catalogue})
	})
	var got protocol.AppsCatalogue
	read(t, w, &got)
	if w.Code != 200 || !asked.Refresh || !reflect.DeepEqual(got, catalogue) {
		t.Fatalf("refresh: %d asked %+v got %+v", w.Code, asked, got)
	}

	// A plain read never asks Core to download.
	l.ask("GET", l.appsPath("/catalogue"), nil, func(request protocol.ClusterRequest) protocol.ClusterResult {
		asked = *request.Apps
		return appsAnswer(request, protocol.AppsAnswer{Catalogue: &catalogue})
	})
	if asked.Refresh {
		t.Fatal("GET asked for a download")
	}
	if (protocol.AppsQuery{Refresh: true, Lines: 5}).Valid(protocol.AppsRequestLogs) == nil {
		t.Fatal("refresh accepted on another request")
	}
}

// Runtime and lookup settings are relayed to the master as asked.
func TestAppsRuntimeSettingsRelayToTheMaster(t *testing.T) {
	l := newAppsLab(t)
	settings := map[string]any{"name": "Feeds", "copies": 1, "redundancy": map[string]any{"resources": []any{map[string]any{"service": "web", "stop_seconds": 30}}}}
	l.send(&l.master, nil)
	var op protocol.Operation
	read(t, l.a.call("PATCH", l.appsPath("/"+labAppID), map[string]any{"request_id": "runtime-ok", "expected_revision": 2, "settings": settings}, nil, 202), &op)
	cmds := l.send(&l.master, nil).Commands
	if len(cmds) != 1 || cmds[0].OperationID != op.ID || cmds[0].Apps.Settings.Redundancy.Resources[0].StopSeconds != 30 {
		t.Fatalf("commands %+v", cmds)
	}
}

// Registry sign-ins are relayed to the master for administrators only, audited under the registry's address, and their passwords leave the Controller's
// records once Core has answered. A fresh Controller lists them from the master's report.
func TestAppsRegistriesRelayToTheMaster(t *testing.T) {
	l := newAppsLab(t)
	path := l.appsPath("/registries/Registry.Example.com:5000")
	body := map[string]any{"request_id": "registry-add", "username": "builder", "password": "s3cret-token", "expected_generation": 4}
	l.master.inv.Managed.Apps.Registries = []protocol.AppRegistry{{Server: "docker.io", Username: "hub"}}
	l.send(&l.master, nil)
	var view clusterAppsView
	read(t, l.a.call("GET", l.appsPath(""), nil, nil, 200), &view)
	if len(view.Registries) != 1 || view.Registries[0] != (protocol.AppRegistry{Server: "docker.io", Username: "hub"}) {
		t.Fatalf("registries shown %+v", view.Registries)
	}

	(&testClient{t: t, c: l.a.c}).call("PUT", path, body, nil, 401)
	(&testClient{t: t, c: l.a.c, cookie: l.a.cookie, csrf: "not-the-token"}).call("PUT", path, body, nil, 403)
	for _, client := range []*testClient{
		scopedAccessClient(t, l.a, "viewer", false, viewerAt(accessScope{ClusterID: l.master.cluster})),
		scopedAccessClient(t, l.a, "app-operator", false, accessEntry{Scope: accessScope{ClusterID: l.master.cluster}, Permissions: withRequirements("app.operate")}),
	} {
		client.call("PUT", path, body, nil, 403)
		client.call("DELETE", path, map[string]any{"request_id": "scoped", "expected_generation": 4}, nil, 403)
	}
	for _, bad := range []map[string]any{
		{"request_id": "bad-1", "username": "", "password": "p"},
		{"request_id": "bad-2", "username": "u", "password": strings.Repeat("p", 4097)},
		{"request_id": "bad-3", "username": "u\n", "password": "p"},
	} {
		if w := l.a.call("PUT", path, bad, nil, 400); strings.Contains(w.Body.String(), "pppp") {
			t.Fatalf("a refusal repeats the password: %s", w.Body.String())
		}
	}
	l.a.call("PUT", l.appsPath("/registries/https:%2F%2Fregistry.example.com"), body, nil, 400)

	var op protocol.Operation
	read(t, l.a.call("PUT", path, body, nil, 202), &op)
	cmds := l.send(&l.master, nil).Commands
	if len(cmds) != 1 || cmds[0].Kind != protocol.AppsRegistryKind || cmds[0].Apps == nil || cmds[0].Apps.ExpectedGeneration != 4 ||
		*cmds[0].Apps.Registry != (protocol.AppRegistry{Server: "registry.example.com:5000", Username: "builder", Password: "s3cret-token"}) {
		t.Fatalf("commands %+v", cmds)
	}
	stored := func() string {
		var command, payload string
		l.a.c.db.QueryRow("SELECT command, payload FROM managed_resources WHERE operation_id=?", op.ID).Scan(&command, &payload)
		return command + payload
	}
	l.a.c.scrubAppAnswers()
	if !strings.Contains(stored(), "s3cret-token") {
		t.Fatal("the password was scrubbed while the command may still be redelivered")
	}
	l.send(&l.master, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: op.ID, Status: "succeeded"}}
	})
	l.a.c.scrubClusterJoinInvitations()
	if raw := stored(); strings.Contains(raw, "s3cret-token") || !strings.Contains(raw, "builder") {
		t.Fatalf("stored after outcome: %s", raw)
	}

	read(t, l.a.call("DELETE", path, map[string]any{"request_id": "registry-remove", "expected_generation": 5}, nil, 202), &op)
	cmds = l.send(&l.master, nil).Commands
	if len(cmds) != 1 || cmds[0].Kind != protocol.AppsRegistryRemoveKind || *cmds[0].Apps.Registry != (protocol.AppRegistry{Server: "registry.example.com:5000"}) || cmds[0].Apps.ExpectedGeneration != 5 {
		t.Fatalf("commands %+v", cmds)
	}
	for _, kind := range []string{protocol.AppsRegistryKind, protocol.AppsRegistryRemoveKind} {
		var audited int
		l.a.c.db.QueryRow("SELECT count(*) FROM audit WHERE action=? AND resource_id=?", kind, "registry.example.com:5000").Scan(&audited)
		if audited != 1 {
			t.Fatalf("%s: %d audit rows", kind, audited)
		}
	}
}

func TestAppLogFiltersAndFollow(t *testing.T) {
	l := newAppsLab(t)
	logs := l.appsPath("/" + labAppID + "/logs?lines=50&service=web&since=2026-11-17T08:00:00Z")
	follow := l.appsPath("/" + labAppID + "/logs/follow")

	l.a.call("GET", l.appsPath("/"+labAppID+"/logs?since=yesterday"), nil, nil, 400)
	var asked protocol.AppsQuery
	w := l.ask("GET", logs, nil, func(request protocol.ClusterRequest) protocol.ClusterResult {
		asked = *request.Apps
		return appsAnswer(request, protocol.AppsAnswer{Logs: "web.1 ready\n"})
	})
	if w.Code != 200 || asked.Service != "web" || asked.Lines != 50 || !asked.Since.Equal(time.Date(2026, 11, 17, 8, 0, 0, 0, time.UTC)) {
		t.Fatalf("logs %d asked %+v", w.Code, asked)
	}

	l.a.call("POST", follow, map[string]any{"lines": protocol.AppLogLinesLimit + 1}, nil, 400)
	l.a.call("POST", follow, map[string]any{"service": "web; id"}, nil, 400)
	var ticket struct {
		Ticket, WebSocket string
		HostID            string `json:"host_id"`
	}
	read(t, l.a.call("POST", follow, map[string]any{"service": "web", "lines": 100}, nil, 201), &ticket)
	if ticket.Ticket == "" || ticket.WebSocket != follow+"/"+ticket.Ticket || ticket.HostID != l.master.id {
		t.Fatalf("ticket %+v", ticket)
	}
	// Nothing reaches the master until a browser opens the stream.
	if response := l.send(&l.master, nil); len(response.Consoles) != 0 {
		t.Fatalf("unclaimed log stream delivered: %+v", response.Consoles)
	}
	l.staleMaster()
	l.a.call("POST", follow, map[string]any{}, nil, 409)
}

// An application copy's processes, and its failed health check in the usage report, are read from
// its host over the stats channel, for administrators only, and kept by no one.
func TestAppProcessesRelay(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	path := "/api/v1/hosts/" + host.HostID + "/apps/processes?task=task1"
	sequence := uint64(0)
	report := func(caps ...string) protocol.ReportResponse {
		sequence++
		now := time.Now().UTC()
		inv := &protocol.Inventory{ObservedAt: now, Hostname: "core", CPUCount: 4, MemoryBytes: 8 << 30, Checks: []protocol.Check{{Name: "libvirt", Status: "healthy", ObservedAt: now}}}
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Capabilities: append([]string{}, caps...), Inventory: inv})
	}
	report()
	a.call("GET", "/api/v1/hosts/nope/apps/processes?task=task1", nil, nil, 404)
	for _, task := range []string{"", "TASK1", "../x", "a%20b", strings.Repeat("a", 65)} {
		a.call("GET", "/api/v1/hosts/"+host.HostID+"/apps/processes?task="+task, nil, nil, 400)
	}
	report()
	var cluster string
	if err := a.c.db.QueryRow("SELECT cluster_id FROM active_cluster_hosts WHERE id=?", host.HostID).Scan(&cluster); err != nil {
		t.Fatal(err)
	}
	// Command lines can carry secrets, so reading processes needs the application shell permission.
	for name, entry := range map[string]accessEntry{"viewer": viewerAt(accessScope{ClusterID: cluster}), "app-reader": {Scope: accessScope{ClusterID: cluster}, Permissions: withRequirements("app.manage")}} {
		scopedAccessClient(t, a, name, false, entry).call("GET", path, nil, nil, 403)
	}

	s, done := startStatsRelay(t, a, host.HostID, func() protocol.ReportResponse { return report() }, path)

	cpu := 1.5
	req := s.answerJSON(200, protocol.AppProcesses{Task: "task1", ObservedAt: time.Now().UTC(), Processes: []protocol.AppProcess{{PID: 4021, UID: 101, CPUPercent: &cpu, Command: "nginx -g daemon off;"}}})
	if req.URL.Path != "/app-processes" || req.URL.Query().Get("task") != "task1" {
		t.Fatalf("asked %s", req.URL)
	}
	var got protocol.AppProcesses
	read(t, s.result(done, 200), &got)
	if got.HostID != host.HostID || got.Task != "task1" || len(got.Processes) != 1 || got.Processes[0].UID != 101 || got.Processes[0].Command != "nginx -g daemon off;" {
		t.Fatalf("processes %+v", got)
	}
	done = s.query(path)
	s.answerJSON(404, map[string]string{"error": "that copy is not running on this host now"})
	s.result(done, 404)
	// What the host keeps to is checked again: the copy asked for, the row cap, one-line text.
	for _, bad := range []protocol.AppProcesses{
		{Task: "task2"},
		{Task: "task1", Processes: make([]protocol.AppProcess, protocol.AppProcessesMax+1)},
		{Task: "task1", Processes: []protocol.AppProcess{{PID: 1, Command: "sh\n-c"}}},
		{Task: "task1", Processes: []protocol.AppProcess{{PID: 1, Command: strings.Repeat("x", protocol.AppProcessCommandMax+1)}}},
	} {
		done = s.query(path)
		s.answerJSON(200, bad)
		s.result(done, 502)
	}

	// A failed health check rides the usage report; a malformed one makes the report malformed.
	usagePath := "/api/v1/hosts/" + host.HostID + "/apps/usage"
	check := protocol.AppCheckOutput{Stack: "nex-0f3f7a861d0e", Task: "task1", At: time.Now().UTC(), ExitCode: 1, Output: "curl: (7) Failed to connect"}
	done = s.query(usagePath)
	s.answerJSON(200, protocol.AppsUsage{ObservedAt: time.Now().UTC(), Checks: []protocol.AppCheckOutput{check}})
	var usage protocol.AppsUsage
	read(t, s.result(done, 200), &usage)
	if len(usage.Checks) != 1 || usage.Checks[0].Task != check.Task || usage.Checks[0].Output != check.Output || !usage.Checks[0].At.Equal(check.At) {
		t.Fatalf("checks %+v", usage.Checks)
	}
	for _, bad := range []protocol.AppCheckOutput{{Stack: check.Stack, Task: "../x"}, {Stack: check.Stack, Task: "t", Output: "a\x1bb"}, {Stack: check.Stack, Task: "t", Output: strings.Repeat("x", protocol.AppCheckOutputMax+1)}} {
		done = s.query(usagePath)
		s.answerJSON(200, protocol.AppsUsage{Checks: []protocol.AppCheckOutput{bad}})
		s.result(done, 502)
	}
}

func TestAppsSwarmNetworksRelayAndPermissions(t *testing.T) {
	l := newAppsLab(t)
	netID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	createPath := l.appsPath("/swarm-networks")
	removePath := l.appsPath("/swarm-networks/" + netID)
	body := map[string]any{
		"request_id":          "swarm-net-create",
		"expected_generation": 4,
		"id":                  netID,
		"name":                "media-net",
		"internal":            true,
		"attachable":          true,
		"mtu":                 1400,
		"subnet":              "10.50.0.0/24",
		"gateway":             "10.50.0.1",
		"ip_range":            "10.50.0.128/25",
		"labels":              map[string]string{"tier": "media"},
	}

	// Master reports a custom Swarm network in inventory.
	l.master.inv.Managed.Apps.SwarmNetworks = []protocol.AppSwarmNetworkStatus{{
		ID:       netID,
		Name:     "media-net",
		Internal: true,
		State:    protocol.AppSwarmNetworkReady,
	}}
	l.send(&l.master, nil)

	var view clusterAppsView
	read(t, l.a.call("GET", l.appsPath(""), nil, nil, 200), &view)
	if len(view.SwarmNetworks) != 1 || view.SwarmNetworks[0].Name != "media-net" || view.SwarmNetworks[0].State != protocol.AppSwarmNetworkReady {
		t.Fatalf("unexpected swarm networks view: %+v", view.SwarmNetworks)
	}

	// Auth & permission checks: unauthenticated (401), CSRF (403), viewer/app.operate (403),
	// app.manage allowed on POST create (202) but refused on DELETE remove (403), out-of-scope (404),
	// app.delete allowed on DELETE remove (202).
	(&testClient{t: t, c: l.a.c}).call("POST", createPath, body, nil, 401)
	(&testClient{t: t, c: l.a.c, cookie: l.a.cookie, csrf: "bad"}).call("POST", createPath, body, nil, 403)
	for _, client := range []*testClient{
		scopedAccessClient(t, l.a, "viewer", false, viewerAt(accessScope{ClusterID: l.master.cluster})),
		scopedAccessClient(t, l.a, "app-operator", false, accessEntry{Scope: accessScope{ClusterID: l.master.cluster}, Permissions: withRequirements("app.operate")}),
	} {
		client.call("POST", createPath, body, nil, 403)
		client.call("DELETE", removePath, map[string]any{"request_id": "scoped-rm", "expected_generation": 4}, nil, 403)
	}
	otherCluster := scopedAccessClient(t, l.a, "other-mgr", false, accessEntry{Scope: accessScope{ClusterID: "cluster-other"}, Permissions: withRequirements("app.delete")})
	otherCluster.call("POST", createPath, body, nil, 404)
	otherCluster.call("DELETE", removePath, map[string]any{"request_id": "other-rm", "expected_generation": 4}, nil, 404)

	// Invalid input returns 400 (including read-only created_at and unsupported IPv6/aux fields).
	for _, bad := range []map[string]any{
		{"request_id": "bad-1", "name": "nex-apps"},
		{"request_id": "bad-2", "name": "Bad Name!"},
		{"request_id": "bad-3", "name": "ok-net", "gateway": "10.50.0.1"},
		{"request_id": "bad-4", "name": "ok-net", "mtu": 100},
		{"request_id": "bad-5", "name": "ok-net", "labels": map[string]string{"nex.bad": "1"}},
		{"request_id": "bad-6", "name": "ok-net", "created_at": "2026-11-28T00:00:00Z"},
		{"request_id": "bad-7", "name": "ok-net", "subnet": "127.0.0.0/24"},
	} {
		l.a.call("POST", createPath, bad, nil, 400)
	}
	l.a.call("DELETE", l.appsPath("/swarm-networks/not-a-uuid"), map[string]any{"request_id": "bad-rm"}, nil, 400)

	// Scoped app.manage may create custom Swarm networks (202), but cannot delete them (403).
	mgr := scopedAccessClient(t, l.a, "app-mgr", false, accessEntry{Scope: accessScope{ClusterID: l.master.cluster}, Permissions: withRequirements("app.manage")})
	var op protocol.Operation
	read(t, mgr.call("POST", createPath, body, nil, 202), &op)
	cmds := l.send(&l.master, nil).Commands
	if len(cmds) != 1 || cmds[0].Kind != protocol.AppsSwarmNetworkCreateKind || cmds[0].Apps == nil || cmds[0].Apps.SwarmNetwork == nil ||
		cmds[0].Apps.SwarmNetwork.Name != "media-net" || !cmds[0].Apps.SwarmNetwork.Internal || cmds[0].Apps.SwarmNetwork.MTU != 1400 {
		t.Fatalf("unexpected create command: %+v", cmds)
	}
	l.send(&l.master, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: op.ID, Status: "succeeded"}}
	})

	mgr.call("DELETE", removePath, map[string]any{"request_id": "mgr-rm-forbidden", "expected_generation": 5}, nil, 403)

	// Scoped app.delete (dangerous) may remove custom Swarm networks (202).
	deleter := scopedAccessClient(t, l.a, "app-del", false, accessEntry{Scope: accessScope{ClusterID: l.master.cluster}, Permissions: withRequirements("app.delete")})
	read(t, deleter.call("DELETE", removePath, map[string]any{"request_id": "swarm-net-remove", "expected_generation": 5}, nil, 202), &op)
	cmds = l.send(&l.master, nil).Commands
	if len(cmds) != 1 || cmds[0].Kind != protocol.AppsSwarmNetworkRemoveKind || cmds[0].Apps == nil || cmds[0].Apps.SwarmNetworkID != netID || cmds[0].Apps.ExpectedGeneration != 5 {
		t.Fatalf("unexpected remove command: %+v", cmds)
	}
	l.send(&l.master, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: op.ID, Status: "succeeded"}}
	})

	// PATCH app settings distinguishes omitted swarm_networks (SwarmNetworksSet=false for older
	// clients) from explicit empty [] (SwarmNetworksSet=true to detach all custom Swarm networks).
	appID := "11111111-1111-4111-8111-111111111111"
	read(t, mgr.call("PATCH", l.appsPath("/"+appID), map[string]any{
		"request_id":        "legacy-patch",
		"expected_revision": 1,
		"settings":          map[string]any{"name": "MyApp", "copies": 1},
	}, nil, 202), &op)
	cmds = l.send(&l.master, nil).Commands
	if len(cmds) != 1 || cmds[0].Apps == nil || cmds[0].Apps.SwarmNetworksSet {
		t.Fatalf("expected omitted swarm_networks to keep SwarmNetworksSet=false, got %+v", cmds)
	}
	l.send(&l.master, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: op.ID, Status: "succeeded"}}
	})

	read(t, mgr.call("PATCH", l.appsPath("/"+appID), map[string]any{
		"request_id":        "explicit-detach-patch",
		"expected_revision": 2,
		"settings":          map[string]any{"name": "MyApp", "copies": 1, "primary_network": "host", "swarm_networks": []any{}},
	}, nil, 202), &op)
	cmds = l.send(&l.master, nil).Commands
	if len(cmds) != 1 || cmds[0].Apps == nil || !cmds[0].Apps.SwarmNetworksSet {
		t.Fatalf("expected explicit empty swarm_networks to set SwarmNetworksSet=true, got %+v", cmds)
	}
}

func TestAppsSwarmNetworksLegacyPrimaryValidation(t *testing.T) {
	l := newAppsLab(t)
	l.send(&l.master, nil)
	const networkID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	const primaryProblem = "the primary network must be host or an attached network"
	settings := map[string]any{"name": "Feeds", "copies": 1, "primary_network": networkID}
	for _, mutation := range []struct{ method, path, kind string }{
		{"PATCH", l.appsPath("/" + labAppID), protocol.AppUpdateKind},
		{"POST", l.appsPath("/" + labAppID + "/reinstall"), protocol.AppReinstallKind},
	} {
		body := map[string]any{"request_id": "legacy-" + mutation.kind, "settings": settings}
		if mutation.kind == protocol.AppUpdateKind {
			body["expected_revision"] = 2
		}
		var op protocol.Operation
		read(t, l.a.call(mutation.method, mutation.path, body, nil, 202), &op)
		cmds := l.send(&l.master, nil).Commands
		if len(cmds) != 1 || cmds[0].Kind != mutation.kind || cmds[0].Apps == nil || cmds[0].Apps.Settings == nil || cmds[0].Apps.SwarmNetworksSet || cmds[0].Apps.Settings.PrimaryNetwork != networkID {
			t.Fatalf("unexpected relayed command: %+v", cmds)
		}
		l.send(&l.master, func(r *protocol.ReportRequest) {
			r.Results = []protocol.Result{{OperationID: op.ID, Status: "succeeded"}}
		})
		body["request_id"] = "detach-" + mutation.kind
		settings["swarm_networks"] = []any{}
		w := l.a.call(mutation.method, mutation.path, body, nil, 400)
		if !strings.Contains(w.Body.String(), primaryProblem) {
			t.Fatal(w.Body.String())
		}
		delete(settings, "swarm_networks")
	}
	w := l.a.call("POST", l.appsPath(""), map[string]any{
		"request_id": "install-without-attachment", "source": map[string]string{"kind": "custom"},
		"compose": "services:\n  web:\n    image: nginx:1.27\n", "settings": settings,
	}, nil, 400)
	if !strings.Contains(w.Body.String(), primaryProblem) {
		t.Fatal(w.Body.String())
	}
}

func TestAppBackupCommandsRelayToTheMaster(t *testing.T) {
	l := newAppsLab(t)
	cluster := "/api/v1/clusters/" + l.master.cluster
	cases := []struct {
		path, kind, name string
		body, invalid    map[string]any
		check            func(protocol.Command) bool
	}{
		{l.appsPath("/" + labAppID + "/backup"), protocol.BackupKindAppBackupNow, labAppID,
			map[string]any{"repository_id": "repo-1", "consistency": "stopped", "folders": map[string]bool{"DATA": true}},
			map[string]any{"repository_id": "repo-1", "consistency": "quiesced"},
			func(c protocol.Command) bool {
				return reflect.DeepEqual(c.AppBackup, &protocol.AppBackupNowRequest{AppID: labAppID, RepositoryID: "repo-1", Consistency: "stopped", Folders: map[string]bool{"DATA": true}})
			}},
		{cluster + "/app-restore-replace", protocol.BackupKindAppRestoreReplace, labAppID,
			map[string]any{"app_id": labAppID, "repository_id": "repo-1", "recovery_point_id": "point-1", "confirm_replace": true},
			map[string]any{"app_id": labAppID, "repository_id": "repo-1", "recovery_point_id": "point-1"},
			func(c protocol.Command) bool {
				return reflect.DeepEqual(c.AppRestoreReplace, &protocol.AppRestoreReplaceRequest{AppID: labAppID, RepositoryID: "repo-1", RecoveryPointID: "point-1", ConfirmReplace: true})
			}},
		{cluster + "/app-restore-recreate", protocol.BackupKindAppRestoreRecreate, "point-1",
			map[string]any{"repository_id": "repo-1", "recovery_point_id": "point-1", "host_id": l.member.id, "name": "Feeds again", "keep_data": []string{"DATA"}, "confirm_foreign_cluster": true},
			map[string]any{"repository_id": "repo-1", "recovery_point_id": "point-1", "keep_data": []string{"DATA", "data"}},
			func(c protocol.Command) bool {
				return reflect.DeepEqual(c.AppRestoreRecreate, &protocol.AppRestoreRecreateRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1", HostID: l.member.id, Name: "Feeds again", KeepData: []string{"DATA"}, ConfirmForeignCluster: true})
			}},
	}
	viewer := scopedAccessClient(t, l.a, "viewer", false, viewerAt(accessScope{ClusterID: l.master.cluster}))
	operator := scopedAccessClient(t, l.a, "operator", false, operatorAt(accessScope{ClusterID: l.master.cluster}))
	for _, tc := range cases {
		requestID := "request-" + tc.kind
		body := map[string]any{"request_id": requestID}
		for k, v := range tc.body {
			body[k] = v
		}
		(&testClient{t: t, c: l.a.c}).call("POST", tc.path, body, nil, 401)
		(&testClient{t: t, c: l.a.c, cookie: l.a.cookie, csrf: "not-the-token"}).call("POST", tc.path, body, nil, 403)
		viewer.call("POST", tc.path, body, nil, 403)
		operator.call("POST", tc.path, body, nil, 403)
		l.a.call("POST", tc.path, tc.body, nil, 400) // no request_id
		tc.invalid["request_id"] = "invalid-" + tc.kind
		l.a.call("POST", tc.path, tc.invalid, nil, 400)
		l.a.call("POST", tc.path, map[string]any{"request_id": "unknown-field", "repository_id": "repo-1", "point": "x"}, nil, 400)
		var queued, replay struct{ Operation protocol.Operation }
		read(t, l.a.call("POST", tc.path, body, nil, 202), &queued)
		read(t, l.a.call("POST", tc.path, body, nil, 200), &replay)
		// The request ID is Core's operation ID: Core's run record makes a resend idempotent.
		if op := queued.Operation; op.ID != requestID || replay.Operation.ID != op.ID || op.Kind != tc.kind || op.HostID != l.master.id || op.Status != "queued" {
			t.Fatalf("%s: queued %+v replay %+v", tc.kind, queued, replay)
		}
		changed := map[string]any{"request_id": requestID}
		for k, v := range tc.body {
			changed[k] = v
		}
		changed["repository_id"] = "repo-2"
		l.a.call("POST", tc.path, changed, nil, 409)
		cmds := l.send(&l.master, nil).Commands
		if len(cmds) != 1 || cmds[0].Kind != tc.kind || cmds[0].OperationID != requestID || !tc.check(cmds[0]) {
			t.Fatalf("%s: commands %+v", tc.kind, cmds)
		}
		// Core reports a restore it retries as needing attention first, then its outcome.
		for _, status := range []string{"needs_attention", "succeeded"} {
			l.send(&l.master, func(r *protocol.ReportRequest) {
				r.Results = []protocol.Result{{OperationID: requestID, Status: status, ObservedAt: time.Now().UTC()}}
			})
			var got string
			l.a.c.db.QueryRow("SELECT status FROM operations WHERE id=?", requestID).Scan(&got)
			if got != status {
				t.Fatalf("%s: operation %s after Core reported %s", tc.kind, got, status)
			}
		}
		var name string
		l.a.c.db.QueryRow("SELECT name FROM managed_resources WHERE operation_id=?", requestID).Scan(&name)
		if name != tc.name {
			t.Fatalf("%s: named %q", tc.kind, name)
		}
	}
	l.a.call("POST", cluster+"/app-restore-replace", map[string]any{"request_id": "point-1", "app_id": labAppID, "repository_id": "repo-1", "recovery_point_id": "point-1", "confirm_replace": true}, nil, 400)
	l.a.call("POST", "/api/v1/clusters/missing/app-restore-replace", map[string]any{"request_id": "missing", "app_id": labAppID, "repository_id": "repo-1", "recovery_point_id": "point-1", "confirm_replace": true}, nil, 404)
}

func TestAppBackupTaskNamesRequestedAndAdoptedTargets(t *testing.T) {
	l := newAppsLab(t)
	l.a.call("POST", l.appsPath("/"+labAppID+"/backup"), map[string]string{"request_id": "requested-backup", "repository_id": "repo-1"}, nil, 202)
	l.send(&l.master, func(r *protocol.ReportRequest) {
		r.Inventory.Managed.Outcomes = []protocol.ManagedOutcome{{
			OperationID: "recovered-backup", Kind: protocol.BackupKindAppBackupNow, ID: labAppID, Status: "queued",
		}}
	})
	var tasks []protocol.Operation
	read(t, l.a.call("GET", "/api/v1/operations", nil, nil, 200), &tasks)
	want := map[string]bool{"requested-backup": true, adoptedBackupOperationID(l.master.id, "recovered-backup"): true}
	for _, task := range tasks {
		if want[task.ID] {
			if task.AppID != labAppID || task.AppName != "Feeds" {
				t.Fatalf("backup target: %#v", task)
			}
			delete(want, task.ID)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing backup tasks: %v", want)
	}
}

// Back up now relays its folders as sent: Core refuses one the application does not map.
func TestAppBackupNowRelaysTheRequestToCore(t *testing.T) {
	l := newAppsLab(t)
	l.a.call("POST", l.appsPath("/"+labAppID+"/backup"), map[string]any{"request_id": "relay", "repository_id": "repo-1", "folders": map[string]bool{"DATA": true, "MEDIA": false}}, nil, 202)
	var command string
	l.a.c.db.QueryRow("SELECT command FROM managed_resources WHERE operation_id=?", "relay").Scan(&command)
	if !strings.Contains(command, `"MEDIA":false`) {
		t.Fatalf("command = %s", command)
	}
}

func TestAppBackupReadsReturnCoresAnswer(t *testing.T) {
	l := newAppsLab(t)
	folders := []protocol.AppBackupFolder{{Variable: "DATA", ContainerPath: "/data", Storage: protocol.AppStorageHost, HostID: l.master.id, Size: 4096},
		{Variable: "MEDIA", Storage: protocol.BackupAppStorageShare, StorageID: "share-1", StorageName: "media", Path: "library", OperatorPath: true,
			SharedWith: []protocol.AppBackupFolderShare{{AppID: "1b5f3c1e-6a2d-4f0e-9c1b-2d3e4f5a6b7c", AppName: "Movies", Variable: "MOVIES"}}, SizeUnknown: true}}
	w := l.ask("GET", l.appsPath("/"+labAppID+"/backup-folders"), nil, func(request protocol.ClusterRequest) protocol.ClusterResult {
		if request.Action != protocol.AppsRequestBackupFolders || request.HostID != l.master.id || *request.Apps != (protocol.AppsQuery{ApplicationID: labAppID}) {
			t.Errorf("unexpected request %+v", request)
		}
		return appsAnswer(request, protocol.AppsAnswer{BackupFolders: folders})
	})
	var gotFolders []protocol.AppBackupFolder
	read(t, w, &gotFolders)
	if w.Code != 200 || !reflect.DeepEqual(gotFolders, folders) {
		t.Fatalf("folders: %d %+v", w.Code, gotFolders)
	}
	w = l.ask("GET", l.appsPath("/"+labAppID+"/backup-folders"), nil, func(request protocol.ClusterRequest) protocol.ClusterResult {
		return appsAnswer(request, protocol.AppsAnswer{})
	})
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("no folders: %d %s", w.Code, w.Body.String())
	}
	l.a.call("GET", l.appsPath("/not-an-app/backup-folders"), nil, nil, 400)

	recreate := &protocol.AppRestoreRecreateRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1", HostID: l.member.id}
	point := protocol.AppBackupPoint{Application: protocol.Application{ID: labAppID, Settings: protocol.AppSettings{Name: "Feeds"}}, CapturedAt: time.Now().UTC().Truncate(time.Second),
		Consistency: protocol.BackupCaptureStopped, Restore: []protocol.AppRestoreFolder{{Variable: "DATA", Action: protocol.AppRestoreNew, Storage: protocol.AppStorageHost, HostID: l.member.id, KeptOnUnknown: []string{l.master.id}}},
		ForeignCluster: true, Refusal: "the recovery point is from another cluster; confirm that cluster no longer runs the application"}
	w = l.ask("POST", l.appsPath("/backup-point"), map[string]any{"repository_id": "repo-1", "recovery_point_id": "point-1", "recreate": recreate}, func(request protocol.ClusterRequest) protocol.ClusterResult {
		if request.Action != protocol.AppsRequestBackupPoint || request.Apps.RecoveryPointID != "point-1" || !reflect.DeepEqual(request.Apps.Recreate, recreate) {
			t.Errorf("unexpected request %+v", request)
		}
		return appsAnswer(request, protocol.AppsAnswer{BackupPoint: &point})
	})
	var gotPoint protocol.AppBackupPoint
	read(t, w, &gotPoint)
	if w.Code != 200 || !reflect.DeepEqual(gotPoint, point) {
		t.Fatalf("point: %d %+v", w.Code, gotPoint)
	}
	w = l.ask("POST", l.appsPath("/backup-point"), map[string]any{"repository_id": "repo-1", "recovery_point_id": "point-1", "application_id": labAppID}, func(request protocol.ClusterRequest) protocol.ClusterResult {
		return protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "failed", Error: "the recovery point is not one of this application's", ObservedAt: time.Now().UTC()}
	})
	if w.Code != 409 || !strings.Contains(w.Body.String(), "not one of this application's") {
		t.Fatalf("refusal: %d %s", w.Code, w.Body.String())
	}
	// A replace preview names the application, a recreate preview its choices: never both.
	l.a.call("POST", l.appsPath("/backup-point"), map[string]any{"repository_id": "repo-1", "recovery_point_id": "point-1", "application_id": labAppID, "recreate": recreate}, nil, 400)
	l.a.call("POST", l.appsPath("/backup-point"), map[string]any{"repository_id": "repo-1"}, nil, 400)

	// An answer carrying something other than what was asked is dropped.
	if appsResultValid(protocol.AppsRequestBackupFolders, appsAnswer(protocol.ClusterRequest{}, protocol.AppsAnswer{BackupFolders: folders, BackupPoint: &point})) ||
		appsResultValid(protocol.AppsRequestBackupPoint, appsAnswer(protocol.ClusterRequest{}, protocol.AppsAnswer{BackupFolders: folders})) ||
		appsResultValid(protocol.AppsRequestLogs, appsAnswer(protocol.ClusterRequest{}, protocol.AppsAnswer{BackupFolders: folders})) ||
		appsResultValid(protocol.AppsRequestBackupFolders, appsAnswer(protocol.ClusterRequest{}, protocol.AppsAnswer{BackupFolders: make([]protocol.AppBackupFolder, 129)})) ||
		appsResultValid(protocol.AppsRequestBackupFolders, appsAnswer(protocol.ClusterRequest{}, protocol.AppsAnswer{BackupFolders: []protocol.AppBackupFolder{{Variable: "MOVIES", SharedWith: make([]protocol.AppBackupFolderShare, 129)}}})) {
		t.Fatal("a mismatched answer was accepted")
	}
	viewer := scopedAccessClient(t, l.a, "viewer", false, viewerAt(accessScope{ClusterID: l.master.cluster}))
	viewer.call("GET", l.appsPath("/"+labAppID+"/backup-folders"), nil, nil, 403)
	var rows int
	l.a.c.db.QueryRow("SELECT count(*) FROM managed_resources").Scan(&rows)
	if rows != 0 {
		t.Fatalf("reads stored %d rows", rows)
	}
}

// A fresh Controller, with no history of its own, lists the master's application jobs, runs and
// recovery points.
func TestFreshControllerListsApplicationBackupsFromTheMaster(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	cert := certificate(t, master.CertificatePEM)
	policy := protocol.BackupPolicy{ID: "policy-apps", ScheduleID: "policy-apps", ClusterID: cluster, Name: "Apps nightly", Enabled: true, RepositoryID: "repo-1",
		CaptureMode: protocol.BackupCaptureAuto, TimeZone: "UTC", Rule: protocol.BackupScheduleRule{Frequency: "daily", Hour: 2}, Retention: protocol.BackupRetention{KeepLatest: 7},
		Apps: []protocol.BackupPolicyApp{{AppID: labAppID, Folders: map[string]bool{"DATA": true}, CaptureMode: protocol.BackupCaptureStopped}}, Revision: 1}
	managed := hostDefaults(master.HostID)
	managed.BackupPolicies, managed.BackupPoliciesReported = []protocol.BackupPolicy{policy}, true
	managed.Membership = &protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 1, Members: []protocol.ClusterMember{
		{HostID: master.HostID, Hostname: master.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}}}
	sequence := uint64(0)
	report := func() protocol.ReportResponse {
		sequence++
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence,
			Inventory: &protocol.Inventory{Hostname: "core", Managed: managed}})
	}
	report()
	var policies []protocol.BackupPolicy
	read(t, a.call("GET", "/api/v1/clusters/"+cluster+"/backup-policies", nil, nil, 200), &policies)
	if len(policies) != 1 || !reflect.DeepEqual(policies[0].Apps, policy.Apps) {
		t.Fatalf("policies %+v", policies)
	}

	now := time.Now().UTC().Truncate(time.Second)
	run := protocol.BackupRun{OperationID: "app-run-1", Kind: protocol.BackupKindAppBackupNow, ClusterID: cluster, AppID: labAppID, HostID: master.HostID,
		RepositoryID: "repo-1", RecoveryPointID: "app-run-1", PointPath: "lab/" + cluster + "/apps/feeds/app-run-1", CaptureMode: protocol.BackupCaptureStopped,
		AppFolders: map[string]bool{"DATA": true}, AppSkipped: map[string]string{"MEDIA": protocol.BackupAppSkipUndecided}, AppStoppedSeconds: 12,
		Stage: "settled", Status: "succeeded", CreatedAt: now}
	runs, _ := json.Marshal(protocol.BackupRunPage{Generation: strings.Repeat("a", 64), Total: 1, Items: []protocol.BackupRun{run}})
	relay, done := startStatsRelay(t, a, master.HostID, report, "/api/v1/clusters/"+cluster+"/backup-runs")
	relay.answer(200, string(runs))
	var runPage protocol.BackupRunPage
	read(t, relay.result(done, 200), &runPage)
	if len(runPage.Items) != 1 || !reflect.DeepEqual(runPage.Items[0], run) {
		t.Fatalf("runs %+v", runPage)
	}

	point := protocol.BackupRecoveryPoint{ID: "app-run-1", RepositoryID: "repo-1", ClusterID: cluster, SourceKind: protocol.BackupSourceApp, SourceAppID: labAppID,
		SourceAppName: "Feeds", Path: run.PointPath, CapturedAt: now, Consistency: protocol.BackupCaptureStopped, ManifestSHA256: strings.Repeat("b", 64)}
	points, _ := json.Marshal(protocol.BackupCatalogPage{Generation: strings.Repeat("a", 64), Total: 1, Items: []protocol.BackupRecoveryPoint{point}})
	done = relay.query("/api/v1/clusters/" + cluster + "/backup-catalog")
	relay.answer(200, string(points))
	var pointPage protocol.BackupCatalogPage
	read(t, relay.result(done, 200), &pointPage)
	if len(pointPage.Items) != 1 || !reflect.DeepEqual(pointPage.Items[0], point) {
		t.Fatalf("points %+v", pointPage)
	}
	// The host's default storage and network mirrors are its only rows.
	var rows int
	a.c.db.QueryRow("SELECT count(*) FROM managed_resources WHERE kind LIKE 'app%' OR kind LIKE 'backup%'").Scan(&rows)
	if rows != 0 {
		t.Fatalf("the Controller kept %d backup rows of its own", rows)
	}
}

// A job that backs up applications is relayed with its applications once the master offers them.
func TestBackupPolicyAppsRelayToACapableMaster(t *testing.T) {
	l := newAppsLab(t)
	path := "/api/v1/clusters/" + l.master.cluster + "/backup-policies"
	apps := []map[string]any{{"app_id": labAppID, "folders": map[string]bool{"DATA": true}, "capture_mode": "stopped"}}
	body := map[string]any{"request_id": "app-job", "name": "Apps", "enabled": true, "repository_id": "repo-1", "time_zone": "UTC",
		"rule": map[string]any{"frequency": "daily", "hour": 2, "minute": 0}, "retention": map[string]any{"keep_latest": 7}, "apps": apps}
	l.a.call("POST", path, body, nil, 202)
	cmds := l.send(&l.master, nil).Commands
	want := []protocol.BackupPolicyApp{{AppID: labAppID, Folders: map[string]bool{"DATA": true}, CaptureMode: protocol.BackupCaptureStopped}}
	if len(cmds) != 1 || cmds[0].Kind != "backup-policy-upsert" || cmds[0].BackupPolicy == nil || !reflect.DeepEqual(cmds[0].BackupPolicy.Apps, want) || len(cmds[0].BackupPolicy.VMIDs) != 0 {
		t.Fatalf("commands %+v", cmds)
	}
	apps[0]["capture_mode"] = "quiesced"
	body["request_id"] = "quiesced-app-job"
	l.a.call("POST", path, body, nil, 400)
}
