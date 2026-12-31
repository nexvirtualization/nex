// SPDX-License-Identifier: AGPL-3.0-only
package demo

import (
	"bytes"
	"encoding/json"
	"image/png"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
)

// get decodes a demo answer strictly, so a fixture field the contract does not have fails.
func get[T any](t *testing.T, s *Server, cookie *http.Cookie, path string) T {
	t.Helper()
	w := request(s, "GET", path, "", cookie, nil)
	if w.Code != 200 {
		t.Fatalf("GET %s: %d %s", path, w.Code, w.Body.String())
	}
	var v T
	decoder := json.NewDecoder(w.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&v); err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	return v
}

type testAppsView struct {
	ClusterID  string `json:"cluster_id"`
	Connection string `json:"connection"`
	Stale      bool   `json:"stale"`
	ObservedAt string `json:"observed_at,omitempty"`
	protocol.AppsReport
}

// The applications report shows every state a review needs, and only what Core could report.
func TestAppsReportSatisfiesCoreContract(t *testing.T) {
	s := testServer(t)
	cookie, _ := login(t, s)
	view := get[testAppsView](t, s, cookie, "/api/v1/clusters/"+appsCluster+"/apps")
	if view.Stale || !view.Orchestration || len(view.Hosts) != 5 {
		t.Fatalf("report header: %+v", view)
	}
	ready := map[string]bool{}
	for _, h := range view.Hosts {
		ready[h.HostID] = h.Enabled && h.Node == protocol.AppNodeReady
	}
	states, kinds := map[string]bool{}, map[string]bool{}
	spread, rebalance, update := false, false, false
	for _, a := range view.Applications {
		app := a.Application
		if !protocol.ValidAppID(app.ID) || app.Settings.Valid() != nil {
			t.Fatalf("%s cannot be recorded by Core: %v", app.Settings.Name, app.Settings.Valid())
		}
		if app.Source.Kind == protocol.AppSourceCatalogue {
			if _, ok := demoPackageByID(app.Source.AppID); !ok {
				t.Fatalf("%s comes from no catalogue package", app.Settings.Name)
			}
		}
		// An update offered is the catalogue entry's newer version, so the entry never shows the installed one.
		if a.UpdateDigest != "" {
			p, _ := demoPackageByID(app.Source.AppID)
			if a.UpdateVersion != p.version || a.UpdateDigest != p.digest() || app.Source.Version == p.version || app.Source.Digest == p.digest() {
				t.Fatalf("%s runs %s and is offered %s; its catalogue entry is %s", app.Settings.Name, app.Source.Version, a.UpdateVersion, p.version)
			}
		}
		states[a.State] = true
		rebalance = rebalance || a.Rebalance
		update = update || a.UpdateDigest != ""
		if a.Running != len(a.Copies) || a.Running > a.Wanted && a.State != protocol.AppStateStopped {
			t.Fatalf("%s runs %d of %d with %d copies", app.Settings.Name, a.Running, a.Wanted, len(a.Copies))
		}
		hosts := map[string]bool{}
		for _, c := range a.Copies {
			if !ready[c.HostID] || !slices.Contains(a.Hosts, c.HostID) || !slices.Contains([]string{"", protocol.AppHealthStarting, protocol.AppHealthHealthy}, c.Health) {
				t.Fatalf("%s copy %+v", app.Settings.Name, c)
			}
			hosts[c.HostID] = true
		}
		spread = spread || len(hosts) > 2
		if len(a.Events) > protocol.AppMaxEvents || !slices.IsSortedFunc(a.Events, func(x, y protocol.AppEvent) int { return x.At.Compare(y.At) }) {
			t.Fatalf("%s events are not newest last: %+v", app.Settings.Name, a.Events)
		}
		for _, e := range a.Events {
			kinds[e.Kind] = true
		}
	}
	for _, state := range []string{protocol.AppStateRunning, protocol.AppStateStopped, protocol.AppStateDegraded, protocol.AppStateStarting} {
		if !states[state] {
			t.Errorf("no application is %s", state)
		}
	}
	keptCustom := slices.ContainsFunc(view.Kept, func(k protocol.AppKept) bool { return k.Application.Source.Kind == protocol.AppSourceCustom })
	if !spread || !rebalance || !update || len(kinds) < 5 || len(view.Kept) != 2 || !keptCustom {
		t.Fatalf("fixture variety: spread=%v rebalance=%v update=%v event kinds=%v kept=%d custom kept=%v", spread, rebalance, update, kinds, len(view.Kept), keptCustom)
	}
	// Every application task names its application, as the Controller fills it in.
	tasks := get[[]protocol.Operation](t, s, cookie, "/api/v1/operations")
	named := 0
	for _, op := range tasks {
		if !strings.HasPrefix(op.Kind, "app-") {
			continue
		}
		if op.AppName == "" || view.OperationApps[op.ID] == "" {
			t.Fatalf("task %s does not name its application", op.ID)
		}
		if op.AppID != "" {
			if op.AppID != view.OperationApps[op.ID] || !slices.ContainsFunc(view.Applications, func(a protocol.AppStatus) bool { return a.Application.ID == op.AppID }) {
				t.Fatalf("task %s names an application the report does not have", op.ID)
			}
			named++
		}
	}
	if named < len(view.Applications) {
		t.Fatalf("only %d application tasks carry an application ID", named)
	}
	// The other clusters have applications switched off on every host.
	if lab := get[testAppsView](t, s, cookie, "/api/v1/clusters/cluster-lab/apps"); len(lab.Hosts) != 3 || slices.ContainsFunc(lab.Hosts, func(h protocol.AppsHostStatus) bool { return h.Enabled }) {
		t.Fatalf("lab report: %+v", lab)
	}
}

func TestAppsCatalogueReferencesItsEntries(t *testing.T) {
	s := testServer(t)
	cookie, _ := login(t, s)
	catalogue := get[protocol.AppsCatalogue](t, s, cookie, "/api/v1/clusters/"+appsCluster+"/apps/catalogue")
	entries := map[string]protocol.CatalogueEntry{}
	for _, e := range catalogue.Entries {
		entries[e.AppID] = e
		if !slices.Contains(apps.Categories, e.Category) || e.Version == "" || e.Version == "latest" || len(e.PostInstall) > protocol.AppTextLimit {
			t.Fatalf("entry %s: category %q version %q", e.AppID, e.Category, e.Version)
		}
		for _, other := range e.WorksWith {
			if _, ok := demoPackageByID(other); !ok {
				t.Fatalf("%s works with unknown %s", e.AppID, other)
			}
		}
		for _, shot := range e.Screenshots {
			w := request(s, "GET", "/api/v1/clusters/"+appsCluster+"/apps/catalogue/official/"+e.AppID+"/"+shot, "", cookie, nil)
			if _, err := png.Decode(bytes.NewReader(w.Body.Bytes())); w.Code != 200 || w.Header().Get("Content-Type") != "image/png" || err != nil {
				t.Fatalf("screenshot %s/%s: %d %v", e.AppID, shot, w.Code, err)
			}
		}
	}
	if w := request(s, "GET", "/api/v1/clusters/"+appsCluster+"/apps/catalogue/official/atlas-wiki/screenshots/9.png", "", cookie, nil); w.Code != 404 {
		t.Fatalf("missing screenshot: %d", w.Code)
	}
	if w := request(s, "GET", "/api/v1/clusters/"+appsCluster+"/apps/catalogue/logos/official/atlas-wiki", "", cookie, nil); w.Code != 200 || w.Header().Get("Content-Type") != "image/svg+xml" || !strings.Contains(w.Body.String(), "<svg") {
		t.Fatalf("catalogue logo: %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	if w := request(s, "GET", "/api/v1/clusters/"+appsCluster+"/apps/catalogue/logos/official/no-such-app", "", cookie, nil); w.Code != 404 {
		t.Fatalf("missing catalogue logo: %d", w.Code)
	}
	if catalogue.Shelf == nil || len(catalogue.Sets) == 0 {
		t.Fatal("the catalogue needs a shelf and a set")
	}
	for _, id := range catalogue.Shelf.AppIDs {
		if _, ok := entries[id]; !ok {
			t.Fatalf("shelf names unknown %s", id)
		}
	}
	for _, set := range catalogue.Sets {
		for _, id := range set.AppIDs {
			if _, ok := entries[id]; !ok {
				t.Fatalf("set %s names unknown %s", set.ID, id)
			}
		}
		for _, folder := range set.Folders {
			for id, variable := range folder.Apps {
				p, _ := demoPackageByID(id)
				if !slices.Contains(set.AppIDs, id) || !slices.ContainsFunc(p.fields, func(f protocol.AppField) bool { return f.Variable == variable && f.Kind == protocol.AppFieldStorage }) {
					t.Fatalf("set %s folder %s: %s has no storage %s", set.ID, folder.ID, id, variable)
				}
			}
		}
	}
	if entries["arcade-retro"].Incompatible == "" {
		t.Fatal("one entry should be incompatible with the hosts")
	}
}

// Describe is a read asked with a POST: the demo answers it with a valid session and CSRF token,
// and still refuses every change.
func TestAppsDescribeIsAReadOnlyQuery(t *testing.T) {
	s := testServer(t)
	cookie, csrf := login(t, s)
	headers := map[string]string{"X-CSRF-Token": csrf, "Origin": "https://demo.example.com", "Content-Type": "application/json"}
	describe := func(cluster, body string) (int, protocol.AppForm) {
		w := request(s, "POST", "/api/v1/clusters/"+cluster+"/apps/describe", body, cookie, headers)
		var form protocol.AppForm
		if w.Code == 200 {
			if err := json.Unmarshal(w.Body.Bytes(), &form); err != nil {
				t.Fatal(err)
			}
		}
		return w.Code, form
	}
	for _, p := range demoPackages {
		code, form := describe(appsCluster, `{"catalogue_id":"official","app_id":"`+p.id+`"}`)
		if code != 200 || form.Name != p.name || form.Version != p.version || len(form.Runs) != len(p.services) || len(form.Hosts) != 5 {
			t.Fatalf("describe %s: %d %+v", p.id, code, form)
		}
		if len(p.scale) == 0 && !slices.ContainsFunc(form.CopiesBlockers, func(b protocol.AppCopiesBlocker) bool { return b.Code == protocol.AppCopiesNotScalable }) {
			t.Fatalf("%s runs one copy but says nothing", p.id)
		}
	}
	// Quill Docs' default port is the one Atlas Wiki publishes.
	if _, form := describe(appsCluster, `{"catalogue_id":"official","app_id":"quill-docs"}`); len(form.PortConflicts) != 1 || form.PortConflicts[0].AppName != "Atlas Wiki" || len(form.Problems) != 1 {
		t.Fatalf("port conflict: conflicts=%+v used=%v problems=%v addresses=%+v", form.PortConflicts, form.UsedPorts, form.Problems, form.Addresses)
	}
	// An extra port mapping on a port another application publishes is a conflict too.
	if _, form := describe(appsCluster, `{"catalogue_id":"official","app_id":"quill-docs"}`); len(form.PortConflicts) == 1 {
		taken := strconv.Itoa(form.PortConflicts[0].Published)
		_, form = describe(appsCluster, `{"catalogue_id":"official","app_id":"beacon-status","settings":{"name":"Beacon","copies":1,"advanced":{"ports":[{"service":"app","published":`+taken+`,"target":80}]}}}`)
		if !slices.ContainsFunc(form.PortConflicts, func(c protocol.AppPortConflict) bool {
			return strconv.Itoa(c.Published) == taken && c.AppName == "Atlas Wiki"
		}) {
			t.Fatalf("extra port conflict missed: %+v %v", form.PortConflicts, form.Problems)
		}
	}
	if _, form := describe(appsCluster, `{"catalogue_id":"official","app_id":"atlas-wiki","settings":{"name":"Wiki","copies":1,"answers":{"WEB_PORT":"99999","SESSION_KEY":"short"}}}`); len(form.Problems) != 2 || !strings.Contains(form.Problems[0], "64 hexadecimal digits") || !strings.Contains(form.Problems[1], "port from 1 to 65535") {
		t.Fatalf("validation problems: %v", form.Problems)
	}
	view := s.fixtures.apps.views[appsCluster]
	for _, a := range view.Applications {
		code, form := describe(appsCluster, `{"application_id":"`+a.Application.ID+`"}`)
		if code != 200 || form.Current == nil || form.Current.Name != a.Application.Settings.Name || form.Rendered == "" || len(form.PortConflicts) != 0 || form.Version != a.Application.Source.Version {
			t.Fatalf("describe %s: %d %+v", a.Application.Settings.Name, code, form)
		}
	}
	// A pasted file gets a fixed example form whose fields are an array, as the contract requires.
	if w := request(s, "POST", "/api/v1/clusters/"+appsCluster+"/apps/describe", `{"compose":"services: {}"}`, cookie, headers); w.Code != 200 || !strings.Contains(w.Body.String(), `"fields":[]`) {
		t.Fatalf("describe a pasted file: %d %s", w.Code, w.Body.String())
	}
	for _, k := range view.Kept {
		if code, form := describe(appsCluster, `{"application_id":"`+k.Application.ID+`"}`); code != 200 || form.Current == nil {
			t.Fatalf("describe kept %s: %d", k.Application.Settings.Name, code)
		}
	}
	if code, form := describe(appsCluster, `{"catalogue_id":"official","app_id":"lumen-media","settings":{"name":"Films","copies":1,"answers":{"HTTP_PORT":"8200"}}}`); code != 200 || !strings.Contains(form.Rendered, `"8200:8096/tcp"`) || len(form.Addresses) == 0 {
		t.Fatalf("describe with settings: %d %q %+v", code, form.Rendered, form.Addresses)
	}
	if code, form := describe(appsCluster, `{"catalogue_id":"official","app_id":"lumen-media","settings":{"name":"Films","copies":1,"primary_network":"`+appsCluster+`-network-1","networks":[{"network_id":"`+appsCluster+`-network-1","service":"server","mode":"static","address":"203.0.113.45/24","gateway":"203.0.113.1"}]}}`); code != 200 || len(form.Addresses) != 1 || form.Addresses[0].URL != "http://203.0.113.45:8096/" {
		t.Fatalf("describe with static network: %d %+v", code, form.Addresses)
	}
	for body, want := range map[string]int{`{"app_id":"atlas-wiki"}`: 400, `{"catalogue_id":"official","app_id":"atlas-wiki","unknown":1}`: 400, `{"catalogue_id":"official","app_id":"no-such-app"}`: 409} {
		if code, _ := describe(appsCluster, body); code != want {
			t.Fatalf("describe %s: %d, want %d", body, code, want)
		}
	}
	if w := request(s, "POST", "/api/v1/clusters/"+appsCluster+"/apps/describe", `{"catalogue_id":"official","app_id":"atlas-wiki"}`, cookie, map[string]string{"Origin": "https://demo.example.com"}); w.Code != 403 {
		t.Fatalf("describe without CSRF: %d", w.Code)
	}
	if w := request(s, "POST", "/api/v1/clusters/"+appsCluster+"/apps/describe", `{}`, nil, headers); w.Code != 401 {
		t.Fatalf("anonymous describe: %d", w.Code)
	}
	app := view.Applications[0].Application.ID
	for _, path := range []string{"/apps", "/apps/" + app + "/rebalance", "/apps/" + app + "/reinstall", "/apps/" + app + "/power", "/apps/" + app + "/logs/follow", "/apps/" + app + "/console", "/apps/backup-point", "/apps/catalogue/refresh"} {
		if w := request(s, "POST", "/api/v1/clusters/"+appsCluster+path, `{}`, cookie, headers); w.Code != 403 {
			t.Fatalf("POST %s was not refused: %d", path, w.Code)
		}
	}
}

func TestAppLogsFilterByServiceAndTime(t *testing.T) {
	s := testServer(t)
	cookie, _ := login(t, s)
	atlas := demoUUID("app:Atlas Wiki")
	logs := func(query string) []string {
		answer := get[map[string]string](t, s, cookie, "/api/v1/clusters/"+appsCluster+"/apps/"+atlas+"/logs?"+query)
		return strings.Split(strings.TrimSuffix(answer["logs"], "\n"), "\n")
	}
	all := logs("lines=1000")
	if len(all) != 160 {
		t.Fatalf("%d lines from four copies", len(all))
	}
	db := logs("lines=1000&service=db")
	if len(db) != 40 || slices.ContainsFunc(db, func(l string) bool { return !strings.Contains(l, "_db.") }) {
		t.Fatalf("service filter: %d lines", len(db))
	}
	if tail := logs("lines=5"); len(tail) != 5 || tail[4] != all[len(all)-1] {
		t.Fatalf("tail: %v", tail)
	}
	since := strings.Fields(all[100])[0]
	if newer := logs("lines=1000&since=" + url.QueryEscape(since)); len(newer) == 0 || len(newer) >= len(all) {
		t.Fatalf("since kept %d of %d lines", len(newer), len(all))
	}
	for _, query := range []string{"since=yesterday", "lines=0", "service=no/such"} {
		if w := request(s, "GET", "/api/v1/clusters/"+appsCluster+"/apps/"+atlas+"/logs?"+query, "", cookie, nil); w.Code != 400 {
			t.Fatalf("logs?%s: %d", query, w.Code)
		}
	}
}

func TestAppUsageAndHistoryFollowCopies(t *testing.T) {
	s := testServer(t)
	cookie, csrf := login(t, s)
	atlas := s.fixtures.apps.views[appsCluster].Applications[0]
	usage := get[protocol.AppsUsage](t, s, cookie, "/api/v1/hosts/"+appsCluster+"-host-1/apps/usage")
	if !slices.ContainsFunc(usage.Containers, func(c protocol.AppContainerUsage) bool {
		return c.Stack == atlas.Application.StackName() && c.Service == "web" && c.Slot > 0
	}) {
		t.Fatalf("host 1 usage misses Atlas Wiki: %+v", usage.Containers)
	}
	if idle := get[protocol.AppsUsage](t, s, cookie, "/api/v1/hosts/cluster-lab-host-1/apps/usage"); len(idle.Containers) != 0 || !idle.ObservedAt.IsZero() {
		t.Fatalf("an idle host reports copies: %+v", idle)
	}
	base := "/api/v1/hosts/" + appsCluster + "-host-1/apps/" + atlas.Application.ID + "/stats?range="
	history := get[protocol.StatsHistory](t, s, cookie, base+"24h")
	if history.Object != "app" || history.StepSeconds != 60 || len(history.Series) == 0 || len(history.Series[0].Values) != protocol.StatsRanges["24h"].Points {
		t.Fatalf("history shape: %+v", history)
	}
	for path, want := range map[string]int{base + "live": 400, base + "week": 400, "/api/v1/hosts/" + appsCluster + "-host-5/apps/" + atlas.Application.ID + "/stats?range=10m": 404} {
		if w := request(s, "GET", path, "", cookie, nil); w.Code != want {
			t.Fatalf("%s: %d, want %d", path, w.Code, want)
		}
	}
	// The File Browser lists folders and opens nothing.
	headers := map[string]string{"X-CSRF-Token": csrf, "Origin": "https://demo.example.com", "Content-Type": "application/json"}
	lumen := "/api/v1/clusters/" + appsCluster + "/apps/" + demoUUID("app:Lumen Media") + "/files"
	files := func(body string) (int, protocol.AppFilesResult) {
		w := request(s, "POST", lumen, body, cookie, headers)
		var result protocol.AppFilesResult
		json.Unmarshal(w.Body.Bytes(), &result)
		return w.Code, result
	}
	if code, r := files(`{"operation":"volumes"}`); code != 200 || !slices.Equal(r.Volumes, []string{"CONFIG", "MEDIA"}) {
		t.Fatalf("volumes: %d %v", code, r.Volumes)
	}
	if code, r := files(`{"operation":"list","volume":"CONFIG","path":"config"}`); code != 200 || len(r.Entries) != 1 {
		t.Fatalf("list: %d %v", code, r.Entries)
	}
	for _, body := range []string{`{"operation":"read","volume":"CONFIG","path":"settings.yaml"}`, `{"operation":"delete","volume":"CONFIG","path":"settings.yaml","identity":"fictional"}`} {
		if code, _ := files(body); code != 403 {
			t.Fatalf("%s: %d", body, code)
		}
	}
	if folders := get[[]protocol.AppBackupFolder](t, s, cookie, "/api/v1/clusters/"+appsCluster+"/apps/"+demoUUID("app:Lumen Media")+"/backup-folders"); len(folders) != 2 || folders[0].HostID == "" {
		t.Fatalf("backup folders: %+v", folders)
	}
}

func TestMapUsageDemo(t *testing.T) {
	s := testServer(t)
	cookie, _ := login(t, s)
	summary := get[protocol.ApplicationUsageSummary](t, s, cookie, "/api/v1/clusters/"+appsCluster+"/apps/usage")
	app := s.fixtures.apps.views[appsCluster].Applications[0]
	u := summary.Applications[app.Application.ID]
	if summary.ClusterID != appsCluster || u.MemoryUsedBytes == nil || *u.MemoryUsedBytes == 0 || !u.ValidUntil.After(u.ObservedAt) {
		t.Fatal(summary)
	}
}
