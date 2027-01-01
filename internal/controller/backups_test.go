// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestBackupCancelRelaysToExecutingMember(t *testing.T) {
	l := newEvacuationLab(t)
	path := "/api/v1/hosts/" + l.member.id + "/backup-runs/run-1/cancel"
	operator := scopedAccessClient(t, l.a, "stopper", false, accessEntry{
		Scope: accessScope{ClusterID: l.master.cluster}, Permissions: withRequirements("backup.cancel"),
	})
	seen := map[string]bool{}
	for _, test := range []struct {
		message string
		status  int
	}{{"", 202}, {"", 202}, {protocol.BackupCancelUnknown, 404}, {"The backup has already finished.", 409}} {
		response := l.broker(operator, &l.member, "POST", path, struct{}{}, func(request protocol.ClusterRequest) protocol.ClusterResult {
			if request.Valid() != nil || request.Action != protocol.BackupCancelAction || request.HostID != l.member.id ||
				request.ClusterID != l.master.cluster || request.BackupOperationID != "run-1" || seen[request.RequestID] || request.RequestID == "run-1" {
				t.Fatalf("bad cancellation request %+v", request)
			}
			seen[request.RequestID] = true
			reply := protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID,
				Status: "failed", Error: "forged refusal", ObservedAt: time.Now().UTC()}
			// A different sender, a different cluster and a response to another action cannot settle the request.
			l.a.c.completeClusterResults(l.master.id, []protocol.ClusterResult{reply})
			foreign := reply
			foreign.ClusterID = "another-cluster"
			l.a.c.completeClusterResults(l.member.id, []protocol.ClusterResult{foreign, labInvitation(request)})
			reply.Error = test.message
			if reply.Error == "" {
				reply.Status = "succeeded"
			}
			return reply
		})
		if response.Code != test.status {
			t.Fatalf("cancel got %d %s, want %d", response.Code, response.Body, test.status)
		}
		if response.Code == 202 {
			var accepted map[string]string
			read(t, response, &accepted)
			if len(accepted) != 1 || accepted["operation_id"] != "run-1" {
				t.Fatalf("cancel receipt: %+v", accepted)
			}
		}
	}
	var count int
	if err := l.a.c.db.QueryRow("SELECT count(*) FROM audit WHERE actor='stopper' AND action='backup.cancel.request' AND resource_id=? AND detail='run-1'", l.member.id).Scan(&count); err != nil || count != 4 {
		t.Fatalf("cancellation audit count %d: %v", count, err)
	}
}

func TestBackupCancelRefusalsBeforeDispatch(t *testing.T) {
	l := newJoinLab(t)
	path := "/api/v1/hosts/" + l.member.id + "/backup-runs/run-1/cancel"
	l.a.call("POST", strings.Replace(path, "run-1", "invalid.id", 1), "{}", nil, 400)
	for _, body := range []string{"", "null", `{"operation_id":"other"}`, "{} {}"} {
		l.a.call("POST", path, body, nil, 400)
	}
	runner := scopedAccessClient(t, l.a, "runner", false,
		accessEntry{Scope: accessScope{ClusterID: l.member.cluster}, Permissions: withRequirements("backup.run")})
	runner.call("POST", path, "{}", nil, 403)
	stopper := scopedAccessClient(t, l.a, "stopper", false,
		accessEntry{Scope: accessScope{ClusterID: l.master.cluster}, Permissions: withRequirements("backup.cancel")})
	stopper.call("POST", path, "{}", nil, 404)
	l.a.call("POST", strings.Replace(path, l.member.id, "missing", 1), "{}", nil, 404)
	execSQL(t, l.a, "UPDATE hosts SET revoked=1 WHERE id=?", l.member.id)
	l.a.call("POST", path, "{}", nil, 503)
	execSQL(t, l.a, "UPDATE hosts SET revoked=0 WHERE id=?", l.member.id)
	l.forget(&l.member)
	l.a.call("POST", path, "{}", nil, 503)
}

func TestBackupCancelTimeoutReleasesRequest(t *testing.T) {
	l := newJoinLab(t)
	previous := clusterJoinWait
	clusterJoinWait = 100 * time.Millisecond
	t.Cleanup(func() { clusterJoinWait = previous })
	path := "/api/v1/hosts/" + l.member.id + "/backup-runs/run-1/cancel"
	var timeout protocol.ClusterResult
	read(t, l.a.call("POST", path, "{}", nil, 504), &timeout)
	if timeout.Status != "failed" || timeout.HostID != l.member.id || !strings.Contains(timeout.Error, "backup") {
		t.Fatalf("timeout: %+v", timeout)
	}
	if requests := l.send(&l.member, nil).ClusterRequests; len(requests) != 0 {
		t.Fatalf("delivered cancelled request after timeout: %+v", requests)
	}
}

func TestBackupCancelScopedProgressAndOutcome(t *testing.T) {
	l := newEnforcementLab(t)
	path := "/api/v1/clusters/" + l.cluster + "/backup-runs"
	for i, test := range []struct {
		permission, host, wantHost string
	}{
		{"backup.cancel", l.host.HostID, l.host.HostID},
		{"backup.cancel", l.otherHost, ""},
		{"backup.run", l.host.HostID, ""},
		{"config.read", l.host.HostID, ""},
	} {
		client := scopedAccessClient(t, l.a, fmt.Sprintf("observer-%d", i), false, accessEntry{
			Scope: accessScope{ClusterID: l.cluster}, Permissions: withRequirements(test.permission),
		})
		response := stubbed(client, "GET /api/v1/clusters/{id}/backup-runs", path, "", func(w http.ResponseWriter) {
			write(w, 200, protocol.BackupRunPage{Progress: []protocol.BackupProgress{{OperationID: "run-1",
				Phase: protocol.BackupProgressCapture, CancelHostID: test.host, Cancelling: true, ObservedAt: time.Now().UTC()}}})
		})
		var page protocol.BackupRunPage
		read(t, response, &page)
		if len(page.Progress) != 1 || page.Progress[0].CancelHostID != test.wantHost || !page.Progress[0].Cancelling {
			t.Fatalf("%s cancellation progress %+v, want target %q", test.permission, page.Progress, test.wantHost)
		}
	}
	op := map[string]any{"kind": "backup-now", "status": "failed", "error": protocol.BackupCancelledMessage}
	if safeAccessOperation(op)["error"] != protocol.BackupCancelledMessage {
		t.Fatal("operator cancellation was hidden as a failure")
	}
	op["error"] = protocol.BackupCancelledMessage + " private details"
	if safeAccessOperation(op)["error"] == op["error"] {
		t.Fatal("exposed host error text")
	}
}

func TestBackupRunsRelayClearsForeignCancelHost(t *testing.T) {
	l := newEnforcementLab(t)
	l.report()
	path := "/api/v1/clusters/" + l.cluster + "/backup-runs"
	multiCluster := scopedAccessClient(t, l.a, "multi-cluster-cancel", false,
		accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: withRequirements("config.read", "backup.cancel")},
		accessEntry{Scope: accessScope{ClusterID: l.otherCluster}, Permissions: withRequirements("config.read", "backup.cancel")},
	)
	now := time.Now().UTC().Truncate(time.Second)
	mixed := protocol.BackupRunPage{
		Generation: strings.Repeat("a", 64),
		Items:      []protocol.BackupRun{},
		Progress: []protocol.BackupProgress{
			{OperationID: "run-own", Phase: protocol.BackupProgressCapture, DoneBytes: 128, CancelHostID: l.host.HostID, Cancelling: true, ObservedAt: now},
			{OperationID: "run-foreign", Phase: protocol.BackupProgressUpload, DoneBytes: 256, CancelHostID: l.otherHost, Cancelling: true, ObservedAt: now},
			{OperationID: "run-unknown", Phase: protocol.BackupProgressVerify, DoneBytes: 512, CancelHostID: "unregistered-host", Cancelling: true, ObservedAt: now},
		},
	}
	ownOnly := protocol.BackupRunPage{
		Generation: strings.Repeat("b", 64),
		Items:      []protocol.BackupRun{},
		Progress: []protocol.BackupProgress{
			{OperationID: "run-own", Phase: protocol.BackupProgressCapture, DoneBytes: 64, CancelHostID: l.host.HostID, ObservedAt: now},
		},
	}
	relay, done := startStatsRelay(t, l.a, l.host.HostID, func() protocol.ReportResponse { return l.report() }, path)
	for i, tc := range []struct {
		name   string
		client *testClient
	}{
		{"full-access", l.a},
		{"multi-cluster-config-read", multiCluster},
	} {
		relay.a = tc.client
		if i > 0 {
			done = relay.query(path)
		}
		relay.answerJSON(200, mixed)
		var got protocol.BackupRunPage
		read(t, relay.result(done, 200), &got)
		if len(got.Progress) != 3 ||
			got.Progress[0].CancelHostID != l.host.HostID || got.Progress[0].DoneBytes != 128 || !got.Progress[0].Cancelling ||
			got.Progress[1].CancelHostID != "" || got.Progress[1].DoneBytes != 256 || !got.Progress[1].Cancelling ||
			got.Progress[2].CancelHostID != "" || got.Progress[2].DoneBytes != 512 || !got.Progress[2].Cancelling {
			t.Fatalf("%s mixed progress = %+v", tc.name, got.Progress)
		}

		done = relay.query(path)
		relay.answerJSON(200, ownOnly)
		var clean protocol.BackupRunPage
		read(t, relay.result(done, 200), &clean)
		if len(clean.Progress) != 1 || clean.Progress[0].CancelHostID != l.host.HostID || clean.Progress[0].DoneBytes != 64 {
			t.Fatalf("%s own-only progress = %+v", tc.name, clean.Progress)
		}
	}
}

func TestScopedBackupRunsKeepValidatedProgress(t *testing.T) {
	l := newEnforcementLab(t)
	l.report()
	operator := scopedAccessClient(t, l.a, "backup-operator", false, accessEntry{
		Scope: accessScope{ClusterID: l.cluster}, Permissions: withRequirements("backup.run"),
	})
	operator.call("GET", "/api/v1/clusters/"+l.otherCluster+"/backup-runs", nil, nil, 404)
	path := "/api/v1/clusters/" + l.cluster + "/backup-runs"
	relay, done := startStatsRelay(t, operator, l.host.HostID, func() protocol.ReportResponse { return l.report() }, path)
	now := time.Now().UTC().Format(time.RFC3339)
	// The readback sample belongs to an older pending run beyond this first page. The decoder
	// takes the last case-variant key, so the scoped view must not reread the first one.
	page := func(finalizeTotal int) string {
		return fmt.Sprintf(`{"generation":"%s","total":2,"next_cursor":"1",
		"items":[{"operation_id":"run-1","kind":"backup-now","cluster_id":"%s","vm_id":"%s","repository_id":"repository-private","stage":"publication","status":"pending","created_at":"%s"}],
		"progress":[{"operation_id":"older-run","capture_seconds":19,"verify_seconds":4,"phase":"verify","stage":"s3-readback","done_bytes":1,"total_bytes":2,"observed_at":"%s"},
		{"operation_id":"run-1","phase":"upload","stage":"private","STAGE":"s3-finalize-multipart","done_bytes":0,"total_bytes":%d,"observed_at":"%s"}]}`,
			strings.Repeat("a", 64), l.cluster, l.vm, now, now, finalizeTotal, now)
	}
	relay.answer(200, page(0))
	response := relay.result(done, 200)
	var result protocol.BackupRunPage
	read(t, response, &result)
	if len(result.Progress) != 2 || result.Progress[0].CaptureSeconds != 19 || result.Progress[0].VerifySeconds != 4 || result.Progress[0].Stage != protocol.BackupProgressS3Readback ||
		result.Progress[1].OperationID != "run-1" || result.Progress[1].Stage != protocol.BackupProgressS3Finalize {
		t.Fatalf("scoped progress = %+v", result.Progress)
	}
	if strings.Contains(response.Body.String(), "private") {
		t.Fatalf("scope exposed unvalidated data: %s", response.Body.String())
	}
	done = relay.query(path)
	relay.answer(200, strings.Replace(page(0), `"stage":"s3-readback","done_bytes":1`, `"verifying":true,"done_bytes":1`, 1))
	relay.result(done, 502) // Only an upload can carry concurrent verification.
	done = relay.query(path)
	relay.answer(200, page(5)) // multipart finalization reports no byte counts
	relay.result(done, 502)
}

// A missing host observation must never settle an adopted needs_attention backup outcome, for
// every backup kind (the settle list is built from backupOutcomeKinds so it cannot drift).
func TestMissingObservationNeverSettlesBackupOutcomes(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	seq := uint64(0)
	for _, kind := range backupOutcomeKinds {
		seq++
		a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: seq, Inventory: &protocol.Inventory{
			Hostname: "core", Managed: &protocol.ManagedState{Outcomes: []protocol.ManagedOutcome{{OperationID: "op-" + kind, Kind: kind, ID: "11111111-1111-4111-8111-111111111111", Status: "needs_attention"}}},
		}})
	}
	seq++
	a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: seq, Inventory: &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{}}})
	for _, kind := range backupOutcomeKinds {
		var status string
		if err := a.c.db.QueryRow("SELECT status FROM operations WHERE request_id=?", "adopt-outcome:"+host.HostID+":op-"+kind).Scan(&status); err != nil || status != "needs_attention" {
			t.Errorf("%s: status %q err %v; want needs_attention", kind, status, err)
		}
	}
}

// Forget and orphan cleanup carry the repository only in the URL: a request_id replayed
// against another repository is a payload conflict, not an accepted replay.
func TestForgetAndOrphanCleanupReplayIsScopedToRepository(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{
		Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Hostname: "core", Managed: hostDefaults(master.HostID)},
	})
	base := "/api/v1/clusters/" + cluster + "/backup-repositories/"
	cleanup := map[string]any{"request_id": "scope-clean", "vm_ids": []string{"vm-gone"}, "confirmation": protocol.OrphanCleanupConfirmation(2, 0, false), "recovery_points": 2}
	a.call("POST", base+"repo-a/orphan-cleanups", cleanup, nil, 202)
	a.call("POST", base+"repo-a/orphan-cleanups", cleanup, nil, 200)
	a.call("POST", base+"repo-b/orphan-cleanups", cleanup, nil, 409)
	forget := map[string]any{"request_id": "scope-forget", "confirmation": "Same name", "recovery_points": 1}
	a.call("POST", base+"repo-a/forget", forget, nil, 202)
	a.call("POST", base+"repo-a/forget", forget, nil, 200)
	a.call("POST", base+"repo-b/forget", forget, nil, 409)
	a.call("POST", "/api/v1/clusters/no-such-cluster/backup-repositories/repo-a/forget", map[string]any{"request_id": "scope-none", "confirmation": "Same name", "recovery_points": 1}, nil, 404)

	for _, id := range []string{"scope-clean", "scope-forget"} {
		var payload string
		if err := a.c.db.QueryRow("SELECT payload FROM managed_resources WHERE request_id=?", id).Scan(&payload); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(payload, `"repository_id":"repo-a"`) {
			t.Fatalf("%s payload omitted path repository: %s", id, payload)
		}
	}
}

func TestValidBackupOrphanListRejectsMismatchedRepository(t *testing.T) {
	ok, _ := json.Marshal(protocol.BackupOrphanQuery{RepositoryID: "repo-a", Groups: []protocol.BackupOrphanGroup{}})
	if !validBackupOrphanList(ok, "repo-a") {
		t.Fatal("rejected matching orphan list")
	}
	bad, _ := json.Marshal(protocol.BackupOrphanQuery{RepositoryID: "repo-b", Groups: []protocol.BackupOrphanGroup{}})
	if validBackupOrphanList(bad, "repo-a") {
		t.Fatal("accepted orphan list for another repository")
	}
	if validBackupOrphanList([]byte(`{`), "repo-a") {
		t.Fatal("accepted invalid orphan list JSON")
	}
}

// Orphan list and cleanup-record GETs must not relay a Core body that names another repository.
func TestOrphanRelayRejectsMismatchedRepositoryID(t *testing.T) {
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

	base := "/api/v1/clusters/" + cluster + "/backup-repositories/repo-a/"
	relay, done := startStatsRelay(t, a, master.HostID, report, base+"orphans")
	query, answer, result := relay.query, relay.answer, relay.result

	matchList, _ := json.Marshal(protocol.BackupOrphanQuery{RepositoryID: "repo-a", Groups: []protocol.BackupOrphanGroup{}})
	if req := answer(200, string(matchList)); req.URL.Query().Get("repository_id") != "repo-a" {
		t.Fatalf("list filter not relayed: %s", req.URL)
	}
	result(done, 200)

	done = query(base + "orphans")
	foreignList, _ := json.Marshal(protocol.BackupOrphanQuery{RepositoryID: "repo-b", Groups: []protocol.BackupOrphanGroup{}})
	answer(200, string(foreignList))
	result(done, 502)

	matchCleanup, _ := json.Marshal(protocol.BackupOrphanCleanup{
		OperationID: "clean-1", Status: "succeeded",
		Request: protocol.OrphanCleanupRequest{RepositoryID: "repo-a", VMIDs: []string{"vm-gone"}, Confirmation: "delete 1 backups", RecoveryPoints: 1},
		Points:  []protocol.BackupOrphanPointResult{}, UpdatedAt: time.Now().UTC(),
	})
	done = query(base + "orphan-cleanups/clean-1")
	if req := answer(200, string(matchCleanup)); req.URL.Query().Get("request_id") != "clean-1" {
		t.Fatalf("cleanup filter not relayed: %s", req.URL)
	}
	result(done, 200)

	foreignCleanup, _ := json.Marshal(protocol.BackupOrphanCleanup{
		OperationID: "clean-1", Status: "succeeded",
		Request: protocol.OrphanCleanupRequest{RepositoryID: "repo-b", VMIDs: []string{"vm-gone"}, Confirmation: "delete 1 backups", RecoveryPoints: 1},
		Points:  []protocol.BackupOrphanPointResult{}, UpdatedAt: time.Now().UTC(),
	})
	done = query(base + "orphan-cleanups/clean-1")
	answer(200, string(foreignCleanup))
	result(done, 404)
}

// statsRelay drives browser queries through a host's real stats channel.
type statsRelay struct {
	t      *testing.T
	a      *testClient
	server *httptest.Server
	report func() protocol.ReportResponse
	reader *bufio.Reader
	conn   net.Conn
}

func newStatsRelay(t *testing.T, a *testClient, host string, report func() protocol.ReportResponse) *statsRelay {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agent/stats/{token}", func(w http.ResponseWriter, r *http.Request) { a.c.agentStats(w, r, host) })
	mux.HandleFunc("POST /api/v1/other/stats/{token}", func(w http.ResponseWriter, r *http.Request) { a.c.agentStats(w, r, "other-host") })
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return &statsRelay{t: t, a: a, server: server, report: report}
}

// startStatsRelay sends browser query p, opens the stats channel the Controller asks the host
// for, and returns the relay with p's pending response.
func startStatsRelay(t *testing.T, a *testClient, host string, report func() protocol.ReportResponse, p string) (*statsRelay, chan *httptest.ResponseRecorder) {
	t.Helper()
	s := newStatsRelay(t, a, host, report)
	done := s.query(p)
	s.connect(s.token())
	return s, done
}

func (s *statsRelay) token() string {
	s.t.Helper()
	for range 100 {
		if got := s.report().StatsChannels; len(got) == 1 {
			return got[0].Token
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.t.Fatal("stats channel never requested")
	return ""
}

func (s *statsRelay) dial(p string) (net.Conn, *bufio.Reader, int) {
	s.t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(s.server.URL, "http://"))
	if err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(time.Minute))
	fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: nex-stats\r\nContent-Length: 0\r\n\r\n", p)
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	return conn, reader, resp.StatusCode
}

func (s *statsRelay) connect(tok string) {
	s.t.Helper()
	conn, reader, code := s.dial("/api/v1/agent/stats/" + tok)
	if code != 101 {
		s.t.Fatalf("stats upgrade %d", code)
	}
	s.conn, s.reader = conn, reader
}

func (s *statsRelay) reconnect(p string) chan *httptest.ResponseRecorder {
	s.t.Helper()
	if s.conn != nil {
		s.conn.Close()
	}
	done := s.query(p)
	s.connect(s.token())
	return done
}

func (s *statsRelay) query(p string) chan *httptest.ResponseRecorder {
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		r := httptest.NewRequest("GET", "https://nex.test"+p, nil)
		r.AddCookie(s.a.cookie)
		w := httptest.NewRecorder()
		s.a.c.Handler().ServeHTTP(w, r)
		done <- w
	}()
	return done
}

// answer reads the host-side request and replies with status and body.
func (s *statsRelay) answer(status int, body string) *http.Request {
	s.t.Helper()
	req, err := http.ReadRequest(s.reader)
	if err != nil {
		s.t.Fatal(err)
	}
	fmt.Fprintf(s.conn, "HTTP/1.1 %d X\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", status, len(body), body)
	return req
}

func (s *statsRelay) answerJSON(status int, v any) *http.Request {
	s.t.Helper()
	b, _ := json.Marshal(v)
	return s.answer(status, string(b))
}

func (s *statsRelay) result(done chan *httptest.ResponseRecorder, want int) *httptest.ResponseRecorder {
	s.t.Helper()
	select {
	case w := <-done:
		if w.Code != want {
			s.t.Fatalf("got %d want %d: %s", w.Code, want, w.Body.String())
		}
		return w
	case <-time.After(time.Minute):
		s.t.Fatal("query never finished")
	}
	return nil
}

// The explorer relay validates the query before asking Core, maps Core's statuses, and relays
// only a page that names the requested repository and path within the page limits.
func TestBackupFilesRelayValidatesQueryAndBody(t *testing.T) {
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
	base := "/api/v1/clusters/" + cluster + "/backup-repositories/repo-a/files"
	for _, q := range []url.Values{
		{"path": {"../x"}}, {"path": {"/abs"}}, {"path": {"a//b"}}, {"path": {`a\b`}},
		{"after": {".."}}, {"after": {"a/b"}}, {"read": {"yes"}}, {"read": {"1", "1"}}, {"depth": {"1"}},
	} {
		a.call("GET", base+"?"+q.Encode(), nil, nil, 400)
	}
	a.call("GET", "/api/v1/clusters/"+cluster+"/backup-repositories/"+strings.Repeat("r", 65)+"/files", nil, nil, 400)
	anonymous := httptest.NewRecorder()
	a.c.Handler().ServeHTTP(anonymous, httptest.NewRequest("GET", "https://nex.test"+base, nil))
	if anonymous.Code != 401 {
		t.Fatalf("explorer answered without an administrator session: %d", anonymous.Code)
	}

	page := func(repo, path string, entries ...protocol.BackupFileEntry) string {
		b, _ := json.Marshal(protocol.BackupFilesPage{RepositoryID: repo, Path: path, Kind: protocol.BackupRepoKindNFS, Entries: entries})
		return string(b)
	}
	relay, done := startStatsRelay(t, a, master.HostID, report, base+"?path=lab%2Fcluster&after=a")
	req := relay.answer(200, page("repo-a", "lab/cluster", protocol.BackupFileEntry{Name: "web", Type: protocol.BackupFileDir}))
	if q := req.URL.Query(); req.URL.Path != "/backup-files" || q.Get("repository_id") != "repo-a" || q.Get("path") != "lab/cluster" || q.Get("after") != "a" || q.Has("read") {
		t.Fatalf("explorer query not relayed: %s", req.URL)
	}
	relay.result(done, 200)

	content := `{"recovery_point_id":"point-1"}`
	read1, _ := json.Marshal(protocol.BackupFilesPage{RepositoryID: "repo-a", Path: "lab/manifest.json", Kind: protocol.BackupRepoKindNFS,
		Entries: []protocol.BackupFileEntry{{Name: "manifest.json", Type: protocol.BackupFileFile, Size: int64(len(content))}}, Content: &content})
	done = relay.query(base + "?path=lab%2Fmanifest.json&read=1")
	if req := relay.answer(200, string(read1)); req.URL.Query().Get("read") != "1" {
		t.Fatalf("read not relayed: %s", req.URL)
	}
	var got protocol.BackupFilesPage
	read(t, relay.result(done, 200), &got)
	if got.Content == nil || *got.Content != content {
		t.Fatalf("file content not relayed: %+v", got)
	}

	many := make([]protocol.BackupFileEntry, protocol.BackupExplorerPageSize+1)
	for i := range many {
		many[i] = protocol.BackupFileEntry{Name: fmt.Sprintf("e%d", i), Type: protocol.BackupFileFile}
	}
	for _, c := range []struct {
		core int
		body string
		want int
	}{
		{400, `{"error":"invalid path"}`, 400},
		{404, `{"error":"missing"}`, 404},
		{409, `{"error":"lab is not a folder"}`, 409},
		{500, `{"error":"boom"}`, 503},
		{503, `{"error":"the host cannot reach the backup repository"}`, 503},
		{200, `{`, 502},
		{200, page("repo-b", ""), 502},
		{200, page("repo-a", "other"), 502},
		{200, page("repo-a", "", protocol.BackupFileEntry{Name: "..", Type: protocol.BackupFileDir}), 502},
		{200, page("repo-a", "", protocol.BackupFileEntry{Name: "x", Type: "link"}), 502},
		{200, page("repo-a", "", protocol.BackupFileEntry{Name: "x", Type: protocol.BackupFileFile, Size: -1}), 502},
		{200, page("repo-a", "", many...), 502},
		{200, `{"repository_id":"repo-a","path":"","entries":[],"pad":"` + strings.Repeat("x", backupRelayPageBytes) + `"}`, 502},
	} {
		done = relay.query(base)
		relay.answer(c.core, c.body)
		w := relay.result(done, c.want)
		if c.want == 409 && !strings.Contains(w.Body.String(), "lab is not a folder") {
			t.Fatalf("conflict refusal not relayed: %s", w.Body.String())
		}
		// Core's reason for an unreachable repository is shown; another failure is not.
		if c.core == 503 && !strings.Contains(w.Body.String(), "cannot reach the backup repository") || c.core == 500 && strings.Contains(w.Body.String(), "boom") {
			t.Fatalf("refusal %d relayed as %s", c.core, w.Body.String())
		}
	}
}

// A backup operation whose command carries an empty host_id (a run-now task) is shown on the
// host that queued it, not on a blank one.
func TestOperationsKeepHostWhenCommandHostIsEmpty(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := a.c.db.Exec("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?)", "op-run-now", master.HostID, "backup-policy-run-now", "req-run-now", "queued", "", now, now, "root"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.c.db.Exec("INSERT INTO managed_resources VALUES(?,?,?,?,?,?,?,?,?)", "res-run-now", "backup-policy-run-now", cluster, master.HostID, "run", "req-run-now", "{}", `{"vm":{"host_id":""},"restore":{"host_id":""}}`, "op-run-now"); err != nil {
		t.Fatal(err)
	}
	var ops []protocol.Operation
	read(t, a.call("GET", "/api/v1/operations", nil, nil, 200), &ops)
	if len(ops) != 1 || ops[0].HostID != master.HostID {
		t.Fatalf("run-now task lost its host: %+v", ops)
	}
}

func TestProtectionSummaryScopedRelay(t *testing.T) {
	l := newEnforcementLab(t)
	l.a.c.protectionTTL = 0
	l.report()
	operator := scopedAccessClient(t, l.a, "reader", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: withRequirements("inventory.read")})
	path := "/api/v1/clusters/" + l.cluster + "/protection-summary"
	scopedAccessClient(t, l.a, "no-inventory", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: []string{"config.read"}}).call("GET", path, nil, nil, 403)
	operator.call("GET", "/api/v1/clusters/"+l.otherCluster+"/protection-summary", nil, nil, 404)
	operator.call("GET", path+"?repository_id=x", nil, nil, 400)
	relay, done := startStatsRelay(t, operator, l.host.HostID, func() protocol.ReportResponse { return l.report() }, path)
	relay.answer(404, "old host")
	relay.result(done, 503)
	done = relay.query(path)
	req := relay.answer(200, fmt.Sprintf(`{"cluster_id":%q,"vms":{"vm-1":{"result":"failed","error":"private"}},"apps":{}}`, l.cluster))
	response := relay.result(done, 200)
	if req.URL.Path != "/protection-summary" || strings.Contains(response.Body.String(), "private") || !strings.Contains(response.Body.String(), "failed") {
		t.Fatal(req.URL, response.Body.String())
	}
	full := scopedAccessClient(t, l.a, "config-reader", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: withRequirements("config.read")})
	relay.a = full
	done = relay.query(path)
	relay.answer(200, fmt.Sprintf(`{"cluster_id":%q,"vms":{},"apps":{},"repository_id":"private"}`, l.cluster))
	if body := relay.result(done, 200).Body.String(); strings.Contains(body, "private") || !strings.Contains(body, "apps") {
		t.Fatal(body)
	}
	done = relay.query(path)
	relay.answer(200, `{"cluster_id":"another","vms":{},"apps":{}}`)
	relay.result(done, 502)
}

func TestBackupCapacityRelayScopesAndSanitizesCoreResponse(t *testing.T) {
	l := newEnforcementLab(t)
	path := "/api/v1/vms/" + l.vm + "/backup-capacity"
	clusterReader := scopedAccessClient(t, l.a, "capacity-cluster", false, viewerAt(accessScope{ClusterID: l.cluster}))
	siteReader := scopedAccessClient(t, l.a, "capacity-site", false, viewerAt(accessScope{SiteID: l.site}))
	lacking := scopedAccessClient(t, l.a, "capacity-refused", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: []string{"config.read"}})
	lacking.call("GET", path, nil, nil, 403)
	clusterReader.call("GET", "/api/v1/vms/"+l.otherVM+"/backup-capacity", nil, nil, 404)
	l.a.call("GET", path+"?vm_id="+l.otherVM, nil, nil, 400)
	report := func() protocol.ReportResponse { return l.report() }
	report()
	relay, done := startStatsRelay(t, clusterReader, l.host.HostID, report, path)
	body := `{"staging":{"available_bytes":0,"required_bytes":123,"path":"/private/work","error":"/private/work unreadable"},"snapshot":{"volumes":[{"available_bytes":456,"required_bytes":789,"volume_group":"internal-vg"}],"error":"internal-vg failed"}}`
	req := relay.answer(200, body)
	if req.Method != "GET" || req.URL.Path != "/backup-capacity" || req.URL.RawQuery != "vm_id="+l.vm {
		t.Fatalf("unexpected reverse request: %s %s", req.Method, req.URL)
	}
	response := relay.result(done, 200)
	var result protocol.VMBackupCapacity
	read(t, response, &result)
	if response.Header().Get("Cache-Control") != "no-store" || result.Staging.AvailableBytes == nil || *result.Staging.AvailableBytes != 0 ||
		len(result.Snapshot.Volumes) != 1 || result.Staging.Error != protocol.BackupStagingCapacityUnavailable ||
		result.Snapshot.Error != protocol.BackupSnapshotCapacityUnavailable {
		t.Fatalf("unexpected capacity response: %s", response.Body)
	}
	if strings.Contains(response.Body.String(), "/private") || strings.Contains(response.Body.String(), "internal-vg") {
		t.Fatalf("capacity exposed internal details: %s", response.Body)
	}

	relay.a = siteReader
	done = relay.query(path)
	relay.answer(200, `{"staging":{"available_bytes":123},"snapshot":{"volumes":[]}}`)
	relay.result(done, 200)
	for _, row := range []struct {
		coreStatus, apiStatus int
		body                  string
	}{
		{200, 502, `{"staging":{"available_bytes":123},"snapshot":{"volumes":null}}`},
		{409, 409, "internal-vg"},
		{503, 503, "internal-vg"},
		{504, 504, "internal-vg"},
	} {
		done = relay.query(path)
		relay.answer(row.coreStatus, row.body)
		if body := relay.result(done, row.apiStatus).Body.String(); strings.Contains(body, "internal-vg") {
			t.Fatalf("Core error was exposed: %s", body)
		}
	}

	for _, row := range []struct {
		client *testClient
		status int
	}{{siteReader, 404}, {l.a, 409}} {
		// Move the VM after Core receives the query and before it sends the result.
		relay.a = row.client
		done = relay.query(path)
		if _, err := http.ReadRequest(relay.reader); err != nil {
			t.Fatal(err)
		}
		execSQL(t, l.a, "UPDATE managed_resources SET host_id=?, cluster_id=? WHERE id=?", l.otherHost, l.otherCluster, l.vm)
		_, _ = relay.conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"))
		relay.result(done, row.status)
		execSQL(t, l.a, "UPDATE managed_resources SET host_id=?, cluster_id=? WHERE id=?", l.host.HostID, l.cluster, l.vm)
	}

	// The VM leaves the caller's scope after admin authorized the route and before the handler
	// selects its host: the handler refuses before asking any host.
	execSQL(t, l.a, "UPDATE managed_resources SET host_id=?, cluster_id=? WHERE id=?", l.otherHost, l.otherCluster, l.vm)
	moved := httptest.NewRecorder()
	request := httptest.NewRequest("GET", path, nil)
	request.SetPathValue("id", l.vm)
	l.a.c.vmBackupCapacity(moved, request, "capacity-cluster", "")
	if moved.Code != 404 {
		t.Fatalf("moved VM status = %d, want 404: %s", moved.Code, moved.Body)
	}
	execSQL(t, l.a, "UPDATE managed_resources SET host_id=?, cluster_id=? WHERE id=?", l.host.HostID, l.cluster, l.vm)

	execSQL(t, l.a, "UPDATE hosts SET revoked=1 WHERE id=?", l.host.HostID)
	clusterReader.call("GET", path, nil, nil, 503) // a host that cannot answer is never queried
}
