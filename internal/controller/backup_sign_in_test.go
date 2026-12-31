// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func signInBody(id string) protocol.BackupSignInRequest {
	return protocol.BackupSignInRequest{RequestID: id, RegistrationRequestID: "register-1", RepositoryID: "repo-1", FolderName: "Lab backups",
		ClientID: "123456789012-example.apps.googleusercontent.com", ClientSecret: "fake-client-secret"}
}

func signInResult(request protocol.ClusterRequest, view *protocol.BackupSignIn, refusal string) protocol.ClusterResult {
	result := protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "succeeded", ObservedAt: time.Now().UTC(), BackupSignIn: view}
	if view == nil {
		result.Status, result.Error = "failed", refusal
	}
	return result
}

func (l *joinLab) signInPath(suffix string) string {
	return "/api/v1/clusters/" + l.master.cluster + "/backup-sign-ins" + suffix
}

func doneSignIn() protocol.BackupSignIn {
	source := protocol.BackupGDriveSource{AccountID: "account-1", AccountEmail: "account-1@example.com", FolderID: "folder-1", FolderName: "Lab backups"}
	return protocol.BackupSignIn{RequestID: "sign-in-1", RepositoryID: "repo-1", Status: protocol.BackupSignInDone, ExpiresAt: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC),
		SignInURL: "https://accounts.google.com/o/oauth2/v2/auth?state=fake-state", Folders: []protocol.BackupGDriveSource{source}, Source: &source, Receipt: strings.Repeat("a", 48)}
}

func TestBackupSignInIsRelayedToTheMaster(t *testing.T) {
	l := newEvacuationLab(t)
	view := doneSignIn()
	start := signInBody("sign-in-1")
	code := protocol.BackupSignInAnswer{Code: "4/fake-code", State: "fake-state"}
	seen := map[string]bool{"sign-in-1": true}
	for _, c := range []struct {
		path, action string
		body         any
		call         protocol.BackupSignInCall
		refusal      string
		want         int
	}{
		{"", protocol.BackupSignInStartAction, start, protocol.BackupSignInCall{Start: &start}, "", 202},
		{"", protocol.BackupSignInStartAction, start, protocol.BackupSignInCall{Start: &start}, "", 202}, // an exact retry
		{"", protocol.BackupSignInStartAction, start, protocol.BackupSignInCall{Start: &start}, "Too many Google sign-ins are open.", 409},
		{"/sign-in-1/complete", protocol.BackupSignInCompleteAction, code, protocol.BackupSignInCall{RequestID: "sign-in-1", Answer: &code}, "", 202},
		{"/sign-in-1/complete", protocol.BackupSignInCompleteAction, code, protocol.BackupSignInCall{RequestID: "sign-in-1", Answer: &code}, "a plain refusal", 409},
		{"/sign-in-1/complete", protocol.BackupSignInCompleteAction, code, protocol.BackupSignInCall{RequestID: "sign-in-1", Answer: &code}, protocol.BackupSignInUnknown, 404},
		{"/sign-in-1/cancel", protocol.BackupSignInCancelAction, nil, protocol.BackupSignInCall{RequestID: "sign-in-1"}, "", 200},
		{"/sign-in-1/cancel", protocol.BackupSignInCancelAction, nil, protocol.BackupSignInCall{RequestID: "sign-in-1"}, protocol.BackupSignInUnknown, 404},
	} {
		response := l.broker(l.a, &l.master, "POST", l.signInPath(c.path), c.body, func(request protocol.ClusterRequest) protocol.ClusterResult {
			if request.Action != c.action || request.HostID != l.master.id || !reflect.DeepEqual(*request.BackupSignIn, c.call) || seen[request.RequestID] {
				t.Errorf("relayed %+v for %s", request, c.path)
			}
			seen[request.RequestID] = true
			if c.refusal != "" {
				return signInResult(request, nil, c.refusal)
			}
			return signInResult(request, &view, "")
		})
		if response.Code != c.want {
			t.Fatalf("POST %s: HTTP %d %s, want %d", c.path, response.Code, response.Body, c.want)
		}
		var got protocol.BackupSignIn
		if c.refusal != "" {
			if !strings.Contains(response.Body.String(), c.refusal) {
				t.Fatalf("POST %s: %s", c.path, response.Body)
			}
		} else if json.Unmarshal(response.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got, view) {
			t.Fatalf("POST %s: %+v", c.path, got)
		}
	}
	unmatched := start
	unmatched.ClientSecret = ""
	for path, body := range map[string]any{"": unmatched, "/sign-in-1/complete": protocol.BackupSignInAnswer{Code: "4/fake-code"}, "/not..valid/cancel": nil} {
		if response := callRaw(l.a, "POST", l.signInPath(path), body); response.Code != 400 {
			t.Fatalf("POST %s: HTTP %d %s, want 400", path, response.Code, response.Body)
		}
	}
	if requests := l.send(&l.master, nil).ClusterRequests; len(requests) != 0 {
		t.Fatalf("an invalid request reached the host: %+v", requests)
	}
}

// A host's answer counts only for a sign-in, and with nothing else in it.
func TestBackupSignInResultValidation(t *testing.T) {
	view := doneSignIn()
	good := protocol.ClusterResult{Status: "succeeded", ObservedAt: time.Now(), BackupSignIn: &view}
	with := func(change func(*protocol.ClusterResult)) protocol.ClusterResult {
		result := good
		change(&result)
		return result
	}
	for name, c := range map[string]struct {
		action string
		result protocol.ClusterResult
		valid  bool
	}{
		"answer":           {protocol.BackupSignInStartAction, good, true},
		"refusal":          {protocol.BackupSignInStartAction, with(func(r *protocol.ClusterResult) { r.Status, r.BackupSignIn = "failed", nil }), true},
		"success of what":  {protocol.BackupSignInStartAction, with(func(r *protocol.ClusterResult) { r.BackupSignIn = nil }), false},
		"failed with view": {protocol.BackupSignInStartAction, with(func(r *protocol.ClusterResult) { r.Status = "failed" }), false},
		"another answer":   {protocol.BackupSignInStartAction, with(func(r *protocol.ClusterResult) { r.Apps = &protocol.AppsAnswer{} }), false},
		"another question": {"promotion-preflight", good, false},
	} {
		if clusterResultValid(c.action, c.result) != c.valid {
			t.Errorf("%s: want %v", name, c.valid)
		}
	}
}

func TestBackupSignInPermissions(t *testing.T) {
	l := newEnforcementLab(t)
	client := func(name string, scope accessScope, permissions ...string) *testClient {
		return scopedAccessClient(t, l.a, name, false, accessEntry{Scope: scope, Permissions: withRequirements(permissions...)})
	}
	here := accessScope{ClusterID: l.cluster}
	for _, c := range []struct {
		client *testClient
		want   int // of the authorization; 0 reaches the handler
	}{
		{client("both", here, "backup.configure", "storage.credentials"), 0},
		{client("no-credentials", here, "backup.configure"), 403},
		{client("no-backups", here, "storage.credentials"), 403},
		{client("elsewhere", accessScope{ClusterID: l.otherCluster}, "backup.configure", "storage.credentials"), 404},
	} {
		for _, route := range []string{"POST ", "GET /{request_id}", "POST /{request_id}/complete", "POST /{request_id}/cancel"} {
			method, suffix, _ := strings.Cut(route, " ")
			base := "/api/v1/clusters/{id}/backup-sign-ins" + suffix
			path := strings.NewReplacer("{id}", l.cluster, "{request_id}", "sign-in-1").Replace(base)
			reached, response := authorized(t, c.client, method+" "+base, path, `{}`)
			if reached != (c.want == 0) || c.want != 0 && response.Code != c.want {
				t.Errorf("%s %s: reached %v, HTTP %d", method, path, reached, response.Code)
			}
		}
	}
}

// A limited account with a token gets the whole answer, also what its registration needs.
func TestBackupSignInWithATokenOfALimitedAccount(t *testing.T) {
	l := newEvacuationLab(t)
	entry := withAPITokens(accessEntry{Scope: accessScope{ClusterID: l.master.cluster}, Permissions: withRequirements("backup.configure", "storage.credentials")})
	limited := scopedAccessClient(t, l.a, "limited", false, entry)
	_, token := createToken(t, limited, "limited", "desktop")
	client := bearerClient(l.a, token)
	view := doneSignIn()
	var got protocol.BackupSignIn
	done := make(chan struct{})
	go func() {
		defer close(done)
		read(t, client.call("POST", l.signInPath(""), signInBody("sign-in-1"), nil, 202), &got)
	}()
	for answered := false; !answered; time.Sleep(5 * time.Millisecond) {
		select {
		case <-done:
			answered = true
		default:
			if requests := l.send(&l.master, nil).ClusterRequests; len(requests) == 1 {
				l.send(&l.master, func(r *protocol.ReportRequest) {
					r.ClusterResults = []protocol.ClusterResult{signInResult(requests[0], &view, "")}
				})
			}
		}
	}
	if !reflect.DeepEqual(got, view) {
		t.Fatalf("got %+v, want %+v", got, view)
	}
}

func TestBackupSignInStatusRelay(t *testing.T) {
	l := newEvacuationLab(t)
	view := doneSignIn()
	path := l.signInPath("/sign-in-1")
	report := func() protocol.ReportResponse { return l.send(&l.master, nil) }
	relay, done := startStatsRelay(t, l.a, l.master.id, report, path)
	request := relay.answerJSON(200, view)
	if request.URL.Path != "/backup-sign-in" || request.URL.Query().Get("request_id") != "sign-in-1" {
		t.Fatalf("asked %s", request.URL)
	}
	var got protocol.BackupSignIn
	read(t, relay.result(done, 200), &got)
	if !reflect.DeepEqual(got, view) {
		t.Fatalf("%+v", got)
	}
	for _, c := range []struct {
		status int
		body   string
		want   int
	}{{404, protocol.BackupSignInUnknown, 404}, {503, "", 503}, {200, `{"request_id":"another"}`, 502}, {200, `[]`, 502}} {
		done := relay.query(path)
		relay.answer(c.status, c.body)
		relay.result(done, c.want)
	}
	l.a.call("GET", l.signInPath("/not..valid"), nil, nil, 400)
}

func TestSignInLeavesNoSecretInDatabase(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	l := newEvacuationLab(t)
	view := doneSignIn()
	secrets := []string{"fake-client-secret", "4/fake-code", "fake-state"}
	for path, body := range map[string]any{"": signInBody("sign-in-1"), "/sign-in-1/complete": protocol.BackupSignInAnswer{Code: "4/fake-code", State: "fake-state"}} {
		for _, refusal := range []string{"", "a plain refusal"} {
			l.broker(l.a, &l.master, "POST", l.signInPath(path), body, func(request protocol.ClusterRequest) protocol.ClusterResult {
				if raw, _ := json.Marshal(request); !slices.ContainsFunc(secrets, func(secret string) bool { return bytes.Contains(raw, []byte(secret)) }) {
					t.Errorf("the host got no secret: %s", raw)
				}
				if refusal != "" {
					return signInResult(request, nil, refusal)
				}
				return signInResult(request, &view, "")
			})
		}
	}
	relay, done := startStatsRelay(t, l.a, l.master.id, func() protocol.ReportResponse { return l.send(&l.master, nil) }, l.signInPath("/sign-in-1"))
	relay.answerJSON(200, view)
	relay.result(done, 200)

	tables, err := l.a.c.db.Query("SELECT name FROM sqlite_master WHERE type='table'")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for tables.Next() {
		var name string
		if err := tables.Scan(&name); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	tables.Close()
	if len(names) < 10 {
		t.Fatalf("only %d tables", len(names))
	}
	secrets = append(secrets, "sign-in-1", view.Receipt)
	for _, name := range names {
		rows, err := l.a.c.db.Query(`SELECT * FROM "` + name + `"`)
		if err != nil {
			t.Fatal(err)
		}
		columns, _ := rows.Columns()
		for rows.Next() {
			values := make([]any, len(columns))
			for i := range values {
				values[i] = new(any)
			}
			if err := rows.Scan(values...); err != nil {
				t.Fatal(err)
			}
			for i, value := range values {
				text := *value.(*any)
				if raw, ok := text.([]byte); ok {
					text = string(raw)
				}
				for _, secret := range secrets {
					if strings.Contains(fmt.Sprint(text), secret) {
						t.Errorf("%s.%s holds %q", name, columns[i], secret)
					}
				}
			}
		}
		rows.Close()
	}
	for _, secret := range secrets {
		if strings.Contains(logged.String(), secret) {
			t.Errorf("%q was logged", secret)
		}
	}
}

// The repository and its credential are Core's. A new Controller needs no sign-in to show them.
func TestFreshControllerAdoptsADriveRepository(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	source := doneSignIn().Source
	receipt := strings.Repeat("a", 48)
	managed := hostDefaults(master.HostID)
	managed.Membership, managed.BackupRepositoriesReported = selfMembership(master.HostID, cluster), true
	managed.BackupRepositories = []protocol.BackupRepository{{ID: "repo-1", ClusterID: cluster, Name: "Drive", Kind: protocol.BackupRepoKindGDrive, CredentialRef: receipt,
		GDriveSource: source, RemoteIdentity: &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("b", 64)}}}
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: []string{}, Inventory: &protocol.Inventory{Hostname: "core", Managed: managed}})
	repositories := a.call("GET", "/api/v1/clusters/"+cluster+"/backup-repositories", nil, nil, 200).Body.String()
	for _, want := range []string{`"repo-1"`, `"folder-1"`, `"account-1@example.com"`, receipt} {
		if !strings.Contains(repositories, want) {
			t.Errorf("no %s in %s", want, repositories)
		}
	}
}

func TestDrivePolicyRefusalIsReportedAsAnOperation(t *testing.T) {
	l := newManagedLab(t)
	managed := hostDefaults(l.host.HostID)
	managed.Membership = selfMembership(l.host.HostID, l.cluster)
	managed.BackupRepositoriesReported = true
	managed.BackupRepositories = []protocol.BackupRepository{{ID: "repo-1", ClusterID: l.cluster, Name: "Drive",
		Kind: protocol.BackupRepoKindGDrive, GDriveSource: doneSignIn().Source, CredentialRef: doneSignIn().Receipt,
		RemoteIdentity: &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("b", 64)}}}
	report := func(results ...protocol.Result) protocol.ReportResponse {
		l.seq++
		return l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Results: results,
			Inventory: &protocol.Inventory{Hostname: "core", Managed: managed}})
	}
	report()
	l.a.call("POST", "/api/v1/clusters/"+l.cluster+"/backup-policies", map[string]any{
		"request_id": "drive-hourly", "name": "Hourly", "repository_id": "repo-1", "time_zone": "UTC",
		"rule": protocol.BackupScheduleRule{Frequency: "hourly", EveryHours: 1}, "vm_ids": []string{"vm-1"},
		"retention": protocol.BackupRetention{KeepLatest: 2},
	}, nil, 202)
	commands := report().Commands
	if len(commands) != 1 || commands[0].OperationID != "drive-hourly" || commands[0].BackupPolicy == nil {
		t.Fatalf("policy not queued: %+v", commands)
	}
	const refusal = "Google Drive backups can run at most twice a day."
	report(protocol.Result{OperationID: "drive-hourly", Status: "failed", Error: refusal, ObservedAt: time.Now().UTC()})
	var ops []protocol.Operation
	read(t, l.a.call("GET", "/api/v1/operations?id=drive-hourly", nil, nil, 200), &ops)
	if len(ops) != 1 || ops[0].Status != "failed" || ops[0].Error != refusal {
		t.Fatalf("policy result: %+v", ops)
	}
}
