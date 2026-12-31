// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"fmt"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

// createToken creates a token for username through client and returns its metadata and secret.
func createToken(t *testing.T, client *testClient, username, name string) (apiToken, string) {
	t.Helper()
	var created struct {
		apiToken
		Token string `json:"token"`
	}
	read(t, client.call("POST", "/api/v1/accounts/"+username+"/tokens", map[string]string{"name": name}, nil, 201), &created)
	return created.apiToken, created.Token
}

func bearerClient(admin *testClient, token string) *testClient {
	return &testClient{t: admin.t, c: admin.c, bearer: token}
}

func withAPITokens(entry accessEntry) accessEntry {
	entry.Permissions = append(append([]string{}, entry.Permissions...), "api.tokens")
	return entry
}

func TestTokenCreateShownOnce(t *testing.T) {
	admin := newClient(t)
	created, token := createToken(t, admin, "root", "automation")
	if !regexp.MustCompile(`^nex_[0-9a-f]{16}_[0-9a-f]{64}$`).MatchString(token) || !strings.HasPrefix(token, "nex_"+created.ID+"_") {
		t.Fatalf("token format: %q id %q", token, created.ID)
	}
	if created.Name != "automation" || created.Created == 0 || created.Expires != nil || created.LastUsed != nil {
		t.Fatalf("token metadata: %#v", created)
	}
	list := admin.call("GET", "/api/v1/accounts/root/tokens", nil, nil, 200)
	if strings.Contains(list.Body.String(), `"token"`) || !strings.Contains(list.Body.String(), created.ID) {
		t.Fatalf("token list: %s", list.Body.String())
	}
	secret := token[len("nex_")+16+1:]
	var stored string
	if err := admin.c.db.QueryRow("SELECT id||name||token_hash FROM api_tokens").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, secret) || !strings.Contains(stored, digest(secret)) {
		t.Fatalf("token stored in plain text or without its digest: %s", stored)
	}
	var withExpiry struct{ apiToken }
	read(t, admin.call("POST", "/api/v1/accounts/root/tokens", map[string]any{"name": "monthly", "expires_in_days": 30}, nil, 201), &withExpiry)
	if withExpiry.Expires == nil || *withExpiry.Expires < time.Now().Add(29*24*time.Hour).Unix() || *withExpiry.Expires > time.Now().Add(31*24*time.Hour).Unix() {
		t.Fatalf("expiry: %#v", withExpiry.Expires)
	}
	admin.call("DELETE", "/api/v1/accounts/root/tokens/"+created.ID, nil, nil, 200)
	admin.call("DELETE", "/api/v1/accounts/root/tokens/"+created.ID, nil, nil, 404)
	bearerClient(admin, token).call("GET", "/api/v1/session", nil, nil, 401)
}

func TestTokenAuth(t *testing.T) {
	admin := newClient(t)
	operator := scopedAccessClient(t, admin, "token-owner", true)
	created, token := createToken(t, operator, "token-owner", "automation")
	client := bearerClient(admin, token)
	// No cookie and no CSRF token: a mutation over a token succeeds.
	client.call("POST", "/api/v1/sites", map[string]string{"name": "site-a"}, nil, 201)
	var session map[string]any
	read(t, client.call("GET", "/api/v1/session", nil, nil, 200), &session)
	if _, ok := session["csrf_token"]; ok || session["username"] != "token-owner" || session["credential"] != "token" {
		t.Fatalf("token session: %#v", session)
	}
	refused := func(name string, c *testClient) {
		t.Helper()
		w := c.call("GET", "/api/v1/session", nil, nil, 401)
		if !strings.Contains(w.Body.String(), "invalid or expired token") {
			t.Fatalf("%s: %s", name, w.Body.String())
		}
	}
	wrongSecret := token[:len(token)-1] + map[bool]string{true: "1", false: "0"}[strings.HasSuffix(token, "0")]
	refused("wrong secret", bearerClient(admin, wrongSecret))
	refused("unknown id", bearerClient(admin, "nex_0123456789abcdef"+token[len("nex_")+16:]))
	refused("malformed", bearerClient(admin, "not-a-token"))
	// A bad bearer never falls back to a valid cookie.
	refused("bad bearer with cookie", &testClient{t: t, c: admin.c, cookie: admin.cookie, csrf: admin.csrf, bearer: "not-a-token"})
	execSQL(t, admin, "UPDATE api_tokens SET expires=? WHERE id=?", time.Now().Add(-time.Second).Unix(), created.ID)
	refused("expired", client)
	execSQL(t, admin, "UPDATE api_tokens SET expires=NULL WHERE id=?", created.ID)
	client.call("GET", "/api/v1/session", nil, nil, 200)
	admin.call("PUT", "/api/v1/accounts/token-owner", accountRequest{FullAccess: true, Disabled: true}, nil, 200)
	refused("disabled owner", client)
}

// TestOnlyBearerSchemeSelectsToken: another Authorization scheme, such as Basic added by a reverse proxy,
// leaves the cookie session in charge; the Bearer scheme matches in any case and never falls back.
func TestOnlyBearerSchemeSelectsToken(t *testing.T) {
	admin := newClient(t)
	_, token := createToken(t, admin, "root", "automation")
	send := func(method, path, authorization string, cookie bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://nex.test"+path, strings.NewReader(`{"name":"site-b"}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", authorization)
		if cookie {
			r.AddCookie(admin.cookie)
			r.Header.Set("X-CSRF-Token", admin.csrf)
		}
		w := httptest.NewRecorder()
		admin.c.Handler().ServeHTTP(w, r)
		return w
	}
	basic := "Basic ZXhhbXBsZTpleGFtcGxl"
	if w := send("GET", "/api/v1/session", basic, true); w.Code != 200 || !strings.Contains(w.Body.String(), `"credential":"session"`) {
		t.Fatalf("Basic header with a session cookie: %d %s", w.Code, w.Body)
	}
	if w := send("POST", "/api/v1/sites", basic, true); w.Code != 201 {
		t.Fatalf("Basic header with a session cookie and CSRF token: %d %s", w.Code, w.Body)
	}
	if w := send("GET", "/api/v1/session", basic, false); w.Code != 401 || strings.Contains(w.Body.String(), "token") {
		t.Fatalf("Basic header alone: %d %s", w.Code, w.Body)
	}
	if w := send("GET", "/api/v1/session", "bearer "+token, false); w.Code != 200 || !strings.Contains(w.Body.String(), `"credential":"token"`) {
		t.Fatalf("lower-case bearer scheme: %d %s", w.Code, w.Body)
	}
	if w := send("GET", "/api/v1/session", "BEARER not-a-token", true); w.Code != 401 || !strings.Contains(w.Body.String(), "invalid or expired token") {
		t.Fatalf("malformed Bearer with a session cookie: %d %s", w.Code, w.Body)
	}
}

func TestTokenFollowsOwnerLive(t *testing.T) {
	lab, vm := accessVMFixture(t)
	scope := accessScope{ClusterID: lab.cluster}
	operator := scopedAccessClient(t, lab.a, "example-operator", false, withAPITokens(operatorAt(scope)))
	_, token := createToken(t, operator, "example-operator", "power")
	client := bearerClient(lab.a, token)
	client.call("POST", "/api/v1/vms/"+vm.ID+"/power", map[string]string{"request_id": "token-start", "action": "start"}, nil, 202)
	lab.a.call("PUT", "/api/v1/accounts/example-operator", accountRequest{Access: []accessEntry{withAPITokens(viewerAt(scope))}}, nil, 200)
	client.call("POST", "/api/v1/vms/"+vm.ID+"/power", map[string]string{"request_id": "token-stop", "action": "shutdown"}, nil, 403)
	lab.a.call("DELETE", "/api/v1/accounts/example-operator", nil, nil, 200)
	client.call("GET", "/api/v1/session", nil, nil, 401)
	var left int
	if err := lab.a.c.db.QueryRow("SELECT count(*) FROM api_tokens").Scan(&left); err != nil || left != 0 {
		t.Fatalf("deleting the owner left %d tokens: %v", left, err)
	}
}

func TestFullAccessTokenManagesAccounts(t *testing.T) {
	admin := newClient(t)
	_, token := createToken(t, admin, "root", "accounts")
	client := bearerClient(admin, token)
	client.call("POST", "/api/v1/accounts", accountRequest{Username: "example-operator", Password: "long-enough-password"}, nil, 201)
	client.call("PUT", "/api/v1/accounts/example-operator", accountRequest{Disabled: true}, nil, 200)
	other, _ := createToken(t, client, "example-operator", "theirs")
	client.call("GET", "/api/v1/accounts/example-operator/tokens", nil, nil, 200)
	client.call("DELETE", "/api/v1/accounts/example-operator/tokens/"+other.ID, nil, nil, 200)
	client.call("DELETE", "/api/v1/accounts/example-operator", nil, nil, 200)
	// A token whose owner loses full access cannot write accounts.
	admin.call("POST", "/api/v1/accounts", accountRequest{Username: "second-admin", Password: "long-enough-password", FullAccess: true}, nil, 201)
	admin.call("PUT", "/api/v1/accounts/root", accountRequest{Access: []accessEntry{withAPITokens(viewerAt(accessScope{Global: true}))}}, nil, 200)
	client.call("POST", "/api/v1/accounts", accountRequest{Username: "refused", Password: "long-enough-password"}, nil, 403)
}

func TestOwnTokensNeedApiTokens(t *testing.T) {
	admin := newClient(t)
	execSQL(t, admin, "INSERT INTO sites(id,name) VALUES('site-a','Site A')")
	scope := accessScope{SiteID: "site-a"}
	without := scopedAccessClient(t, admin, "example-operator", false, viewerAt(scope))
	without.call("POST", "/api/v1/accounts/example-operator/tokens", map[string]string{"name": "mine"}, nil, 403)
	without.call("GET", "/api/v1/accounts/example-operator/tokens", nil, nil, 403)
	with := scopedAccessClient(t, admin, "token-user", false, withAPITokens(viewerAt(scope)))
	created, token := createToken(t, with, "token-user", "mine")
	with.call("GET", "/api/v1/accounts/token-user/tokens", nil, nil, 200)
	// Another account's tokens need full access, whether or not that account exists.
	with.call("GET", "/api/v1/accounts/root/tokens", nil, nil, 403)
	with.call("POST", "/api/v1/accounts/root/tokens", map[string]string{"name": "theirs"}, nil, 403)
	with.call("GET", "/api/v1/accounts/nobody/tokens", nil, nil, 403)
	with.call("DELETE", "/api/v1/accounts/root/tokens/"+created.ID, nil, nil, 403)
	// The token itself manages its owner's tokens.
	bearerClient(admin, token).call("DELETE", "/api/v1/accounts/token-user/tokens/"+created.ID, nil, nil, 200)
	admin.call("GET", "/api/v1/accounts/nobody/tokens", nil, nil, 404)
	// Removing Own API tokens stops the account's tokens.
	_, token = createToken(t, with, "token-user", "stopped")
	bearerClient(admin, token).call("GET", "/api/v1/session", nil, nil, 200)
	admin.call("PUT", "/api/v1/accounts/token-user", accountRequest{Access: []accessEntry{viewerAt(scope)}}, nil, 200)
	bearerClient(admin, token).call("GET", "/api/v1/session", nil, nil, 401)
}

// A token revoked while its create request was in flight does not mint a successor.
func TestRevokedTokenCannotMintASuccessor(t *testing.T) {
	admin := newClient(t)
	created, _ := createToken(t, admin, "root", "presenting")
	admin.call("DELETE", "/api/v1/accounts/root/tokens/"+created.ID, nil, nil, 200)
	request := httptest.NewRequest("POST", "https://nex.test/api/v1/accounts/root/tokens", strings.NewReader(`{"name":"successor"}`))
	request.SetPathValue("username", "root")
	response := httptest.NewRecorder()
	admin.c.createToken(response, withCredential(request, "token:"+created.ID+":presenting"), "root", "")
	var left int
	if err := admin.c.db.QueryRow("SELECT count(*) FROM api_tokens").Scan(&left); response.Code != 401 || err != nil || left != 0 {
		t.Fatalf("got %d with %d tokens left: %v", response.Code, left, err)
	}
	// So does one that expired meanwhile.
	expired, _ := createToken(t, admin, "root", "expired")
	execSQL(t, admin, "UPDATE api_tokens SET expires=1 WHERE id=?", expired.ID)
	request = httptest.NewRequest("POST", "https://nex.test/api/v1/accounts/root/tokens", strings.NewReader(`{"name":"successor"}`))
	request.SetPathValue("username", "root")
	response = httptest.NewRecorder()
	admin.c.createToken(response, withCredential(request, "token:"+expired.ID+":expired"), "root", "")
	if err := admin.c.db.QueryRow("SELECT count(*) FROM api_tokens WHERE name='successor'").Scan(&left); response.Code != 401 || err != nil || left != 0 {
		t.Fatalf("expired token got %d with %d successors: %v", response.Code, left, err)
	}
	// So does a session signed out while its create request was in flight.
	request = httptest.NewRequest("POST", "https://nex.test/api/v1/accounts/root/tokens", strings.NewReader(`{"name":"successor"}`))
	request.SetPathValue("username", "root")
	request.AddCookie(admin.cookie)
	admin.call("DELETE", "/api/v1/session", nil, nil, 200)
	response = httptest.NewRecorder()
	admin.c.createToken(response, withCredential(request, "session"), "root", "")
	if err := admin.c.db.QueryRow("SELECT count(*) FROM api_tokens WHERE name='successor'").Scan(&left); response.Code != 401 || err != nil || left != 0 {
		t.Fatalf("signed-out session got %d with %d tokens left: %v", response.Code, left, err)
	}
}

func TestTokenLimits(t *testing.T) {
	admin := newClient(t)
	for i := 0; i < 25; i++ {
		createToken(t, admin, "root", fmt.Sprintf("token-%d", i))
	}
	admin.call("POST", "/api/v1/accounts/root/tokens", map[string]string{"name": "token-25"}, nil, 409)
	execSQL(t, admin, "DELETE FROM api_tokens WHERE name='token-0'")
	admin.call("POST", "/api/v1/accounts/root/tokens", map[string]string{"name": "token-1"}, nil, 409)
	for _, body := range []map[string]any{
		{"name": "too-long", "expires_in_days": 400},
		{"name": "zero", "expires_in_days": 0},
		{"name": ""},
		{"name": strings.Repeat("n", 65)},
		{"name": "line\nbreak"},
	} {
		admin.call("POST", "/api/v1/accounts/root/tokens", body, nil, 400)
	}
	createToken(t, admin, "root", strings.Repeat("n", 64))
}

func TestLastUsedThrottled(t *testing.T) {
	admin := newClient(t)
	created, token := createToken(t, admin, "root", "polling")
	client := bearerClient(admin, token)
	lastUsed := func() int64 {
		t.Helper()
		var v int64
		if err := admin.c.db.QueryRow("SELECT coalesce(last_used,0) FROM api_tokens WHERE id=?", created.ID).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	client.call("GET", "/api/v1/session", nil, nil, 200)
	if lastUsed() < time.Now().Add(-5*time.Second).Unix() {
		t.Fatal("first use not recorded")
	}
	recent := time.Now().Add(-30 * time.Second).Unix()
	execSQL(t, admin, "UPDATE api_tokens SET last_used=? WHERE id=?", recent, created.ID)
	client.call("GET", "/api/v1/session", nil, nil, 200)
	if lastUsed() != recent {
		t.Fatal("last_used written again within 60 seconds")
	}
	execSQL(t, admin, "UPDATE api_tokens SET last_used=? WHERE id=?", time.Now().Add(-61*time.Second).Unix(), created.ID)
	client.call("GET", "/api/v1/session", nil, nil, 200)
	if lastUsed() < time.Now().Add(-5*time.Second).Unix() {
		t.Fatal("last_used not refreshed after 60 seconds")
	}
	// A refused request is no use: an owner without Own API tokens leaves Last used alone.
	execSQL(t, admin, "INSERT INTO sites(id,name) VALUES('site-a','Site A')")
	owner := scopedAccessClient(t, admin, "token-owner", false, withAPITokens(viewerAt(accessScope{SiteID: "site-a"})))
	refused, refusedToken := createToken(t, owner, "token-owner", "refused")
	admin.call("PUT", "/api/v1/accounts/token-owner", accountRequest{Access: []accessEntry{viewerAt(accessScope{SiteID: "site-a"})}}, nil, 200)
	bearerClient(admin, refusedToken).call("GET", "/api/v1/session", nil, nil, 401)
	var used sql.NullInt64
	if err := admin.c.db.QueryRow("SELECT last_used FROM api_tokens WHERE id=?", refused.ID).Scan(&used); err != nil || used.Valid {
		t.Fatalf("a refused request recorded use %v: %v", used, err)
	}
}

func TestLogoutWithTokenIs400(t *testing.T) {
	admin := newClient(t)
	_, token := createToken(t, admin, "root", "logout")
	w := bearerClient(admin, token).call("DELETE", "/api/v1/session", nil, nil, 400)
	if !strings.Contains(w.Body.String(), "Token requests have no session") {
		t.Fatal(w.Body.String())
	}
	admin.call("GET", "/api/v1/session", nil, nil, 200)
}

func TestConsoleRefusedOverToken(t *testing.T) {
	lab, vm := accessVMFixture(t)
	_, token := createToken(t, lab.a, "root", "console")
	client := bearerClient(lab.a, token)
	for _, path := range []string{"/api/v1/vms/" + vm.ID + "/console", "/api/v1/hosts/" + lab.host.HostID + "/console"} {
		w := client.call("POST", path, map[string]any{}, nil, 403)
		if !strings.Contains(w.Body.String(), "Consoles need a signed-in browser session.") {
			t.Fatalf("%s: %s", path, w.Body.String())
		}
	}
	client.call("GET", "/api/v1/vms/"+vm.ID+"/console/ticket", nil, nil, 403)
	lab.a.c.consoles.mu.Lock()
	held := len(lab.a.c.consoles.sessions)
	lab.a.c.consoles.mu.Unlock()
	if held != 0 {
		t.Fatalf("token requests hold %d console slots", held)
	}
}

func TestAuditRecordsCredential(t *testing.T) {
	admin := newClient(t)
	created, token := createToken(t, admin, "root", "audited")
	admin.call("POST", "/api/v1/sites", map[string]string{"name": "site-a"}, nil, 201)
	bearerClient(admin, token).call("POST", "/api/v1/sites", map[string]string{"name": "site-b"}, nil, 201)
	admin.call("DELETE", "/api/v1/accounts/root/tokens/"+created.ID, nil, nil, 200)
	rows, err := admin.c.db.Query("SELECT action,credential,detail FROM audit WHERE actor='root' ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var action, credential, detail string
		if err := rows.Scan(&action, &credential, &detail); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(detail, token[len("nex_")+17:]) {
			t.Fatalf("%s records the token secret", action)
		}
		got = append(got, action+" "+credential+" "+detail)
	}
	tokenCredential := "token:" + created.ID + ":audited"
	want := []string{
		"token.create session " + created.ID + " audited",
		"site.create session ",
		"site.create " + tokenCredential + " ",
		"token.revoke session " + created.ID + " audited",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("audit rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	var audit []struct{ Credential string }
	read(t, admin.call("GET", "/api/v1/audit", nil, nil, 200), &audit)
	if len(audit) < 2 || audit[1].Credential != tokenCredential {
		t.Fatalf("audit list credential: %#v", audit)
	}
}

// A token cannot mint a token that outlives it.
func TestTokenCannotOutliveItsMaker(t *testing.T) {
	admin := newClient(t)
	var maker struct {
		apiToken
		Token string `json:"token"`
	}
	read(t, admin.call("POST", "/api/v1/accounts/root/tokens", map[string]any{"name": "maker", "expires_in_days": 30}, nil, 201), &maker)
	client := bearerClient(admin, maker.Token)
	client.call("POST", "/api/v1/accounts/root/tokens", map[string]any{"name": "forever"}, nil, 403)
	client.call("POST", "/api/v1/accounts/root/tokens", map[string]any{"name": "longer", "expires_in_days": 90}, nil, 403)
	execSQL(t, admin, "UPDATE api_tokens SET expires=? WHERE id=?", time.Now().AddDate(1, 1, 0).Unix(), maker.ID)
	client.call("POST", "/api/v1/accounts/root/tokens", map[string]any{"name": "shorter", "expires_in_days": 365}, nil, 201)
}
