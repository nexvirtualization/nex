// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"github.com/nexvirtualization/nex/internal/websecurity"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func sessionState(s *Service, cookie string) session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions[cookie]
}
func setSession(s *Service, cookie string, f func(*session)) {
	s.mu.Lock()
	v := s.sessions[cookie]
	f(&v)
	s.sessions[cookie] = v
	s.mu.Unlock()
}
func sessionFields(t *testing.T, body []byte) (idle, abs int) {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatal(err)
	}
	i, ok1 := v["idle_expires_in"].(float64)
	e, ok2 := v["expires_in"].(float64)
	if !ok1 || !ok2 || v["username"] != "root" || v["csrf_token"] == "" {
		t.Fatalf("session shape: %s", body)
	}
	return int(i), int(e)
}

func TestSessionRefreshRenewsIdleOnly(t *testing.T) {
	s, _ := testService(t)
	cookie, csrf := loginLocal(t, s)
	const url = "/api/local/v1/session/refresh"
	before := sessionState(s, cookie)
	setSession(s, cookie, func(v *session) { v.IdleExpires = time.Now().Add(time.Minute) })
	if w := callLocal(s, "GET", "/api/local/v1/session", nil, cookie, "", ""); w.Code != 200 {
		t.Fatal(w.Code)
	} else if idle, abs := sessionFields(t, w.Body.Bytes()); idle > 60 || abs < int(websecurity.AbsoluteLifetime/time.Second)-5 {
		t.Fatal("GET fields", idle, abs)
	}
	if got := sessionState(s, cookie).IdleExpires; time.Until(got) > time.Minute {
		t.Fatal("GET renewed idle lifetime")
	}
	w := callLocal(s, "POST", url, map[string]string{}, cookie, csrf, "https://core.test")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	idle, abs := sessionFields(t, w.Body.Bytes())
	if idle < int(websecurity.IdleLifetime/time.Second)-5 || idle > int(websecurity.IdleLifetime/time.Second) || abs > int(websecurity.AbsoluteLifetime/time.Second) {
		t.Fatal("refresh fields", idle, abs)
	}
	if after := sessionState(s, cookie); after.Expires != before.Expires || after.CSRF != before.CSRF {
		t.Fatal("refresh changed absolute limit or CSRF token")
	}
}

func TestSessionRefreshRejections(t *testing.T) {
	s, _ := testService(t)
	cookie, csrf := loginLocal(t, s)
	const url = "/api/local/v1/session/refresh"
	if w := callLocal(s, "POST", url, map[string]string{}, cookie, "", "https://core.test"); w.Code != 403 {
		t.Fatal("missing CSRF", w.Code)
	}
	if w := callLocal(s, "POST", url, map[string]string{}, cookie, csrf, "https://evil.test"); w.Code != 403 {
		t.Fatal("cross-origin", w.Code)
	}
	if w := callLocal(s, "POST", url, map[string]string{}, "", csrf, "https://core.test"); w.Code != 401 {
		t.Fatal("no cookie", w.Code)
	}
	setSession(s, cookie, func(v *session) { v.IdleExpires = time.Now().Add(-time.Second) })
	if w := callLocal(s, "POST", url, map[string]string{}, cookie, csrf, "https://core.test"); w.Code != 401 {
		t.Fatal("idle expired", w.Code)
	}
	setSession(s, cookie, func(v *session) {
		v.IdleExpires = time.Now().Add(time.Minute)
		v.Expires = time.Now().Add(-time.Second)
	})
	if w := callLocal(s, "POST", url, map[string]string{}, cookie, csrf, "https://core.test"); w.Code != 401 {
		t.Fatal("absolute expired", w.Code)
	}
}

func TestSessionRefreshNearAbsoluteLimitNeverExtends(t *testing.T) {
	s, _ := testService(t)
	cookie, csrf := loginLocal(t, s)
	limit := time.Now().Add(90 * time.Second)
	setSession(s, cookie, func(v *session) { v.Expires = limit })
	w := callLocal(s, "POST", "/api/local/v1/session/refresh", map[string]string{}, cookie, csrf, "https://core.test")
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	if _, abs := sessionFields(t, w.Body.Bytes()); abs > 90 {
		t.Fatal("absolute remaining grew", abs)
	}
	if !sessionState(s, cookie).Expires.Equal(limit) {
		t.Fatal("absolute limit moved")
	}
}

func TestSessionRefreshAfterSignOutDoesNotResurrect(t *testing.T) {
	s, _ := testService(t)
	cookie, csrf := loginLocal(t, s)
	if w := callLocal(s, "DELETE", "/api/local/v1/session", nil, cookie, csrf, "https://core.test"); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := callLocal(s, "POST", "/api/local/v1/session/refresh", map[string]string{}, cookie, csrf, "https://core.test"); w.Code != 401 {
		t.Fatal("refresh after sign-out", w.Code)
	}
	// Sign-out lands between the middleware renewal and the handler lookup.
	cookie, csrf = loginLocal(t, s)
	h := s.auth(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		delete(s.sessions, cookie)
		s.mu.Unlock()
		s.refreshSession(w, r)
	})
	r := httptest.NewRequest("POST", "https://core.test/api/local/v1/session/refresh", bytes.NewReader([]byte("{}")))
	r.TLS = &tls.ConnectionState{}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", csrf)
	r.AddCookie(&http.Cookie{Name: "__Host-nex_local_session", Value: cookie})
	w := httptest.NewRecorder()
	h(w, r)
	if w.Code != 401 || len(s.sessions) != 0 {
		t.Fatal("raced sign-out resurrected", w.Code, len(s.sessions))
	}
}

func TestSessionRefreshBodyRejectionStillRenews(t *testing.T) {
	s, _ := testService(t)
	cookie, csrf := loginLocal(t, s)
	send := func(contentType, body string) int {
		setSession(s, cookie, func(v *session) { v.IdleExpires = time.Now().Add(time.Minute) })
		r := httptest.NewRequest("POST", "https://core.test/api/local/v1/session/refresh", bytes.NewReader([]byte(body)))
		r.TLS = &tls.ConnectionState{}
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		r.Header.Set("Origin", "https://core.test")
		r.Header.Set("X-CSRF-Token", csrf)
		r.AddCookie(&http.Cookie{Name: "__Host-nex_local_session", Value: cookie})
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if time.Until(sessionState(s, cookie).IdleExpires) < 29*time.Minute {
			t.Fatalf("%q %q did not renew idle lifetime", contentType, body)
		}
		return w.Code
	}
	for _, c := range []struct {
		ct, body string
		want     int
	}{{"text/plain", "{}", 415}, {"", "{}", 415}, {"application/json", `{"x":1}`, 400}, {"application/json", "null", 400}, {"application/json", "[]", 400}, {"application/json", "{} {}", 400}, {"application/json", "{", 400}, {"application/json", "{}", 200}} {
		if got := send(c.ct, c.body); got != c.want {
			t.Fatalf("%q %q: %d want %d", c.ct, c.body, got, c.want)
		}
	}
}
