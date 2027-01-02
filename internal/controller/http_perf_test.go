// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func addClientAuth(a *testClient, req *http.Request) {
	if a.cookie != nil {
		req.AddCookie(a.cookie)
	}
	if a.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+a.bearer)
	}
}

func TestHTTPCompressionAndStaticCaching(t *testing.T) {
	webDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(webDir, "chunks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(webDir, "guest-os"), 0o755); err != nil {
		t.Fatal(err)
	}
	bigJS := strings.Repeat("export const hello = 'nex-controller-chunk';\n", 100)
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte(`<!doctype html><script type="module" src="/app.js" nonce="__NEX_STYLE_NONCE__"></script>`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(webDir, "app.js"), []byte(bigJS), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(webDir, "chunks", "chunk-ABC12345.js"), []byte(bigJS), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(webDir, "guest-os", "linux.svg"), []byte("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 10 10'><circle cx='5' cy='5' r='4'/></svg>"), 0o644); err != nil {
		t.Fatal(err)
	}

	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	c, err := Open(Config{
		DataDir:  dataDir,
		Username: "admin",
		Password: "secret-password-123",
		UIPath:   webDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	index := httptest.NewRecorder()
	c.Handler().ServeHTTP(index, httptest.NewRequest(http.MethodGet, "/", nil))
	policy := index.Header().Get("Content-Security-Policy")
	_, nonce, found := strings.Cut(policy, "'nonce-")
	nonce, _, _ = strings.Cut(nonce, "'")
	if index.Code != http.StatusOK || !found || nonce == "" ||
		!strings.Contains(index.Body.String(), `nonce="`+nonce+`"`) ||
		index.Header().Get("Cache-Control") != "no-store" || index.Header().Get("ETag") != "" {
		t.Fatalf("index did not receive a matching style nonce: status=%d, policy=%q", index.Code, policy)
	}

	// Immutable chunks can be cached even when served with Brotli compression.
	req := httptest.NewRequest("GET", "/chunks/chunk-ABC12345.js", nil)
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")
	w := httptest.NewRecorder()
	c.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("chunk status=%d", w.Code)
	}
	if cc := w.Header().Get("Cache-Control"); !strings.Contains(cc, "immutable") || !strings.Contains(cc, "31536000") {
		t.Fatalf("chunk Cache-Control=%q", cc)
	}
	if enc := w.Header().Get("Content-Encoding"); enc != "br" {
		t.Fatalf("chunk Content-Encoding=%q want br", enc)
	}
	decoded, err := io.ReadAll(brotli.NewReader(bytes.NewReader(w.Body.Bytes())))
	if err != nil || string(decoded) != bigJS {
		t.Fatalf("brotli decode failed: err=%v len=%d", err, len(decoded))
	}
	etag := w.Header().Get("ETag")
	if etag == "" {
		t.Fatal("missing ETag on chunk")
	}

	req304 := httptest.NewRequest("GET", "/chunks/chunk-ABC12345.js", nil)
	req304.Header.Set("If-None-Match", etag)
	req304.Header.Set("Accept-Encoding", "br")
	w304 := httptest.NewRecorder()
	c.Handler().ServeHTTP(w304, req304)
	if w304.Code != http.StatusNotModified || w304.Body.Len() != 0 {
		t.Fatalf("chunk 304 status=%d len=%d", w304.Code, w304.Body.Len())
	}

	// app.js requires revalidation and supports gzip fallback.
	reqGzip := httptest.NewRequest("GET", "/app.js", nil)
	reqGzip.Header.Set("Accept-Encoding", "gzip")
	wGzip := httptest.NewRecorder()
	c.Handler().ServeHTTP(wGzip, reqGzip)
	if wGzip.Code != http.StatusOK {
		t.Fatalf("app.js status=%d", wGzip.Code)
	}
	if cc := wGzip.Header().Get("Cache-Control"); !strings.Contains(cc, "no-cache") {
		t.Fatalf("app.js Cache-Control=%q", cc)
	}
	if enc := wGzip.Header().Get("Content-Encoding"); enc != "gzip" {
		t.Fatalf("app.js Content-Encoding=%q want gzip", enc)
	}
	gzr, err := gzip.NewReader(bytes.NewReader(wGzip.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	gzBody, err := io.ReadAll(gzr)
	gzr.Close()
	if err != nil || string(gzBody) != bigJS {
		t.Fatalf("gzip decode failed: err=%v len=%d", err, len(gzBody))
	}

	// Even uncompressed guest OS icons need Vary: Accept-Encoding and a long max-age.
	reqSVG := httptest.NewRequest("GET", "/guest-os/linux.svg", nil)
	wSVG := httptest.NewRecorder()
	c.Handler().ServeHTTP(wSVG, reqSVG)
	if wSVG.Code != http.StatusOK || !strings.Contains(wSVG.Header().Get("Cache-Control"), "max-age=86400") {
		t.Fatalf("svg status=%d cc=%q", wSVG.Code, wSVG.Header().Get("Cache-Control"))
	}
	if !strings.Contains(wSVG.Header().Get("Vary"), "Accept-Encoding") {
		t.Fatalf("uncompressed static svg missing Vary: Accept-Encoding: %q", wSVG.Header().Get("Vary"))
	}

	// Range responses keep Content-Range and stay uncompressed.
	// Even a matching If-None-Match must leave the status at 206.
	reqRange := httptest.NewRequest("GET", "/chunks/chunk-ABC12345.js", nil)
	reqRange.Header.Set("Range", "bytes=0-15")
	reqRange.Header.Set("If-None-Match", etag)
	reqRange.Header.Set("Accept-Encoding", "br, gzip")
	wRange := httptest.NewRecorder()
	c.Handler().ServeHTTP(wRange, reqRange)
	if wRange.Code != http.StatusPartialContent {
		t.Fatalf("range status=%d want 206", wRange.Code)
	}
	if enc := wRange.Header().Get("Content-Encoding"); enc != "" {
		t.Fatalf("206 range response must not be compressed, got Content-Encoding=%q", enc)
	}
	if cr := wRange.Header().Get("Content-Range"); cr == "" || wRange.Body.String() != bigJS[:16] {
		t.Fatalf("range mismatch: Content-Range=%q body=%q", cr, wRange.Body.String())
	}

	// The higher Accept-Encoding weight wins.
	reqQ := httptest.NewRequest("GET", "/app.js", nil)
	reqQ.Header.Set("Accept-Encoding", "br;q=0.1, gzip;q=1.0")
	wQ := httptest.NewRecorder()
	c.Handler().ServeHTTP(wQ, reqQ)
	if enc := wQ.Header().Get("Content-Encoding"); enc != "gzip" {
		t.Fatalf("q-value negotiation got %q, want gzip", enc)
	}
}

func TestAPIETagCompressionAndNoStorePolicy(t *testing.T) {
	l := newAppsLab(t)

	// Sensitive endpoints keep Cache-Control: no-store and never emit ETag.
	wSess := callRaw(l.a, "GET", "/api/v1/session", nil)
	if wSess.Code != http.StatusOK {
		t.Fatalf("session status=%d", wSess.Code)
	}
	if cc := wSess.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("session Cache-Control=%q want no-store", cc)
	}
	if etag := wSess.Header().Get("ETag"); etag != "" {
		t.Fatalf("session unexpectedly returned ETag=%q", etag)
	}

	// Polled inventory endpoints emit weak ETag, preserve Cache-Control: no-store, and return 304 when unchanged.
	req := httptest.NewRequest("GET", "/api/v1/state?operations_limit=10", nil)
	req.Header.Set("Accept-Encoding", "br")
	addClientAuth(l.a, req)
	w := httptest.NewRecorder()
	l.a.c.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("state status=%d body=%s", w.Code, w.Body.String())
	}
	etag := w.Header().Get("ETag")
	if !strings.HasPrefix(etag, `W/"`) {
		t.Fatalf("state ETag=%q want weak ETag W/\"...\"", etag)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("state Cache-Control=%q want no-store", cc)
	}
	if enc := w.Header().Get("Content-Encoding"); enc != "br" {
		t.Fatalf("state Content-Encoding=%q want br", enc)
	}

	req2 := httptest.NewRequest("GET", "/api/v1/state?operations_limit=10", nil)
	req2.Header.Set("If-None-Match", etag)
	req2.Header.Set("Accept-Encoding", "br")
	addClientAuth(l.a, req2)
	w2 := httptest.NewRecorder()
	l.a.c.Handler().ServeHTTP(w2, req2)
	if w2.Code != http.StatusNotModified || w2.Body.Len() != 0 {
		t.Fatalf("state 304 status=%d bodyLen=%d", w2.Code, w2.Body.Len())
	}
}

func TestCatalogueLogoSplitCacheFilterAndPagination(t *testing.T) {
	l := newAppsLab(t)
	logoSVG := []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><rect width="16" height="16"/></svg>`)
	catalogue := protocol.AppsCatalogue{
		Sources: []protocol.CatalogueStatus{{ID: "official", Name: "Official", Official: true, Commit: "abc123", IssuesURL: protocol.OfficialCatalogueIssuesURL}},
		Entries: []protocol.CatalogueEntry{
			{CatalogueID: "official", AppID: "alpha", Name: "Alpha Media", Summary: "Stream music", Category: "Media", Digest: "sha256:1", Logo: logoSVG, LogoType: "image/svg+xml"},
			{CatalogueID: "official", AppID: "beta", Name: "Beta Files", Summary: "Sync docs", Category: "Storage", Digest: "sha256:2", Logo: logoSVG, LogoType: "image/svg+xml"},
			{CatalogueID: "official", AppID: "gamma", Name: "Gamma Notes", Summary: "Write notes", Category: "Productivity", Digest: "sha256:3"},
		},
	}
	coreCalls := 0
	answer := func(req protocol.ClusterRequest) protocol.ClusterResult {
		coreCalls++
		return appsAnswer(req, protocol.AppsAnswer{Catalogue: &catalogue})
	}

	// First GET populates server cache, keeps inline logo by default (backwards compatible),
	// sets logo_url, and populates issues_url for the official catalogue at the client boundary.
	w := l.ask("GET", l.appsPath("/catalogue"), nil, answer)
	if w.Code != http.StatusOK {
		t.Fatalf("catalogue status=%d body=%s", w.Code, w.Body.String())
	}
	if coreCalls != 1 {
		t.Fatalf("expected 1 core call, got %d", coreCalls)
	}
	var got protocol.AppsCatalogue
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Entries) != 3 {
		t.Fatalf("len=%d want 3", len(got.Entries))
	}
	if !bytes.Equal(got.Entries[0].Logo, logoSVG) {
		t.Fatalf("expected inline logo preserved by default for backwards compatibility")
	}
	if len(got.Sources) != 1 || got.Sources[0].IssuesURL != protocol.OfficialCatalogueIssuesURL {
		t.Fatalf("official catalogue missing issues_url: %+v", got.Sources)
	}
	wantLogoPrefix := "/api/v1/clusters/" + l.master.cluster + "/apps/catalogue/logos/official/alpha"
	if !strings.HasPrefix(got.Entries[0].LogoURL, wantLogoPrefix+"?v=") {
		t.Fatalf("logo_url=%q want prefix %q", got.Entries[0].LogoURL, wantLogoPrefix+"?v=")
	}
	wantLogoURL := got.Entries[0].LogoURL
	if got.Entries[2].LogoURL != "" {
		t.Fatalf("entry without logo should not get logo_url, got %q", got.Entries[2].LogoURL)
	}

	// Second GET hits Controller cache directly (0 extra Core calls) and supports ETag/304.
	wCached := callRaw(l.a, "GET", l.appsPath("/catalogue?include_logos=0"), nil)
	if wCached.Code != http.StatusOK || coreCalls != 1 {
		t.Fatalf("cached catalogue status=%d coreCalls=%d", wCached.Code, coreCalls)
	}
	var stripped protocol.AppsCatalogue
	if err := json.Unmarshal(wCached.Body.Bytes(), &stripped); err != nil {
		t.Fatal(err)
	}
	if len(stripped.Entries[0].Logo) != 0 || stripped.Entries[0].LogoURL != wantLogoURL {
		t.Fatalf("expected inline logo omitted with include_logos=0, got len=%d url=%q", len(stripped.Entries[0].Logo), stripped.Entries[0].LogoURL)
	}
	etag := wCached.Header().Get("ETag")
	if etag == "" {
		t.Fatal("catalogue missing ETag")
	}
	req304 := httptest.NewRequest("GET", l.appsPath("/catalogue?include_logos=0"), nil)
	req304.Header.Set("If-None-Match", etag)
	addClientAuth(l.a, req304)
	w304 := httptest.NewRecorder()
	l.a.c.Handler().ServeHTTP(w304, req304)
	if w304.Code != http.StatusNotModified {
		t.Fatalf("catalogue 304 status=%d", w304.Code)
	}

	// Filtering & pagination (?q=, ?category=, ?limit=, ?offset=).
	wFilt := callRaw(l.a, "GET", l.appsPath("/catalogue?include_logos=0&q=files&category=Storage&limit=1&offset=0"), nil)
	if wFilt.Code != http.StatusOK {
		t.Fatalf("filtered status=%d", wFilt.Code)
	}
	var filtered protocol.AppsCatalogue
	if err := json.Unmarshal(wFilt.Body.Bytes(), &filtered); err != nil {
		t.Fatal(err)
	}
	if filtered.Total != 1 || len(filtered.Entries) != 1 || filtered.Entries[0].AppID != "beta" {
		t.Fatalf("filtered=%+v", filtered)
	}

	// Logo endpoint serves image with immutable Cache-Control, sandbox CSP, ETag, and 304.
	wLogo := callRaw(l.a, "GET", wantLogoURL, nil)
	if wLogo.Code != http.StatusOK {
		t.Fatalf("logo status=%d body=%s", wLogo.Code, wLogo.Body.String())
	}
	if ct := wLogo.Header().Get("Content-Type"); !strings.Contains(ct, "image/svg+xml") {
		t.Fatalf("logo content-type=%q", ct)
	}
	if cc := wLogo.Header().Get("Cache-Control"); !strings.Contains(cc, "immutable") {
		t.Fatalf("logo cache-control=%q", cc)
	}
	if csp := wLogo.Header().Get("Content-Security-Policy"); csp != "sandbox" {
		t.Fatalf("logo CSP=%q want sandbox", csp)
	}
	if !bytes.Equal(wLogo.Body.Bytes(), logoSVG) {
		t.Fatalf("logo body mismatch")
	}
	logoETag := wLogo.Header().Get("ETag")
	reqLogo304 := httptest.NewRequest("GET", wantLogoURL, nil)
	reqLogo304.Header.Set("If-None-Match", logoETag)
	addClientAuth(l.a, reqLogo304)
	wLogo304 := httptest.NewRecorder()
	l.a.c.Handler().ServeHTTP(wLogo304, reqLogo304)
	if wLogo304.Code != http.StatusNotModified {
		t.Fatalf("logo 304 status=%d", wLogo304.Code)
	}

	// Permission check: account without app.read is rejected with 403.
	noApps := scopedAccessClient(t, l.a, "no-apps", false, accessEntry{Scope: accessScope{ClusterID: l.master.cluster}, Permissions: withRequirements("inventory.read")})
	noApps.call("GET", wantLogoURL, nil, nil, http.StatusForbidden)

	// Failed/empty refresh evicts stale cache so next GET hits Core again.
	l.send(&l.master, nil)
	errCat := protocol.AppsCatalogue{
		Sources: []protocol.CatalogueStatus{{ID: "official", Name: "Official", Official: true, Error: "network unreachable"}},
		Entries: []protocol.CatalogueEntry{},
	}
	wErr := l.ask("POST", l.appsPath("/catalogue/refresh"), nil, func(req protocol.ClusterRequest) protocol.ClusterResult {
		coreCalls++
		return appsAnswer(req, protocol.AppsAnswer{Catalogue: &errCat})
	})
	if wErr.Code != http.StatusOK {
		t.Fatalf("error refresh status=%d", wErr.Code)
	}
	callsBefore := coreCalls
	wAfterErr := l.ask("GET", l.appsPath("/catalogue"), nil, answer)
	if wAfterErr.Code != http.StatusOK || coreCalls != callsBefore+1 {
		t.Fatalf("expected cache eviction after failed refresh: status=%d calls=%d want %d", wAfterErr.Code, coreCalls, callsBefore+1)
	}

	// buildCachedCatalogue handles nil safely without panicking.
	if nilBuilt := buildCachedCatalogue(l.master.cluster, nil, ""); nilBuilt == nil || nilBuilt.full == nil || nilBuilt.logos == nil {
		t.Fatalf("buildCachedCatalogue(nil) returned unsafe nil: %+v", nilBuilt)
	}
}

func TestHostsSummaryAndPaginationEndpoints(t *testing.T) {
	l := newAppsLab(t)
	l.master.inv.Disks = []protocol.Disk{{Name: "sda", SizeBytes: 100 << 30}}
	l.master.inv.CPUModels = []string{"EPYC-Rome", "Skylake-Server"}
	l.master.inv.ManagementNetwork = &protocol.ManagementNetworkStatus{
		Revision:         2,
		Stage:            protocol.ManagementNetworkApplied,
		OperationID:      "mn-1",
		WindowSeconds:    600,
		SecondsRemaining: 420,
		Spec:             &protocol.ManagementNetworkSpec{Interfaces: []protocol.ManagementNIC{{Name: "nex0", Mode: "dhcp", Management: true}}},
	}
	l.master.inv.ObservedAt = time.Now().UTC()
	l.send(&l.master, nil)

	// Summary hosts strips heavy fields (cpu_models, managed catalogs/apps) while preserving active
	// unconfirmed management-network confirmation state without heavy spec/current detail.
	var summaryHosts []protocol.Host
	read(t, l.a.call("GET", "/api/v1/hosts?fields=summary", nil, nil, http.StatusOK), &summaryHosts)
	if len(summaryHosts) == 0 || summaryHosts[0].Inventory == nil {
		t.Fatalf("expected summary hosts, got %+v", summaryHosts)
	}
	for _, h := range summaryHosts {
		if h.ID == l.master.id {
			if len(h.Inventory.Disks) != 0 || len(h.Inventory.CPUModels) != 0 || (h.Inventory.Managed != nil && h.Inventory.Managed.Apps != nil) {
				t.Fatalf("summary host kept heavy fields: disks=%d cpuModels=%d managed=%+v", len(h.Inventory.Disks), len(h.Inventory.CPUModels), h.Inventory.Managed)
			}
			mn := h.Inventory.ManagementNetwork
			if mn == nil || mn.Stage != protocol.ManagementNetworkApplied || mn.OperationID != "mn-1" || mn.SecondsRemaining != 420 || mn.Spec != nil || mn.Current != nil {
				t.Fatalf("summary host management_network = %+v, want lightweight applied status", mn)
			}
		}
	}

	// Full host lookup by id returns full inventory including cpu_models and managed state.
	var fullHosts []protocol.Host
	read(t, l.a.call("GET", "/api/v1/hosts?id="+l.master.id+"&include=inventory", nil, nil, http.StatusOK), &fullHosts)
	if len(fullHosts) != 1 || fullHosts[0].Inventory == nil || len(fullHosts[0].Inventory.CPUModels) != 2 || fullHosts[0].Inventory.Managed == nil || fullHosts[0].Inventory.Managed.Apps == nil {
		t.Fatalf("full host missing inventory fields: count=%d inv=%+v", len(fullHosts), fullHosts[0].Inventory)
	}

	// Operations pagination (?limit=&before=).
	now := time.Now().UTC()
	for i := 0; i < 4; i++ {
		ts := now.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano)
		if _, err := l.a.c.db.Exec(
			`INSERT INTO operations(id,request_id,host_id,kind,status,actor,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`,
			"op-page-"+string(rune('a'+i)), "req-page-"+string(rune('a'+i)), l.master.id, "refresh-inventory", "succeeded", "admin", ts, ts,
		); err != nil {
			t.Fatal(err)
		}
	}
	var page1 []protocol.Operation
	read(t, l.a.call("GET", "/api/v1/operations?limit=2", nil, nil, http.StatusOK), &page1)
	if len(page1) != 2 {
		t.Fatalf("page1 len=%d", len(page1))
	}
	var page2 []protocol.Operation
	read(t, l.a.call("GET", "/api/v1/operations?limit=2&before="+page1[1].CreatedAt.Format(time.RFC3339Nano), nil, nil, http.StatusOK), &page2)
	if len(page2) != 2 || page2[0].ID == page1[0].ID || page2[0].ID == page1[1].ID {
		t.Fatalf("page2 overlap or wrong count: page1=%v page2=%v", page1, page2)
	}

	// Audit pagination (?limit=&before=).
	var audit1 []protocol.Audit
	read(t, l.a.call("GET", "/api/v1/audit?limit=1", nil, nil, http.StatusOK), &audit1)
	if len(audit1) != 1 {
		t.Fatalf("audit1 len=%d", len(audit1))
	}
	var audit2 []protocol.Audit
	read(t, l.a.call("GET", "/api/v1/audit?limit=5&before="+jsonInt(audit1[0].ID), nil, nil, http.StatusOK), &audit2)
	for _, rec := range audit2 {
		if rec.ID >= audit1[0].ID {
			t.Fatalf("audit before cursor returned id %d >= %d", rec.ID, audit1[0].ID)
		}
	}

	// /api/v1/state returns batched summary and respects scoped permissions.
	var state struct {
		Sites      []protocol.Site      `json:"sites"`
		Clusters   []protocol.Cluster   `json:"clusters"`
		Hosts      []protocol.Host      `json:"hosts"`
		Operations []protocol.Operation `json:"operations"`
	}
	read(t, l.a.call("GET", "/api/v1/state?operations_limit=2", nil, nil, http.StatusOK), &state)
	if len(state.Sites) == 0 || len(state.Clusters) == 0 || len(state.Hosts) == 0 || len(state.Operations) != 2 {
		t.Fatalf("unexpected state counts: sites=%d clusters=%d hosts=%d ops=%d", len(state.Sites), len(state.Clusters), len(state.Hosts), len(state.Operations))
	}
	scoped := scopedAccessClient(t, l.a, "scoped-state", false, accessEntry{Scope: accessScope{ClusterID: l.master.cluster}, Permissions: withRequirements("inventory.read")})
	wScoped := callRaw(scoped, "GET", "/api/v1/state?operations_limit=2", nil)
	if wScoped.Code != http.StatusOK {
		t.Fatalf("scoped state status=%d body=%s", wScoped.Code, wScoped.Body.String())
	}
	if strings.Contains(wScoped.Body.String(), `"payload"`) {
		t.Fatalf("scoped state leaked restricted operation payload")
	}
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestHTTP2AndSSEEvents(t *testing.T) {
	l := newAppsLab(t)
	srv := httptest.NewUnstartedServer(l.a.c.Handler())
	srv.EnableHTTP2 = true
	srv.TLS = l.a.c.TLSConfig()
	srv.StartTLS()
	defer srv.Close()

	// Verify TLSConfig advertises h2 alongside http/1.1 and negotiates HTTP/2.
	h2Client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			ForceAttemptHTTP2: true,
		},
	}
	resp, err := h2Client.Get(srv.URL + "/api/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("expected HTTP/2, got %s", resp.Proto)
	}

	// Verify SSE /api/v1/events emits ready and change events on host report.
	req, err := http.NewRequest("GET", srv.URL+"/api/v1/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	addClientAuth(l.a, req)
	sseResp, err := h2Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("sse status=%d", sseResp.StatusCode)
	}
	if ct := sseResp.Header.Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("sse content-type=%q", ct)
	}
	if enc := sseResp.Header.Get("Content-Encoding"); enc != "" {
		t.Fatalf("sse must not be compressed, got Content-Encoding=%q", enc)
	}
	lines := make(chan string, 32)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()

	gotReady := false
	deadline := time.After(3 * time.Second)
	for !gotReady {
		select {
		case line := <-lines:
			if strings.HasPrefix(line, "event: ready") {
				gotReady = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for SSE ready event")
		}
	}

	// Trigger a meaningful inventory change via agent report and confirm SSE publishes event: change.
	l.master.inv.ObservedAt = time.Now().UTC()
	l.master.inv.Hostname = "master-renamed-for-sse"
	l.send(&l.master, nil)
	gotChange := false
	deadline = time.After(3 * time.Second)
	for !gotChange {
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatal("SSE stream closed unexpectedly before change event")
			}
			if strings.HasPrefix(line, "event: change") {
				gotChange = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for SSE change event")
		}
	}

	// Changes to observed_at, uptime or usage alone must not trigger an event.
	l.master.inv.ObservedAt = time.Now().UTC().Add(5 * time.Second)
	l.master.inv.UptimeSeconds += 10
	l.send(&l.master, nil)
	select {
	case line, ok := <-lines:
		if !ok {
			t.Fatal("SSE stream closed unexpectedly during heartbeat check")
		}
		if strings.HasPrefix(line, "event: change") {
			t.Fatalf("routine heartbeat unexpectedly triggered SSE change event")
		}
	case <-time.After(400 * time.Millisecond):
	}

	// HEAD /api/v1/events returns a bounded 200 response immediately.
	headReq, err := http.NewRequest("HEAD", srv.URL+"/api/v1/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	addClientAuth(l.a, headReq)
	headResp, err := h2Client.Do(headReq)
	if err != nil {
		t.Fatal(err)
	}
	headResp.Body.Close()
	if headResp.StatusCode != http.StatusOK {
		t.Fatalf("HEAD /api/v1/events status=%d want 200", headResp.StatusCode)
	}

	// Verify scoped account permissions & cross-cluster isolation on SSE.
	noRead := scopedAccessClient(t, l.a, "sse-noread", false, accessEntry{Scope: accessScope{ClusterID: l.master.cluster}, Permissions: []string{"config.read"}})
	noRead.call("GET", "/api/v1/events", nil, nil, http.StatusForbidden)

	otherSite := l.a.site()
	otherEnrolled := l.a.enroll(l.a.token(otherSite, ""), csr(t))
	otherReader := scopedAccessClient(t, l.a, "sse-other-cluster", false, accessEntry{Scope: accessScope{ClusterID: otherEnrolled.ClusterID}, Permissions: withRequirements("inventory.read")})
	reqOther, err := http.NewRequest("GET", srv.URL+"/api/v1/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	addClientAuth(otherReader, reqOther)
	otherResp, err := h2Client.Do(reqOther)
	if err != nil {
		t.Fatal(err)
	}
	defer otherResp.Body.Close()
	if otherResp.StatusCode != http.StatusOK {
		t.Fatalf("scoped sse status=%d want 200", otherResp.StatusCode)
	}
	otherLines := make(chan string, 32)
	go func() {
		sc := bufio.NewScanner(otherResp.Body)
		for sc.Scan() {
			otherLines <- sc.Text()
		}
		close(otherLines)
	}()
	// Wait for ready on otherReader.
	for {
		select {
		case line := <-otherLines:
			if strings.HasPrefix(line, "event: ready") {
				goto otherReady
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for scoped SSE ready")
		}
	}
otherReady:
	// This cluster falls outside otherReader's scope.
	l.a.c.eventsHub.publishScoped(l.a.c.clusterScope(l.master.cluster), l.master.cluster, "hosts")
	select {
	case line := <-otherLines:
		if strings.HasPrefix(line, "event: change") {
			t.Fatalf("scoped SSE subscriber leaked cross-cluster change event")
		}
	case <-time.After(400 * time.Millisecond):
	}
	// Only the operations topic should reach otherReader, with no accumulated topics.
	l.a.c.eventsHub.publishScoped(otherSite, otherEnrolled.ClusterID, "operations")
	var gotData string
	deadline = time.After(3 * time.Second)
	for gotData == "" {
		select {
		case line := <-otherLines:
			if strings.HasPrefix(line, "data: ") && strings.Contains(line, "topics") {
				gotData = line
			}
		case <-deadline:
			t.Fatal("timed out waiting for scoped SSE change on authorized cluster")
		}
	}
	if !strings.Contains(gotData, `"operations"`) || strings.Contains(gotData, `"hosts"`) {
		t.Fatalf("unexpected scoped SSE topics payload: %s", gotData)
	}

	// Revoking the subscriber's session terminates its SSE stream on the next event check.
	if _, err := l.a.c.db.Exec("DELETE FROM sessions WHERE username=?", "sse-other-cluster"); err != nil {
		t.Fatal(err)
	}
	l.a.c.eventsHub.publishScoped(otherSite, otherEnrolled.ClusterID, "hosts")
	revokedDeadline := time.After(3 * time.Second)
	for {
		select {
		case line, ok := <-otherLines:
			if !ok {
				goto revokedClosed
			}
			if strings.HasPrefix(line, "event: change") {
				t.Fatalf("revoked SSE subscriber still received change event")
			}
		case <-revokedDeadline:
			t.Fatal("timed out waiting for revoked SSE stream to close")
		}
	}
revokedClosed:
}

func TestScopedPaginationPastForeignActivityAndTiedTimestamps(t *testing.T) {
	l := newEnforcementLab(t)
	// Insert 60 newer operations and 60 newer audit rows on l.otherCluster, and 3 older rows on l.cluster
	// (all timestamped after the lab's initial setup operations).
	base := time.Now().UTC().Add(time.Minute)
	tiedTS := base.Format(time.RFC3339Nano)
	for i, opID := range []string{"own-op-1", "own-op-2", "own-op-3"} {
		// Give own-op-1 and own-op-2 the EXACT same created_at timestamp to test composite cursor.
		ts := tiedTS
		if i == 2 {
			ts = base.Add(time.Second).Format(time.RFC3339Nano)
		}
		execSQL(t, l.a, `INSERT INTO operations(id,request_id,host_id,kind,status,actor,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`,
			opID, "req-"+opID, l.host.HostID, "vm-power", "succeeded", "admin", ts, ts)
		execSQL(t, l.a, `INSERT INTO managed_resources(id,kind,cluster_id,host_id,name,request_id,payload,command,operation_id) VALUES(?,?,?,?,?,?,?,?,?)`,
			"res-"+opID, "vm-power", l.cluster, l.host.HostID, "vm-"+opID, "req-"+opID, `{}`, `{}`, opID)
	}
	for i := 0; i < 3; i++ {
		execSQL(t, l.a, `INSERT INTO audit(actor,credential,action,resource_id,created_at,detail) VALUES('admin','session','vm-power',?,?,'')`,
			l.vm, base.Add(time.Duration(i)*time.Second).Format(time.RFC3339Nano))
	}
	newer := base.Add(10 * time.Minute)
	for i := 0; i < 60; i++ {
		ts := newer.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano)
		fID := "foreign-op-" + string(rune('0'+i/10)) + string(rune('0'+i%10))
		fReq := "req-f-" + string(rune('0'+i/10)) + string(rune('0'+i%10))
		execSQL(t, l.a, `INSERT INTO operations(id,request_id,host_id,kind,status,actor,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`,
			fID, fReq, l.otherHost, "vm-power", "succeeded", "admin", ts, ts)
		execSQL(t, l.a, `INSERT INTO managed_resources(id,kind,cluster_id,host_id,name,request_id,payload,command,operation_id) VALUES(?,?,?,?,?,?,?,?,?)`,
			"res-"+fID, "vm-power", l.otherCluster, l.otherHost, "vm-"+fID, fReq, `{}`, `{}`, fID)
		execSQL(t, l.a, `INSERT INTO audit(actor,credential,action,resource_id,created_at,detail) VALUES('admin','session','vm-power',?,?,'')`,
			l.otherHost, ts)
	}

	scoped := scopedAccessClient(t, l.a, "cluster-viewer", false, viewerAt(accessScope{ClusterID: l.cluster}))
	// First page of limit=2 must skip all 60 newer foreign rows and return 2 authorized rows + X-Has-More=true.
	w1 := scoped.call("GET", "/api/v1/operations?limit=2", nil, nil, http.StatusOK)
	var p1 []protocol.Operation
	read(t, w1, &p1)
	if len(p1) != 2 {
		t.Fatalf("scoped operations page1 len=%d want 2 (%+v)", len(p1), p1)
	}
	if w1.Header().Get("X-Has-More") != "true" || w1.Header().Get("X-Next-Cursor") == "" {
		t.Fatalf("expected X-Has-More=true and X-Next-Cursor, got more=%q cursor=%q", w1.Header().Get("X-Has-More"), w1.Header().Get("X-Next-Cursor"))
	}
	// Page 2 using composite cursor must return the remaining tied-timestamp operation without skipping it!
	w2 := scoped.call("GET", "/api/v1/operations?limit=2&before="+w1.Header().Get("X-Next-Cursor"), nil, nil, http.StatusOK)
	var p2 []protocol.Operation
	read(t, w2, &p2)
	seenIDs := map[string]bool{}
	for _, op := range append(p1, p2...) {
		seenIDs[op.ID] = true
	}
	for _, wantID := range []string{"own-op-1", "own-op-2", "own-op-3"} {
		if !seenIDs[wantID] {
			t.Fatalf("missing scoped operation %q across pages: p1=%+v p2=%+v", wantID, p1, p2)
		}
	}

	// Scoped audit pagination must skip all 60 foreign audit rows and return the cluster's own rows.
	wa := scoped.call("GET", "/api/v1/audit?limit=2", nil, nil, http.StatusOK)
	var a1 []protocol.Audit
	read(t, wa, &a1)
	if len(a1) != 2 || wa.Header().Get("X-Has-More") != "true" {
		t.Fatalf("scoped audit page1 len=%d hasMore=%q", len(a1), wa.Header().Get("X-Has-More"))
	}

	// Scoped /api/v1/state must also skip all 60 foreign operations and include own cluster operations.
	ws := scoped.call("GET", "/api/v1/state?operations_limit=2", nil, nil, http.StatusOK)
	var st struct {
		Operations []protocol.Operation `json:"operations"`
	}
	read(t, ws, &st)
	if len(st.Operations) != 2 {
		t.Fatalf("scoped /state operations len=%d want 2", len(st.Operations))
	}

	// Pagination headers participate in ETag generation so two identical bodies (e.g. []) with
	// different continuation cursors never collide on 304 Not Modified.
	h1 := http.Header{"X-Has-More": {"true"}, "X-Next-Cursor": {"100"}}
	h2 := http.Header{"X-Has-More": {"true"}, "X-Next-Cursor": {"50"}}
	if computeResponseETag([]byte("[]"), h1) == computeResponseETag([]byte("[]"), h2) {
		t.Fatal("identical bodies with different X-Next-Cursor headers produced the same ETag")
	}

	// Chronological ordering and timezone-offset since filtering across variable-width RFC 3339 timestamps.
	// Anchor strictly after base+11m so the fractional rows always sort newest regardless of wall-clock date.
	fracBase := base.Add(48 * time.Hour).UTC().Truncate(24 * time.Hour)
	fracDay := fracBase.Format("2006-01-02")
	sinceUTC := fracBase.Add(-time.Hour).Format("2006-01-02T15:04:05.000000000Z")
	sinceOffsetParam := fracDay + "T10:00:00%2B11:00"
	tsOrder := []struct {
		id string
		ts string
	}{
		{"frac-0", fracDay + "T00:05:00Z"},
		{"frac-1", fracDay + "T00:05:00.05Z"},
		{"frac-2", fracDay + "T00:05:00.1Z"},
		{"frac-3", fracDay + "T00:05:00.123456789Z"},
	}
	for _, row := range tsOrder {
		execSQL(t, l.a, `INSERT INTO operations(id,request_id,host_id,kind,status,actor,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`,
			row.id, "req-"+row.id, l.host.HostID, "vm-power", "succeeded", "admin", row.ts, row.ts)
		execSQL(t, l.a, `INSERT INTO managed_resources(id,kind,cluster_id,host_id,name,request_id,payload,command,operation_id) VALUES(?,?,?,?,?,?,?,?,?)`,
			"res-"+row.id, "vm-power", l.cluster, l.host.HostID, "vm-"+row.id, "req-"+row.id, `{}`, `{}`, row.id)
	}
	// <fracDay>T10:00:00+11:00 == <fracDay-1>T23:00:00Z, which is strictly BEFORE <fracDay>T00:05:00Z.
	wOff := l.a.call("GET", "/api/v1/operations?limit=2&since="+sinceOffsetParam, nil, nil, http.StatusOK)
	var fPage1 []protocol.Operation
	read(t, wOff, &fPage1)
	if len(fPage1) != 2 || fPage1[0].ID != "frac-3" || fPage1[1].ID != "frac-2" {
		t.Fatalf("fractional page1 order wrong: %+v", fPage1)
	}
	wOff2 := l.a.call("GET", "/api/v1/operations?limit=2&since="+sinceOffsetParam+"&before="+wOff.Header().Get("X-Next-Cursor"), nil, nil, http.StatusOK)
	var fPage2 []protocol.Operation
	read(t, wOff2, &fPage2)
	if len(fPage2) != 2 || fPage2[0].ID != "frac-1" || fPage2[1].ID != "frac-0" {
		t.Fatalf("fractional page2 order wrong: %+v", fPage2)
	}

	// Verify EXPLAIN QUERY PLAN uses the normalized expression indexes (no full table scan + temp sort).
	explainPlan := func(query string, args ...any) string {
		rows, err := l.a.c.readDB.Query("EXPLAIN QUERY PLAN "+query, args...)
		if err != nil {
			t.Fatalf("EXPLAIN QUERY PLAN: %v", err)
		}
		defer rows.Close()
		var lines []string
		for rows.Next() {
			var id, parent, notused int
			var detail string
			if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
				t.Fatal(err)
			}
			lines = append(lines, detail)
		}
		return strings.Join(lines, " | ")
	}
	normCreated := sqlNormUTC("o.created_at")
	normUpdated := sqlNormUTC("o.updated_at")
	planPage := explainPlan("SELECT o.id FROM operations o LEFT JOIN managed_resources r ON r.operation_id=o.id ORDER BY "+normCreated+" DESC, o.id DESC LIMIT ?", 11)
	if !strings.Contains(planPage, "idx_operations_created_at_norm") || strings.Contains(planPage, "TEMP B-TREE") {
		t.Fatalf("expected indexed order without temp sort for operations page, got plan: %s", planPage)
	}
	planBefore := explainPlan("SELECT o.id FROM operations o LEFT JOIN managed_resources r ON r.operation_id=o.id WHERE ("+normCreated+" < ? OR ("+normCreated+" = ? AND o.id < ?)) ORDER BY "+normCreated+" DESC, o.id DESC LIMIT ?", fracDay+"T00:05:00.100000000Z", fracDay+"T00:05:00.100000000Z", "frac-2", 11)
	if !strings.Contains(planBefore, "idx_operations_created_at_norm") || strings.Contains(planBefore, "TEMP B-TREE") {
		t.Fatalf("expected indexed order without temp sort for cursor page, got plan: %s", planBefore)
	}
	planSinceSearch := explainPlan("SELECT o.id FROM operations o WHERE "+normUpdated+" > ?", sinceUTC)
	if !strings.Contains(planSinceSearch, "idx_operations_updated_at_norm") {
		t.Fatalf("expected idx_operations_updated_at_norm for since predicate, got plan: %s", planSinceSearch)
	}
	planSincePaged := explainPlan("SELECT o.id FROM operations o LEFT JOIN managed_resources r ON r.operation_id=o.id WHERE "+normUpdated+" > ? ORDER BY "+normCreated+" DESC, o.id DESC LIMIT ?", sinceUTC, 11)
	if !strings.Contains(planSincePaged, "idx_operations_created_at_norm") && !strings.Contains(planSincePaged, "idx_operations_updated_at_norm") {
		t.Fatalf("expected normalized index for since+limit query, got plan: %s", planSincePaged)
	}
}

func TestStatePoolLimitNoDeadlock(t *testing.T) {
	l := newEnforcementLab(t)
	// Clamp readDB to 1 open connection so any nested readDB query inside stateSummary's
	// read transaction would deadlock immediately.
	l.a.c.readDB.SetMaxOpenConns(1)
	t.Cleanup(func() { l.a.c.readDB.SetMaxOpenConns(16) })

	scoped := scopedAccessClient(t, l.a, "pool-viewer", false, viewerAt(accessScope{ClusterID: l.cluster}))
	done := make(chan error, 1)
	go func() {
		var wg sync.WaitGroup
		for i := 0; i < 6; i++ {
			wg.Add(2)
			go func() {
				defer wg.Done()
				l.a.call("GET", "/api/v1/state?operations_limit=10", nil, nil, http.StatusOK)
			}()
			go func() {
				defer wg.Done()
				scoped.call("GET", "/api/v1/state?operations_limit=10", nil, nil, http.StatusOK)
			}()
		}
		wg.Wait()
		done <- nil
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("GET /api/v1/state deadlocked at SQLite read pool limit")
	}
}

func TestHTTP2SSEIdleSurvivesWriteDeadlineAndScopedIsolation(t *testing.T) {
	origWrite, origKeepalive := sseWriteTimeout, sseKeepaliveInterval
	sseWriteTimeout = 80 * time.Millisecond
	sseKeepaliveInterval = 180 * time.Millisecond
	t.Cleanup(func() {
		sseWriteTimeout = origWrite
		sseKeepaliveInterval = origKeepalive
	})

	l := newEnforcementLab(t)
	// Verify structuralInventoryHashes ignores per-heartbeat check timestamp refreshes.
	now := time.Now().UTC()
	later := now.Add(10 * time.Second)
	cpu1, cpu2 := uint16(12), uint16(48)
	inv1 := protocol.Inventory{
		ObservedAt:    now,
		UptimeSeconds: 100,
		Hostname:      "host-1",
		Checks:        []protocol.Check{{Name: "libvirt", Status: "healthy", Freshness: "fresh", ObservedAt: now, LastSuccess: &now}},
		VMs:           []protocol.VM{{ID: "vm-1", Name: "web", State: "running", Usage: &protocol.VMUsage{ObservedAt: now, CPUPercent: &cpu1}}},
	}
	inv2 := protocol.Inventory{
		ObservedAt:    later,
		UptimeSeconds: 110,
		Hostname:      "host-1",
		Checks:        []protocol.Check{{Name: "libvirt", Status: "healthy", Freshness: "fresh", ObservedAt: later, LastSuccess: &later}},
		VMs:           []protocol.VM{{ID: "vm-1", Name: "web", State: "running", Usage: &protocol.VMUsage{ObservedAt: later, CPUPercent: &cpu2}}},
	}
	s1, _ := structuralInventoryHashes(inv1)
	s2, _ := structuralInventoryHashes(inv2)
	if s1 != s2 {
		t.Fatal("routine heartbeat with updated Checks[].ObservedAt or VMs[].Usage changed structural inventory hash")
	}

	// Start real HTTP/2 TLS server and open an idle SSE stream that must survive past sseWriteTimeout (80ms)
	// to receive a keepalive at 180ms and a later change event.
	srv := httptest.NewUnstartedServer(l.a.c.Handler())
	srv.TLS = l.a.c.TLSConfig()
	srv.StartTLS()
	defer srv.Close()

	h2Client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			ForceAttemptHTTP2: true,
		},
	}
	defer h2Client.CloseIdleConnections()

	dualAccess := []accessEntry{
		{Scope: accessScope{ClusterID: l.cluster}, Permissions: []string{"inventory.read"}},
		{Scope: accessScope{ClusterID: l.otherCluster}, Permissions: []string{"inventory.read"}},
	}
	scoped := scopedAccessClient(t, l.a, "sse-dual-scoped", false, dualAccess...)

	req, err := http.NewRequest("GET", srv.URL+"/api/v1/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	addClientAuth(scoped, req)
	resp, err := h2Client.Do(req)
	if err != nil {
		t.Fatalf("HTTP/2 SSE connect: %v", err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusOK {
		t.Fatalf("proto=%s status=%d", resp.Proto, resp.StatusCode)
	}

	lines := make(chan string, 64)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()

	// Wait for ready, then stay idle past sseWriteTimeout (80ms) until keepalive arrives (180ms).
	gotReady, gotKeepalive := false, false
	deadline := time.After(3 * time.Second)
	for !gotKeepalive {
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatal("idle HTTP/2 SSE stream closed prematurely before keepalive")
			}
			if strings.HasPrefix(line, "event: ready") {
				gotReady = true
			}
			if line == ": keepalive" {
				gotKeepalive = true
			}
		case <-deadline:
			t.Fatalf("timed out waiting for HTTP/2 keepalive (gotReady=%v)", gotReady)
		}
	}

	// Publish foreign-site global events (not covered by scoped account); subscriber-local version must stay 0,
	// so the first authorized event arrives with version 1.
	for i := 0; i < 5; i++ {
		l.a.c.eventsHub.publish("sites")
	}
	l.a.c.eventsHub.publishScoped(l.site, l.cluster, "hosts")
	var changeData string
	deadline = time.After(3 * time.Second)
	for changeData == "" {
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatal("HTTP/2 SSE stream closed unexpectedly")
			}
			if strings.HasPrefix(line, "data: ") && strings.Contains(line, `"topics"`) {
				changeData = line
			}
		case <-deadline:
			t.Fatal("timed out waiting for scoped change after keepalive")
		}
	}
	if !strings.Contains(changeData, `"version":1`) || !strings.Contains(changeData, `"hosts"`) {
		t.Fatalf("expected subscriber-local version 1 (uncontaminated by foreign events), got %s", changeData)
	}

	// Unit-check post-revalidation pending queue filtering: queue an event for l.otherCluster,
	// revoke l.otherCluster while keeping l.cluster, and verify drain drops the revoked cluster's topic.
	hub := &eventHub{}
	sub, _ := hub.subscribe(accountAccess{Access: dualAccess})
	hub.publishScoped(l.otherSite, l.otherCluster, "hosts")
	narrowed := accountAccess{Access: []accessEntry{{Scope: accessScope{ClusterID: l.cluster}, Permissions: []string{"inventory.read"}}}}
	if ver, topics := hub.drain(sub, narrowed); ver != 0 || len(topics) != 0 {
		t.Fatalf("revoked cluster topic leaked after revalidation: ver=%d topics=%v", ver, topics)
	}
	hub.publishScoped(l.site, l.cluster, "operations")
	if ver, topics := hub.drain(sub, narrowed); ver != 1 || len(topics) != 1 || topics[0] != "operations" {
		t.Fatalf("remaining authorized cluster topic failed after narrowing: ver=%d topics=%v", ver, topics)
	}
}

func TestCatalogueFailedRefreshEvictsAndBlocksStaleInflight(t *testing.T) {
	l := newAppsLab(t)
	l.send(&l.master, nil)

	cat := protocol.AppsCatalogue{
		Sources: []protocol.CatalogueStatus{{ID: "official", Name: "Official", Official: true, Commit: "v1"}},
		Entries: []protocol.CatalogueEntry{{CatalogueID: "official", AppID: "alpha", Name: "Alpha", Digest: "d1"}},
	}
	// Populate cache.
	w := l.ask("GET", l.appsPath("/catalogue"), nil, func(req protocol.ClusterRequest) protocol.ClusterResult {
		return appsAnswer(req, protocol.AppsAnswer{Catalogue: &cat})
	})
	if w.Code != http.StatusOK {
		t.Fatalf("initial catalogue status=%d", w.Code)
	}
	if entry, fresh := l.a.c.catalogues.get(l.master.cluster, ""); !fresh || entry == nil {
		t.Fatal("expected populated catalogue cache before failed refresh")
	}

	// Capture an in-flight non-refresh fetch epoch before refresh invalidates it.
	staleEpoch := l.a.c.catalogues.currentEpoch(l.master.cluster)

	// Failed Core refresh must evict the previously cached catalogue.
	wFail := l.ask("POST", l.appsPath("/catalogue/refresh"), nil, func(req protocol.ClusterRequest) protocol.ClusterResult {
		return protocol.ClusterResult{
			RequestID: req.RequestID, ClusterID: req.ClusterID, HostID: req.HostID,
			Status: "failed", Error: "upstream catalogue unreachable", ObservedAt: time.Now().UTC(),
		}
	})
	if wFail.Code == http.StatusOK {
		t.Fatalf("expected failed refresh error status, got 200")
	}
	if entry, fresh := l.a.c.catalogues.get(l.master.cluster, ""); fresh || entry != nil {
		t.Fatalf("stale catalogue survived failed refresh: fresh=%v entry=%v", fresh, entry)
	}

	// A fetch started before refresh must not repopulate the cache.
	l.a.c.catalogues.putIfEpoch(l.master.cluster, staleEpoch, buildCachedCatalogue(l.master.cluster, &cat, ""))
	if entry, fresh := l.a.c.catalogues.get(l.master.cluster, ""); fresh || entry != nil {
		t.Fatalf("stale in-flight fetch repopulated cache after refresh invalidation")
	}

	// Even after the epoch advances, a concurrent GET can see stale entries.
	// Keep them out of the cache during refresh and after failure.
	inFlightRefreshEpoch := l.a.c.catalogues.beginRefresh(l.master.cluster)
	l.a.c.catalogues.putIfEpoch(l.master.cluster, inFlightRefreshEpoch, buildCachedCatalogue(l.master.cluster, &cat, ""))
	if entry, fresh := l.a.c.catalogues.get(l.master.cluster, ""); fresh || entry != nil {
		t.Fatalf("concurrent GET cached stale catalogue during an in-flight refresh")
	}
	l.a.c.catalogues.endRefresh(l.master.cluster, inFlightRefreshEpoch, nil)
	if entry, fresh := l.a.c.catalogues.get(l.master.cluster, ""); fresh || entry != nil {
		t.Fatalf("cache was populated after failed refresh ended")
	}

	// A GET started in the refresh epoch must not overwrite the catalogue endRefresh publishes.
	okRefreshEpoch := l.a.c.catalogues.beginRefresh(l.master.cluster)
	lateGetEpoch := l.a.c.catalogues.currentEpoch(l.master.cluster)
	refreshedCat := protocol.AppsCatalogue{
		Sources: []protocol.CatalogueStatus{{ID: "official", Name: "Official", Official: true, Commit: "v-new"}},
		Entries: []protocol.CatalogueEntry{{CatalogueID: "official", AppID: "new-app", Name: "New App", Digest: "d-new"}},
	}
	l.a.c.catalogues.endRefresh(l.master.cluster, okRefreshEpoch, buildCachedCatalogue(l.master.cluster, &refreshedCat, ""))
	l.a.c.catalogues.putIfEpoch(l.master.cluster, lateGetEpoch, buildCachedCatalogue(l.master.cluster, &cat, ""))
	if entry, fresh := l.a.c.catalogues.get(l.master.cluster, ""); !fresh || entry == nil || entry.full.Sources[0].Commit != "v-new" {
		t.Fatalf("late GET overwrote successful refresh: fresh=%v entry=%+v", fresh, entry)
	}
	l.a.c.catalogues.forget(l.master.cluster)

	// A source error invalidates the cache even when Core retains validated entries.
	catWithErr := protocol.AppsCatalogue{
		Sources: []protocol.CatalogueStatus{{ID: "official", Name: "Official", Official: true, Commit: "v1", Error: "upstream timeout"}},
		Entries: cat.Entries,
	}
	if shouldCacheCatalogue(&catWithErr) {
		t.Fatal("shouldCacheCatalogue must reject responses with a source Error even when stale entries are present")
	}
	wErrEntries := l.ask("POST", l.appsPath("/catalogue/refresh"), nil, func(req protocol.ClusterRequest) protocol.ClusterResult {
		return appsAnswer(req, protocol.AppsAnswer{Catalogue: &catWithErr})
	})
	if wErrEntries.Code != http.StatusOK {
		t.Fatalf("refresh with source error status=%d", wErrEntries.Code)
	}
	if entry, fresh := l.a.c.catalogues.get(l.master.cluster, ""); fresh || entry != nil {
		t.Fatalf("catalogue with source Error was cached: fresh=%v entry=%v", fresh, entry)
	}

	// After forget advances the epoch, a GET must not join a fetch from the old epoch.
	oldFlight := &catalogueFlight{done: make(chan struct{}), epoch: staleEpoch}
	l.a.c.catalogues.mu.Lock()
	if l.a.c.catalogues.flights == nil {
		l.a.c.catalogues.flights = map[string]*catalogueFlight{}
	}
	l.a.c.catalogues.flights[l.master.cluster] = oldFlight
	l.a.c.catalogues.mu.Unlock()
	freshCat := protocol.AppsCatalogue{
		Sources: []protocol.CatalogueStatus{{ID: "official", Name: "Official", Official: true, Commit: "v2"}},
		Entries: []protocol.CatalogueEntry{{CatalogueID: "official", AppID: "beta", Name: "Beta", Digest: "d2"}},
	}
	wFresh := l.ask("GET", l.appsPath("/catalogue"), nil, func(req protocol.ClusterRequest) protocol.ClusterResult {
		return appsAnswer(req, protocol.AppsAnswer{Catalogue: &freshCat})
	})
	close(oldFlight.done)
	if wFresh.Code != http.StatusOK || !strings.Contains(wFresh.Body.String(), `"beta"`) {
		t.Fatalf("GET after invalidation failed to bypass stale-epoch flight: status=%d body=%s", wFresh.Code, wFresh.Body.String())
	}
}
