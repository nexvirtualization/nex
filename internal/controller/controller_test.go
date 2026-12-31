// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/version"
)

type testClient struct {
	t      *testing.T
	c      *Controller
	cookie *http.Cookie
	csrf   string
	bearer string // sent as Authorization: Bearer when set
}

type testAdminCredential struct {
	salt string
	hash string
}

var testAdminCredentials = sync.OnceValues(func() (testAdminCredential, error) {
	salt := rand.Text()
	hash, err := pbkdf2.Key(sha256.New, "a-long-test-password", []byte(salt), 600000, 32)
	return testAdminCredential{salt: salt, hash: hex.EncodeToString(hash)}, err
})

func newClient(t *testing.T) *testClient { return newClientConfig(t, Config{}) }

func seedTestAdmin(t *testing.T, dir string) {
	t.Helper()
	credential, err := testAdminCredentials()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "controller.db")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE admins(username TEXT PRIMARY KEY,salt TEXT NOT NULL,password TEXT NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO admins(username,salt,password) VALUES(?,?,?)", "root", credential.salt, credential.hash); err != nil {
		t.Fatal(err)
	}
}

func newClientConfig(t *testing.T, cfg Config) *testClient {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	seedTestAdmin(t, dir)
	cfg.DataDir, cfg.Username, cfg.Password = dir, "root", ""
	c, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	a := &testClient{t: t, c: c}
	t.Cleanup(func() { a.c.Close() })
	w := a.call("POST", "/api/v1/session", map[string]string{"username": "root", "password": "a-long-test-password"}, nil, 200)
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatal("missing session cookie")
	}
	a.cookie = cookies[0]
	if !a.cookie.Secure || !a.cookie.HttpOnly || a.cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("unsafe session cookie")
	}
	var session map[string]string
	read(t, w, &session)
	a.csrf = session["csrf_token"]
	if a.csrf == "" {
		t.Fatal("missing csrf")
	}
	return a
}
func (a *testClient) call(method, path string, body any, cert *x509.Certificate, want int) *httptest.ResponseRecorder {
	a.t.Helper()
	raw := ""
	if s, ok := body.(string); ok {
		raw = s
	} else if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			a.t.Fatal(err)
		}
		raw = string(b)
	}
	r := httptest.NewRequest(method, "https://nex.test"+path, strings.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	if a.cookie != nil {
		r.AddCookie(a.cookie)
	}
	if a.csrf != "" {
		r.Header.Set("X-CSRF-Token", a.csrf)
	}
	if a.bearer != "" {
		r.Header.Set("Authorization", "Bearer "+a.bearer)
	}
	if cert != nil {
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	}
	w := httptest.NewRecorder()
	a.c.Handler().ServeHTTP(w, r)
	if w.Code != want {
		a.t.Fatalf("%s %s: got %d want %d: %s", method, path, w.Code, want, w.Body.String())
	}
	return w
}
func read(t *testing.T, w *httptest.ResponseRecorder, out any) {
	t.Helper()
	if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
		t.Fatal(err)
	}
}
func csr(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}
func certificate(t *testing.T, s string) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode([]byte(s))
	if b == nil {
		t.Fatal("missing certificate")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func (a *testClient) site() string {
	a.t.Helper()
	var s protocol.Site
	read(a.t, a.call("POST", "/api/v1/sites", map[string]string{"name": "Lab"}, nil, 201), &s)
	return s.ID
}
func (a *testClient) token(site, host string) string {
	a.t.Helper()
	var v struct {
		Token string `json:"token"`
	}
	read(a.t, a.call("POST", "/api/v1/enrollment-tokens", map[string]string{"site_id": site, "host_id": host}, nil, 201), &v)
	return v.Token
}

// clusterOf returns the cluster created automatically for an enrolled host.
func (a *testClient) clusterOf(host string) string {
	a.t.Helper()
	for _, h := range a.hosts() {
		if h.ID == host {
			return h.ClusterID
		}
	}
	a.t.Fatal("host missing")
	return ""
}

// testUUID returns a random lowercase UUID-shaped identity, as a host generates for itself.
func testUUID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// enroll enrolls like a host: a fresh token presents newly generated host and cluster identities;
// a token bound to a revoked host presents none and keeps that host's identity.
func (a *testClient) enroll(token, key string) protocol.EnrollResponse {
	a.t.Helper()
	req := protocol.EnrollRequest{Version: protocol.Version, Token: token, CSRPEM: key, Hostname: "core"}
	var bound string
	if err := a.c.db.QueryRow("SELECT host_id FROM tokens WHERE hash=?", digest(token)).Scan(&bound); err != nil {
		a.t.Fatal(err)
	}
	if bound == "" {
		req.HostID, req.ClusterID = testUUID(), testUUID()
	}
	var v protocol.EnrollResponse
	read(a.t, a.call("POST", "/api/v1/agent/enroll", req, nil, 200), &v)
	return v
}
func (a *testClient) hosts() []protocol.Host {
	a.t.Helper()
	var v []protocol.Host
	read(a.t, a.call("GET", "/api/v1/hosts", nil, nil, 200), &v)
	return v
}
func (a *testClient) report(cert *x509.Certificate, request protocol.ReportRequest) protocol.ReportResponse {
	a.t.Helper()
	var v protocol.ReportResponse
	read(a.t, a.call("POST", "/api/v1/agent/report", request, cert, 200), &v)
	return v
}

func TestAdminBoundaryAndStrictJSON(t *testing.T) {
	a := newClient(t)
	cookie := a.cookie
	a.cookie = nil
	a.call("GET", "/api/v1/hosts", nil, nil, 401)
	a.cookie = cookie
	csrf := a.csrf
	a.csrf = ""
	a.call("POST", "/api/v1/sites", `{"name":"Lab"}`, nil, 403)
	a.csrf = csrf
	for _, body := range []string{`{"name":"Lab","extra":true}`, `{"name":"Lab"} {}`, `{"name":"Lab"} garbage`} {
		a.call("POST", "/api/v1/sites", body, nil, 400)
	}
	r := httptest.NewRequest("POST", "https://nex.test/api/v1/sites", strings.NewReader(`{"name":"Lab"}`))
	r.AddCookie(cookie)
	r.Header.Set("X-CSRF-Token", csrf)
	r.Header.Set("Origin", "https://evil.test")
	w := httptest.NewRecorder()
	a.c.Handler().ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("cross-origin mutation: %d", w.Code)
	}
	a.call("POST", "/api/v1/enrollment-tokens", `{"site_id":"absent"}`, nil, 400)
	a.call("POST", "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version, Sequence: 1}, nil, 401)
	a.call("DELETE", "/api/v1/session", nil, nil, 200)
	a.call("GET", "/api/v1/session", nil, nil, 401)
}

func TestEnrollmentRotationRevocationAndReplacement(t *testing.T) {
	a := newClient(t)
	cluster := a.site()
	token, key := a.token(cluster, ""), csr(t)
	original := a.enroll(token, key)
	if retry := a.enroll(token, key); retry != original {
		t.Fatal("enrollment retry changed identity")
	}
	a.call("POST", "/api/v1/agent/enroll", protocol.EnrollRequest{Version: protocol.Version, Token: token, CSRPEM: csr(t), Hostname: "other"}, nil, 409)
	old := certificate(t, original.CertificatePEM)
	a.report(old, protocol.ReportRequest{Version: protocol.Version, Sequence: 20, Inventory: &protocol.Inventory{Hostname: "core", CPUCount: 2}})
	rotate := protocol.RotateRequest{Version: protocol.Version, CSRPEM: csr(t)}
	var rotated, retry protocol.EnrollResponse
	read(t, a.call("POST", "/api/v1/agent/rotate", rotate, old, 200), &rotated)
	read(t, a.call("POST", "/api/v1/agent/rotate", rotate, old, 200), &retry)
	if rotated != retry || rotated.HostID != original.HostID || rotated.CertificatePEM == original.CertificatePEM {
		t.Fatal("rotation identity/retry broken")
	}
	current := certificate(t, rotated.CertificatePEM)
	a.report(current, protocol.ReportRequest{Version: protocol.Version, Sequence: 21})
	a.call("POST", "/api/v1/hosts/"+original.HostID+"/revoke", nil, nil, 200)
	for _, cert := range []*x509.Certificate{old, current} {
		a.call("POST", "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version, Sequence: 22}, cert, 401)
		a.call("POST", "/api/v1/agent/rotate", rotate, cert, 401)
	}
	first, second := a.token(cluster, original.HostID), a.token(cluster, original.HostID)
	replacement := a.enroll(first, csr(t))
	if replacement.HostID != original.HostID {
		t.Fatal("re-enrollment changed host identity")
	}
	hosts := a.hosts()
	if len(hosts) != 1 || hosts[0].Connection != "unknown" || hosts[0].Inventory != nil || hosts[0].LastSeen != nil {
		t.Fatalf("replacement inherited observations: %+v", hosts)
	}
	a.call("POST", "/api/v1/agent/enroll", protocol.EnrollRequest{Version: protocol.Version, Token: second, CSRPEM: csr(t), Hostname: "other"}, nil, 409)
	a.call("POST", "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version, Sequence: 22}, current, 401)
	a.report(certificate(t, replacement.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1})
	if a.hosts()[0].Connection != "fresh" {
		t.Fatal("replacement sequence was not reset")
	}
}

func TestOperationRetryAndRestartFreshness(t *testing.T) {
	a := newClient(t)
	cluster := a.site()
	host := a.enroll(a.token(cluster, ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	path := "/api/v1/hosts/" + host.HostID + "/operations"
	request := map[string]string{"kind": "refresh-inventory", "request_id": "request-1"}
	var op, retry protocol.Operation
	read(t, a.call("POST", path, request, nil, 202), &op)
	read(t, a.call("POST", path, request, nil, 200), &retry)
	if op.ID == "" || op != retry {
		t.Fatal("request retry duplicated operation")
	}
	a.call("POST", path, map[string]string{"kind": "refresh-inventory", "request_id": "request-2"}, nil, 409)
	other := a.enroll(a.token(cluster, ""), csr(t))
	a.call("POST", "/api/v1/hosts/"+other.HostID+"/operations", request, nil, 409)
	result := protocol.Result{OperationID: op.ID, Status: "succeeded"}
	if early := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Results: []protocol.Result{result}}); len(early.AcknowledgedResults) != 0 {
		t.Fatalf("result for an undelivered row acknowledged: %+v", early.AcknowledgedResults)
	}
	report := protocol.ReportRequest{Version: protocol.Version, Sequence: 2, Inventory: &protocol.Inventory{Hostname: "core", CPUCount: 2, VMs: []protocol.VM{{ID: "vm-1", Name: "guest", State: "running"}}}}
	for range 2 {
		response := a.report(cert, report)
		if len(response.Commands) != 1 || response.Commands[0].OperationID != op.ID {
			t.Fatal("command not durably redelivered")
		}
	}
	a.call("POST", "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Results: []protocol.Result{result}}, certificate(t, other.CertificatePEM), 400)
	cfg := a.c.cfg
	ca := a.c.ca.pem
	if err := a.c.Close(); err != nil {
		t.Fatal(err)
	}
	var err error
	a.c, err = Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if a.c.ca.pem != ca {
		t.Fatal("restart changed CA")
	}
	var recovered protocol.Host
	for _, h := range a.hosts() {
		if h.ID == host.HostID {
			recovered = h
		}
	}
	if recovered.Connection != "stale" || recovered.Inventory == nil || recovered.Inventory.VMs[0].State != "running" {
		t.Fatalf("restart lost observations or claimed fresh: %+v", recovered)
	}
	a.report(cert, report)
	for _, h := range a.hosts() {
		if h.ID == host.HostID && h.Connection != "stale" {
			t.Fatal("replayed report marked host fresh")
		}
	}
	report.Sequence = 2
	report.Results = []protocol.Result{result}
	for range 2 {
		response := a.report(cert, report)
		if len(response.Commands) != 0 || len(response.AcknowledgedResults) != 1 || response.AcknowledgedResults[0] != op.ID {
			t.Fatalf("result reconciliation: %+v", response)
		}
	}
	var ops []protocol.Operation
	read(t, a.call("GET", "/api/v1/operations", nil, nil, 200), &ops)
	if len(ops) != 1 || ops[0].Status != "succeeded" || ops[0].ID != op.ID {
		t.Fatalf("lost durable result: %+v", ops)
	}
	var audit []protocol.Audit
	read(t, a.call("GET", "/api/v1/audit", nil, nil, 200), &audit)
	completed := 0
	for _, event := range audit {
		if event.Action == "operation.succeeded" {
			completed++
		}
	}
	if completed != 1 {
		t.Fatalf("result retry produced %d completion events", completed)
	}
	a.c.mu.Lock()
	a.c.seen[host.HostID] = time.Now().Add(-2 * a.c.cfg.StaleAfter)
	a.c.mu.Unlock()
	for _, h := range a.hosts() {
		if h.ID == host.HostID && (h.Connection != "stale" || h.Inventory.VMs[0].State != "running") {
			t.Fatal("stale connectivity changed VM state")
		}
	}
}

func TestReportRejectsInvalidInventory(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	for _, inventory := range []*protocol.Inventory{
		{CPUCount: -1},
		{CPUCount: 65537},
		{Checks: []protocol.Check{{Name: "libvirt", Status: "invented"}}},
		{Checks: []protocol.Check{{Name: "libvirt", Status: "healthy"}, {Name: "libvirt", Status: "failed"}}},
		{NICs: []protocol.NIC{{Name: ""}}},
		{Disks: []protocol.Disk{{Name: ""}}},
		{VMs: []protocol.VM{{ID: "", Name: "guest"}}},
		{VMs: []protocol.VM{{ID: "12345678-1234-4234-8234-123456789012", Name: "guest", Guest: &protocol.GuestInfo{Agent: "connected", Clipboard: "no-channel", OSID: strings.Repeat("x", 201)}}}},
	} {
		a.call("POST", "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: inventory}, cert, 400)
	}
	for _, version := range []int{0, 1, 2, 4} {
		a.call("POST", "/api/v1/agent/report", protocol.ReportRequest{Version: version, Sequence: 1}, cert, 409)
		a.call("POST", "/api/v1/agent/rotate", protocol.RotateRequest{Version: version, CSRPEM: csr(t)}, cert, 409)
		a.call("POST", "/api/v1/agent/enroll", protocol.EnrollRequest{Version: version, Token: a.token(a.site(), ""), CSRPEM: csr(t), Hostname: "core"}, nil, 409)
	}
	a.call("POST", "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version, Sequence: 0}, cert, 400)
	if a.hosts()[0].Connection != "unknown" {
		t.Fatal("invalid report updated host state")
	}
}

func TestHostsReportNICSpeedAndUptime(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	inventory := &protocol.Inventory{Hostname: "core", UptimeSeconds: 12345, NICs: []protocol.NIC{{Name: "nex0", SpeedMbps: 1000}, {Name: "virbr0"}}}
	a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: inventory})
	var hosts []struct {
		Inventory struct {
			UptimeSeconds *uint64 `json:"uptime_seconds"`
			NICs          []struct {
				SpeedMbps *uint32 `json:"speed_mbps"`
			} `json:"nics"`
		} `json:"inventory"`
	}
	read(t, a.call("GET", "/api/v1/hosts", nil, nil, 200), &hosts)
	inv := hosts[0].Inventory
	if inv.UptimeSeconds == nil || *inv.UptimeSeconds != 12345 || len(inv.NICs) != 2 || inv.NICs[0].SpeedMbps == nil || *inv.NICs[0].SpeedMbps != 1000 || inv.NICs[1].SpeedMbps != nil {
		t.Fatalf("hosts = %+v", hosts)
	}
}

func TestEnrollmentCreatesClusterWithMaster(t *testing.T) {
	a := newClient(t)
	site := a.site()
	host := a.enroll(a.token(site, ""), csr(t))
	var clusters []protocol.Cluster
	read(t, a.call("GET", "/api/v1/clusters", nil, nil, 200), &clusters)
	if len(clusters) != 1 || clusters[0].SiteID != site || clusters[0].Name != "core" || clusters[0].MasterHostID != host.HostID || clusters[0].ID != a.clusterOf(host.HostID) {
		t.Fatalf("enrollment did not create a cluster mastered by the host: %+v", clusters)
	}
	var audits []protocol.Audit
	read(t, a.call("GET", "/api/v1/audit", nil, nil, 200), &audits)
	found := false
	for _, entry := range audits {
		if entry.Action == "cluster.create" && entry.ResourceID == clusters[0].ID && entry.Actor == "host:"+host.HostID {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing cluster.create audit: %+v", audits)
	}
	// Administrators cannot create clusters manually.
	a.call("POST", "/api/v1/clusters", `{"name":"Cluster","site_id":"`+site+`"}`, nil, 404)
	// Re-enrollment keeps the existing cluster and requires the host's own site.
	a.call("POST", "/api/v1/hosts/"+host.HostID+"/revoke", nil, nil, 200)
	other := a.site()
	a.call("POST", "/api/v1/enrollment-tokens", map[string]string{"site_id": other, "host_id": host.HostID}, nil, 409)
	replacement := a.enroll(a.token(site, host.HostID), csr(t))
	read(t, a.call("GET", "/api/v1/clusters", nil, nil, 200), &clusters)
	if replacement.HostID != host.HostID || len(clusters) != 1 || clusters[0].MasterHostID != host.HostID || a.clusterOf(host.HostID) != clusters[0].ID {
		t.Fatalf("re-enrollment changed cluster membership: %+v", clusters)
	}
}

type muProbeWriter struct {
	*httptest.ResponseRecorder
	c    *Controller
	free *bool
}

// Write retries because the health monitor can legitimately hold c.mu for a moment.
func (w muProbeWriter) Write(body []byte) (int, error) {
	for range 50 {
		if w.c.mu.TryLock() {
			w.c.mu.Unlock()
			*w.free = true
			break
		}
		time.Sleep(time.Millisecond)
	}
	return w.ResponseRecorder.Write(body)
}

func TestHostsDoesNotHoldStateLockWhileWriting(t *testing.T) {
	a := newClient(t)
	a.enroll(a.token(a.site(), ""), csr(t))
	free := false
	w := muProbeWriter{httptest.NewRecorder(), a.c, &free}
	a.c.hosts(w, httptest.NewRequest("GET", "https://nex.test/api/v1/hosts", nil), "root", "")
	if w.Code != 200 || !free {
		t.Fatalf("response written with c.mu held: code %d free %v", w.Code, free)
	}
}

func TestControllerVersion(t *testing.T) {
	a := newClient(t)
	const path = "/api/v1/controller/version"
	cookie := a.cookie
	a.cookie = nil
	a.call(http.MethodGet, path, nil, nil, http.StatusUnauthorized)
	a.cookie = cookie

	// A process without an appliance or bundle update source still reports its build.
	var update map[string]string
	read(t, a.call(http.MethodGet, "/api/v1/controller/updates", nil, nil, http.StatusOK), &update)
	if len(update) != 1 || update["mode"] != "unavailable" {
		t.Fatalf("controller updates = %v, want unavailable", update)
	}
	var got map[string]string
	read(t, a.call(http.MethodGet, path, nil, nil, http.StatusOK), &got)
	if len(got) != 1 || got["version"] != version.Version {
		t.Fatalf("controller version = %v, want %q", got, version.Version)
	}
}
