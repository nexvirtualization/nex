// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

// controllerTLSServer uses a self-signed certificate independent of the host-identity CA,
// as on an appliance. Pushing c.ca.pem instead of the served certificate breaks enrollment TLS.
func controllerTLSServer(t *testing.T, c *Controller) *httptest.Server {
	return controllerTLSServerWith(t, c, func(tmpl *x509.Certificate) {
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	})
}

// controllerTLSServerWith lets a test shape the served certificate's names: the appliance
// deployed with DHCP carries only its hostname, never the address a host connects to.
func controllerTLSServerWith(t *testing.T, c *Controller, shape func(*x509.Certificate)) *httptest.Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "controller"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	shape(tmpl)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(c.Handler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	c.cfg.ServerCertPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return srv
}

// fakeLocalHost stands in for nex-core-local: it serves the same three routes the
// real host exposes for the Controller's add-host push, and its enrollment handler
// really calls agent.Enroll against the Controller under test so the resulting host
// row, cluster, and audit trail are the genuine product of that flow.
type fakeLocalHost struct {
	t          *testing.T
	password   string
	csrf       string
	dir        string // temp agent state dir; unique per fakeLocalHost
	failEnroll bool
	enrollErr  string // when non-empty, /api/local/v1/enrollment returns 502 with this error

	mu         sync.Mutex
	loginCalls int
	serverName string // server_name from the last enrollment push
}

func newFakeLocalHost(t *testing.T, password string) *fakeLocalHost {
	t.Helper()
	dir := t.TempDir()
	// agent.OpenStore requires a private (0700) directory; t.TempDir() is not
	// guaranteed to be created that strictly narrow depending on umask.
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return &fakeLocalHost{t: t, password: password, csrf: "fake-host-csrf", dir: dir}
}

func (f *fakeLocalHost) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == "POST" && r.URL.Path == "/api/local/v1/session":
		f.mu.Lock()
		f.loginCalls++
		f.mu.Unlock()
		var v struct{ Username, Password string }
		json.NewDecoder(r.Body).Decode(&v)
		if v.Username != "root" || v.Password != f.password {
			w.WriteHeader(401)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid credentials"})
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "local_session", Value: "session-token", Path: "/"})
		json.NewEncoder(w).Encode(map[string]string{"username": "root", "csrf_token": f.csrf})
	case r.Method == "DELETE" && r.URL.Path == "/api/local/v1/session":
		json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	case r.Method == "POST" && r.URL.Path == "/api/local/v1/enrollment":
		if _, err := r.Cookie("local_session"); err != nil || r.Header.Get("X-CSRF-Token") != f.csrf {
			w.WriteHeader(401)
			json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
			return
		}
		if f.failEnroll || f.enrollErr != "" {
			msg := f.enrollErr
			if msg == "" {
				msg = "simulated local enrollment failure"
			}
			w.WriteHeader(502)
			json.NewEncoder(w).Encode(map[string]string{"error": msg})
			return
		}
		var v struct {
			ControllerURL string `json:"controller_url"`
			CAPEM         string `json:"ca_pem"`
			Token         string `json:"token"`
			ReplaceHost   string `json:"replace_host"`
			ServerName    string `json:"server_name"`
		}
		raw, _ := io.ReadAll(r.Body)
		json.Unmarshal(raw, &v)
		f.mu.Lock()
		f.serverName = v.ServerName
		f.mu.Unlock()
		store, err := agent.OpenStore(f.dir)
		if err != nil {
			w.WriteHeader(502)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		defer store.Close()
		// Like Core, refuse a repeat enrollment with the same Controller unless it names this host.
		if store.State.HostID != "" && v.ReplaceHost != store.State.HostID && store.State.Controller == v.ControllerURL {
			w.WriteHeader(409)
			json.NewEncoder(w).Encode(map[string]string{"error": "already enrolled", "host_id": store.State.HostID})
			return
		}
		if err := agent.Enroll(r.Context(), store, v.ControllerURL, v.CAPEM, v.Token, v.ReplaceHost, v.ServerName); err != nil {
			w.WriteHeader(502)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"host_id": store.State.HostID})
	default:
		w.WriteHeader(404)
	}
}

func (f *fakeLocalHost) loginAttempts() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.loginCalls
}

func (f *fakeLocalHost) pushedServerName() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.serverName
}

// addr strips the scheme from an httptest.Server URL for use as an "address" field.
func addr(srv *httptest.Server) string { return strings.TrimPrefix(srv.URL, "https://") }

func TestAddHostProbe(t *testing.T) {
	a := newClient(t)
	host := httptest.NewTLSServer(newFakeLocalHost(t, "irrelevant"))
	defer host.Close()

	var v probeResponse
	read(t, a.call("POST", "/api/v1/hosts/probe", map[string]string{"address": addr(host)}, nil, 200), &v)
	if v.Fingerprint != fingerprintOf(host.Certificate()) {
		t.Fatalf("probe fingerprint mismatch: %s", v.Fingerprint)
	}
	if v.Address != addr(host) || v.Subject == "" || v.NotAfter.IsZero() {
		t.Fatalf("incomplete probe response: %+v", v)
	}

	a.call("POST", "/api/v1/hosts/probe", map[string]string{"address": "not a host"}, nil, 400)
	a.call("POST", "/api/v1/hosts/probe", map[string]string{"address": "127.0.0.1:1"}, nil, 502)

	cookie := a.cookie
	a.cookie = nil
	a.call("POST", "/api/v1/hosts/probe", map[string]string{"address": addr(host)}, nil, 401)
	a.cookie = cookie
}

func TestAddSiteHostSuccess(t *testing.T) {
	a := newClient(t)
	controller := controllerTLSServer(t, a.c)
	defer controller.Close()
	site := a.site()

	fake := newFakeLocalHost(t, "correct horse battery staple")
	host := httptest.NewTLSServer(fake)
	defer host.Close()
	var probe probeResponse
	read(t, a.call("POST", "/api/v1/hosts/probe", map[string]string{"address": addr(host)}, nil, 200), &probe)

	var v addHostResponse
	read(t, a.call("POST", "/api/v1/sites/"+site+"/hosts", addHostRequest{
		Address: addr(host), Fingerprint: probe.Fingerprint, RootPassword: fake.password, ControllerURL: controller.URL,
	}, nil, 200), &v)
	if v.HostID == "" || v.ClusterID == "" {
		t.Fatalf("incomplete add-host response: %+v", v)
	}
	if got := fake.pushedServerName(); got != "" {
		t.Fatalf("the certificate covers the Controller address, yet server_name %q was pushed", got)
	}

	hosts := a.hosts()
	if len(hosts) != 1 || hosts[0].ID != v.HostID || hosts[0].ClusterID != v.ClusterID {
		t.Fatalf("host not recorded under its cluster: %+v", hosts)
	}
	if a.clusterOf(v.HostID) != v.ClusterID {
		t.Fatal("cluster_id does not match the cluster the enrollment created")
	}
	var clusters []struct {
		ID           string
		MasterHostID string `json:"master_host_id"`
		SiteID       string `json:"site_id"`
	}
	read(t, a.call("GET", "/api/v1/clusters", nil, nil, 200), &clusters)
	found := false
	for _, p := range clusters {
		if p.ID == v.ClusterID {
			found = true
			if p.MasterHostID != v.HostID || p.SiteID != site {
				t.Fatalf("cluster not mastered by the new host in this site: %+v", p)
			}
		}
	}
	if !found {
		t.Fatal("auto-created cluster missing")
	}

	var audits []struct {
		Action     string
		ResourceID string `json:"resource_id"`
		Detail     string
	}
	read(t, a.call("GET", "/api/v1/audit", nil, nil, 200), &audits)
	var gotToken, gotAdd bool
	for _, e := range audits {
		if e.Action == "enrollment-token.create" && e.ResourceID == site {
			gotToken = true
		}
		if e.Action == "host.add" && e.ResourceID == site {
			gotAdd = true
		}
		if strings.Contains(e.Detail, fake.password) {
			t.Fatal("root password leaked into audit detail")
		}
	}
	if !gotToken || !gotAdd {
		t.Fatalf("missing enrollment-token.create/host.add audit rows: %+v", audits)
	}

	var unused int
	if a.c.db.QueryRow("SELECT count(*) FROM tokens WHERE csr IS NULL").Scan(&unused) != nil || unused != 0 {
		t.Fatalf("unused token row left behind: %d", unused)
	}
}

// addHostByIPTo enrolls a fake host against a Controller served under the given certificate
// shape, with the Controller address given by IP as an operator would type it.
func addHostByIPTo(t *testing.T, shape func(*x509.Certificate)) (*fakeLocalHost, map[string]string) {
	t.Helper()
	a := newClient(t)
	controller := controllerTLSServerWith(t, a.c, shape)
	t.Cleanup(controller.Close)
	site := a.site()
	fake := newFakeLocalHost(t, "correct horse battery staple")
	host := httptest.NewTLSServer(fake)
	t.Cleanup(host.Close)
	var probe probeResponse
	read(t, a.call("POST", "/api/v1/hosts/probe", map[string]string{"address": addr(host)}, nil, 200), &probe)
	var body map[string]string
	read(t, a.call("POST", "/api/v1/sites/"+site+"/hosts", addHostRequest{
		Address: addr(host), Fingerprint: probe.Fingerprint, RootPassword: fake.password, ControllerURL: controller.URL,
	}, nil, 200), &body)
	return fake, body
}

// TestAddSiteHostSendsCertificateServerName reproduces adding a host to an appliance deployed
// with DHCP: its certificate names only its hostname and the operator gives the Controller
// address by IP. Without the certificate's name the host's own TLS check fails with
// "cannot validate certificate ... because it doesn't contain any IP SANs".
func TestAddSiteHostSendsCertificateServerName(t *testing.T) {
	fake, body := addHostByIPTo(t, func(tmpl *x509.Certificate) { tmpl.DNSNames = []string{"nex-controller"} })
	if body["host_id"] == "" {
		t.Fatalf("incomplete add-host response: %v", body)
	}
	if got := fake.pushedServerName(); got != "nex-controller" {
		t.Fatalf("server_name pushed = %q, want the certificate's hostname", got)
	}
}

func TestAddSiteHostFingerprintMismatch(t *testing.T) {
	a := newClient(t)
	controllerTLSServer(t, a.c).Close() // configures the served certificate the push sends as trust
	site := a.site()
	fake := newFakeLocalHost(t, "correct horse battery staple")
	host := httptest.NewTLSServer(fake)
	defer host.Close()

	wrong := "sha256:" + strings.Repeat("0", 64)
	var body map[string]string
	read(t, a.call("POST", "/api/v1/sites/"+site+"/hosts", addHostRequest{
		Address: addr(host), Fingerprint: wrong, RootPassword: fake.password, ControllerURL: "https://controller.test",
	}, nil, 502), &body)
	if !strings.Contains(body["error"], "fingerprint") {
		t.Fatalf("expected fingerprint error, got %v", body)
	}
	if fake.loginAttempts() != 0 {
		t.Fatal("host received a login request despite a fingerprint mismatch")
	}
	var n int
	if a.c.db.QueryRow("SELECT count(*) FROM tokens").Scan(&n) != nil || n != 0 {
		t.Fatal("token minted despite fingerprint mismatch")
	}
}

func TestAddSiteHostWrongPassword(t *testing.T) {
	a := newClient(t)
	controllerTLSServer(t, a.c).Close() // configures the served certificate the push sends as trust
	site := a.site()
	fake := newFakeLocalHost(t, "correct horse battery staple")
	host := httptest.NewTLSServer(fake)
	defer host.Close()
	var probe probeResponse
	read(t, a.call("POST", "/api/v1/hosts/probe", map[string]string{"address": addr(host)}, nil, 200), &probe)

	a.call("POST", "/api/v1/sites/"+site+"/hosts", addHostRequest{
		Address: addr(host), Fingerprint: probe.Fingerprint, RootPassword: "wrong password", ControllerURL: "https://controller.test",
	}, nil, 401)
	var n int
	if a.c.db.QueryRow("SELECT count(*) FROM tokens").Scan(&n) != nil || n != 0 {
		t.Fatal("token minted despite rejected password")
	}
}

func TestAddSiteHostUnknownSite(t *testing.T) {
	a := newClient(t)
	a.call("POST", "/api/v1/sites/absent/hosts", addHostRequest{
		Address: "127.0.0.1:9443", Fingerprint: "sha256:" + strings.Repeat("0", 64),
		RootPassword: "x", ControllerURL: "https://controller.test",
	}, nil, 400)
}

func TestAddSiteHostReEnrollmentRequiresRevokedHost(t *testing.T) {
	a := newClient(t)
	site := a.site()
	host := a.enroll(a.token(site, ""), csr(t))
	// host is active, not revoked: re-enrollment targeting it must be refused before any network attempt.
	a.call("POST", "/api/v1/sites/"+site+"/hosts", addHostRequest{
		Address: "127.0.0.1:9443", Fingerprint: "sha256:" + strings.Repeat("0", 64),
		RootPassword: "x", ControllerURL: "https://controller.test", HostID: host.HostID,
	}, nil, 409)
}

// TestAddSiteHostReEnrollmentSuccess exercises the actual re-enrollment success path
// through the push flow end to end (not just the up-front rejection covered by
// TestAddSiteHostReEnrollmentRequiresRevokedHost): add a host, revoke it, then add it
// again by address+password with host_id set, and confirm the same cluster is kept and
// the host is no longer revoked.
func TestAddSiteHostReEnrollmentSuccess(t *testing.T) {
	a := newClient(t)
	controller := controllerTLSServer(t, a.c)
	defer controller.Close()
	site := a.site()

	fake := newFakeLocalHost(t, "correct horse battery staple")
	host := httptest.NewTLSServer(fake)
	defer host.Close()
	var probe probeResponse
	read(t, a.call("POST", "/api/v1/hosts/probe", map[string]string{"address": addr(host)}, nil, 200), &probe)

	var first addHostResponse
	read(t, a.call("POST", "/api/v1/sites/"+site+"/hosts", addHostRequest{
		Address: addr(host), Fingerprint: probe.Fingerprint, RootPassword: fake.password, ControllerURL: controller.URL,
	}, nil, 200), &first)

	a.call("POST", "/api/v1/hosts/"+first.HostID+"/revoke", nil, nil, 200)

	var second addHostResponse
	read(t, a.call("POST", "/api/v1/sites/"+site+"/hosts", addHostRequest{
		Address: addr(host), Fingerprint: probe.Fingerprint, RootPassword: fake.password, ControllerURL: controller.URL,
		HostID: first.HostID,
	}, nil, 200), &second)
	if second.HostID != first.HostID {
		t.Fatalf("re-enrollment changed host identity: %s -> %s", first.HostID, second.HostID)
	}
	if second.ClusterID != first.ClusterID {
		t.Fatalf("re-enrollment moved host to a different cluster: %s -> %s", first.ClusterID, second.ClusterID)
	}

	hosts := a.hosts()
	if len(hosts) != 1 || hosts[0].ID != first.HostID || hosts[0].Revoked {
		t.Fatalf("host not un-revoked and kept as the sole host: %+v", hosts)
	}
}

func TestAddSiteHostLocalEnrollmentFailure(t *testing.T) {
	a := newClient(t)
	controllerTLSServer(t, a.c).Close() // configures the served certificate the push sends as trust
	site := a.site()
	fake := newFakeLocalHost(t, "correct horse battery staple")
	fake.failEnroll = true
	host := httptest.NewTLSServer(fake)
	defer host.Close()
	var probe probeResponse
	read(t, a.call("POST", "/api/v1/hosts/probe", map[string]string{"address": addr(host)}, nil, 200), &probe)

	var body map[string]string
	read(t, a.call("POST", "/api/v1/sites/"+site+"/hosts", addHostRequest{
		Address: addr(host), Fingerprint: probe.Fingerprint, RootPassword: fake.password, ControllerURL: "https://controller.test",
	}, nil, 502), &body)
	if !strings.Contains(body["error"], "controller.test") {
		t.Fatalf("expected controller URL in error detail: %v", body)
	}
	var n int
	if a.c.db.QueryRow("SELECT count(*) FROM tokens").Scan(&n) != nil || n != 0 {
		t.Fatal("token row left behind after host enrollment failure")
	}
}

// A host already in another site is named with that site. Moving its cluster, or revoking
// and removing it, lets it be added to the other site under its own identity.
func TestAddSiteHostAcrossSites(t *testing.T) {
	a := newClient(t)
	controller := controllerTLSServer(t, a.c)
	defer controller.Close()
	lab := a.site()
	var branch protocol.Site
	read(t, a.call("POST", "/api/v1/sites", map[string]string{"name": "Branch"}, nil, 201), &branch)
	fake := newFakeLocalHost(t, "correct horse battery staple")
	host := httptest.NewTLSServer(fake)
	defer host.Close()
	var probe probeResponse
	read(t, a.call("POST", "/api/v1/hosts/probe", map[string]string{"address": addr(host)}, nil, 200), &probe)
	add := func(site string, status int) map[string]string {
		var body map[string]string
		read(t, a.call("POST", "/api/v1/sites/"+site+"/hosts", addHostRequest{
			Address: addr(host), Fingerprint: probe.Fingerprint, RootPassword: fake.password, ControllerURL: controller.URL,
		}, nil, status), &body)
		return body
	}
	clusterSite := func(cluster string) string {
		var site string
		if a.c.db.QueryRow("SELECT site_id FROM clusters WHERE id=?", cluster).Scan(&site) != nil {
			return ""
		}
		return site
	}

	first := add(lab, 200)
	conflict := add(branch.ID, 409)
	if conflict["host_id"] != first["host_id"] || conflict["site_name"] != "Lab" || conflict["hostname"] == "" {
		t.Fatalf("conflict does not name the host's current site: %v", conflict)
	}

	a.call("POST", "/api/v1/clusters/"+first["cluster_id"]+"/site", map[string]string{"site_id": "missing"}, nil, 400)
	a.call("POST", "/api/v1/clusters/missing/site", map[string]string{"site_id": branch.ID}, nil, 404)
	a.call("POST", "/api/v1/clusters/"+first["cluster_id"]+"/site", map[string]string{"site_id": branch.ID}, nil, 200)
	if clusterSite(first["cluster_id"]) != branch.ID {
		t.Fatal("cluster not moved to the selected site")
	}

	a.call("DELETE", "/api/v1/hosts/"+first["host_id"], nil, nil, 409)
	a.call("POST", "/api/v1/hosts/"+first["host_id"]+"/revoke", nil, nil, 200)
	a.call("DELETE", "/api/v1/hosts/"+first["host_id"], nil, nil, 200)
	if len(a.hosts()) != 0 || clusterSite(first["cluster_id"]) != "" {
		t.Fatal("removed host or its cluster is still recorded")
	}
	a.call("DELETE", "/api/v1/hosts/"+first["host_id"], nil, nil, 404)

	again := add(lab, 200)
	if again["host_id"] != first["host_id"] || again["cluster_id"] != first["cluster_id"] || clusterSite(again["cluster_id"]) != lab {
		t.Fatalf("removed host not re-added under its own identity in the chosen site: %v", again)
	}
}

// Removing a cluster or deleting a site only makes this Controller forget it, with every host in
// it and no revoke first; adding the master again re-adopts the cluster under its own IDs.
func TestRemoveClusterAndDeleteSite(t *testing.T) {
	a := newClient(t)
	controller := controllerTLSServer(t, a.c)
	defer controller.Close()
	lab := a.site()
	fake := newFakeLocalHost(t, "correct horse battery staple")
	host := httptest.NewTLSServer(fake)
	defer host.Close()
	var probe probeResponse
	read(t, a.call("POST", "/api/v1/hosts/probe", map[string]string{"address": addr(host)}, nil, 200), &probe)
	add := func(site string) map[string]string {
		var body map[string]string
		read(t, a.call("POST", "/api/v1/sites/"+site+"/hosts", addHostRequest{
			Address: addr(host), Fingerprint: probe.Fingerprint, RootPassword: fake.password, ControllerURL: controller.URL,
		}, nil, 200), &body)
		return body
	}
	exec := func(q string, args ...any) {
		if _, err := a.c.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	count := func(q string, args ...any) int {
		var n int
		if err := a.c.db.QueryRow(q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	first := add(lab)
	// A revoked member awaits its replacement, so its unused token blocks the removal.
	exec("INSERT INTO hosts(id,cluster_id,hostname,revoked) VALUES('member',?,'member',1)", first["cluster_id"])
	exec("INSERT INTO clusters(id,site_id,name,master_host_id) VALUES('former',?,'former','member')", lab)
	exec("INSERT INTO tokens(hash,site_id,host_id,expires) VALUES('t',?,'member',?)", lab, time.Now().Add(time.Hour).Unix())
	a.call("DELETE", "/api/v1/clusters/"+first["cluster_id"], nil, nil, 409)
	exec("UPDATE tokens SET expires=? WHERE hash='t'", time.Now().Add(-time.Minute).Unix())
	a.call("DELETE", "/api/v1/clusters/"+first["cluster_id"], nil, nil, 200)
	if n := count("SELECT (SELECT count(*) FROM clusters)+(SELECT count(*) FROM hosts)+(SELECT count(*) FROM certificates)+(SELECT count(*) FROM tokens WHERE host_id IS NOT NULL)"); n != 0 {
		t.Fatalf("removed cluster left %d rows behind", n)
	}
	a.call("DELETE", "/api/v1/clusters/"+first["cluster_id"], nil, nil, 404)
	if count("SELECT count(*) FROM sites WHERE id=?", lab) != 1 {
		t.Fatal("removing a cluster deleted its site")
	}

	again := add(lab)
	if again["host_id"] != first["host_id"] || again["cluster_id"] != first["cluster_id"] {
		t.Fatalf("removed cluster not re-adopted under its own identity: %v", again)
	}
	a.call("DELETE", "/api/v1/sites/missing", nil, nil, 404)
	a.call("DELETE", "/api/v1/sites/"+lab, nil, nil, 200)
	if n := count("SELECT (SELECT count(*) FROM sites)+(SELECT count(*) FROM clusters)+(SELECT count(*) FROM hosts)+(SELECT count(*) FROM tokens)"); n != 0 {
		t.Fatalf("deleted site left %d rows behind", n)
	}
	a.call("DELETE", "/api/v1/sites/"+lab, nil, nil, 404)
}

// A cluster cannot change site while a host is joining it or a token awaits one of its hosts:
// adoption matches the cluster's site, so the move would strand that host.
func TestMoveClusterSiteRefusedWhileJoinPending(t *testing.T) {
	a := newClient(t)
	lab := a.site()
	var branch protocol.Site
	read(t, a.call("POST", "/api/v1/sites", map[string]string{"name": "Branch"}, nil, 201), &branch)
	inventory, _ := json.Marshal(protocol.Inventory{Managed: &protocol.ManagedState{Membership: &protocol.ClusterMembership{ClusterID: "target", MasterHostID: "master"}}})
	for _, q := range []string{
		"INSERT INTO clusters(id,site_id,name,master_host_id) VALUES('target','" + lab + "','target','master'),('joiner','" + lab + "','joiner','joiner')",
		"INSERT INTO hosts(id,cluster_id,hostname) VALUES('master','target','master')",
	} {
		if _, err := a.c.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.c.db.Exec("INSERT INTO hosts(id,cluster_id,hostname,inventory) VALUES('joiner','joiner','joiner',?)", string(inventory)); err != nil {
		t.Fatal(err)
	}
	move := func(status int) {
		a.call("POST", "/api/v1/clusters/target/site", map[string]string{"site_id": branch.ID}, nil, status)
	}
	exec := func(q string, args ...any) {
		if _, err := a.c.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}

	move(409)
	exec("UPDATE hosts SET cluster_id='target',revoked=1 WHERE id='joiner'") // revoked, and its replacement holds a token
	exec("INSERT INTO tokens(hash,site_id,host_id,expires) VALUES('t','"+lab+"','joiner',?)", time.Now().Add(time.Hour).Unix())
	move(409)
	exec("UPDATE tokens SET expires=? WHERE hash='t'", time.Now().Add(-time.Minute).Unix())
	move(200)
	var site string
	if a.c.db.QueryRow("SELECT site_id FROM clusters WHERE id='target'").Scan(&site) != nil || site != branch.ID {
		t.Fatal("cluster not moved once nothing was pending")
	}
}

func TestMoveClusterSiteRefusedWhileOutgoingJoinPending(t *testing.T) {
	l := newJoinLab(t)
	var branch protocol.Site
	read(t, l.a.call("POST", "/api/v1/sites", map[string]string{"name": "Branch"}, nil, 201), &branch)
	joined := l.joinedMembership(false, time.Time{})
	if err := joined.Valid(); err != nil {
		t.Fatal(err)
	}
	l.member.inv.Managed.Membership = joined
	l.send(&l.member, nil)
	if got := l.a.clusterOf(l.member.id); got != l.member.cluster {
		t.Fatalf("member moved before its destination master reported it ready: %s", got)
	}
	clusterSite := func(cluster string) string {
		t.Helper()
		var site string
		if err := l.a.c.db.QueryRow("SELECT site_id FROM clusters WHERE id=?", cluster).Scan(&site); err != nil {
			t.Fatal(err)
		}
		return site
	}
	originalSite := clusterSite(l.master.cluster)
	for _, cluster := range []string{l.member.cluster, l.master.cluster} {
		l.a.call("POST", "/api/v1/clusters/"+cluster+"/site", map[string]string{"site_id": branch.ID}, nil, 409)
		if got := clusterSite(cluster); got != originalSite {
			t.Fatalf("cluster %s changed site while a join was pending: %s", cluster, got)
		}
	}

	l.master.inv.Managed.Membership = joined
	l.send(&l.master, nil)
	l.send(&l.member, nil)
	if got := l.a.clusterOf(l.member.id); got != l.master.cluster {
		t.Fatalf("member not adopted after its destination master reported it ready: %s", got)
	}
	l.a.call("POST", "/api/v1/clusters/"+l.master.cluster+"/site", map[string]string{"site_id": branch.ID}, nil, 200)
	if got := clusterSite(l.master.cluster); got != branch.ID {
		t.Fatalf("joined cluster not moved after adoption completed: %s", got)
	}
}

func TestAddSiteHostUnauthenticated(t *testing.T) {
	a := newClient(t)
	site := a.site()
	a.cookie = nil
	a.call("POST", "/api/v1/sites/"+site+"/hosts", addHostRequest{
		Address: "127.0.0.1:9443", Fingerprint: "sha256:" + strings.Repeat("0", 64),
		RootPassword: "x", ControllerURL: "https://controller.test",
	}, nil, 401)
}

func TestAddSiteHostRequiresServerCertificate(t *testing.T) {
	a := newClient(t)
	site := a.site()
	fake := newFakeLocalHost(t, "irrelevant")
	host := httptest.NewTLSServer(fake)
	defer host.Close()
	a.c.cfg.ServerCertPEM = ""
	a.call("POST", "/api/v1/sites/"+site+"/hosts", addHostRequest{
		Address: addr(host), Fingerprint: fingerprintOf(host.Certificate()), RootPassword: "irrelevant", ControllerURL: "https://controller.example",
	}, nil, 503)
	if fake.loginAttempts() != 0 {
		t.Fatal("host must not be contacted when the controller cannot supply its trust certificate")
	}
}

func TestAddHostReimportsCredentiallessMemberProjection(t *testing.T) {
	a := newClient(t)
	controller := controllerTLSServer(t, a.c)
	defer controller.Close()
	site := a.site()
	fake := newFakeLocalHost(t, "test password")
	host := httptest.NewTLSServer(fake)
	defer host.Close()
	add := func(site string, status int) addHostResponse {
		var response addHostResponse
		read(t, a.call("POST", "/api/v1/sites/"+site+"/hosts", addHostRequest{
			Address: addr(host), Fingerprint: fingerprintOf(host.Certificate()), RootPassword: fake.password, ControllerURL: controller.URL,
		}, nil, status), &response)
		return response
	}
	first := add(site, http.StatusOK)
	a.call("DELETE", "/api/v1/clusters/"+first.ClusterID, nil, nil, http.StatusOK)
	master := a.enrollWith(protocol.EnrollRequest{Token: a.token(site, ""), CSRPEM: csr(t), HostID: handoverMaster, ClusterID: first.ClusterID, ClusterName: "Core cluster"}, http.StatusOK)
	membership := protocol.ClusterMembership{ClusterID: first.ClusterID, MasterHostID: master.HostID, Generation: 1, Members: []protocol.ClusterMember{
		{HostID: master.HostID, Hostname: "master", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
		{HostID: first.HostID, Hostname: "member", CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"},
	}}
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership}}})
	var credentials int
	if err := a.c.db.QueryRow("SELECT count(*) FROM certificates WHERE host_id=?", first.HostID).Scan(&credentials); err != nil || credentials != 0 {
		t.Fatalf("member unexpectedly has credentials: %d, %v", credentials, err)
	}
	// Even a credentialless row cannot be claimed through another site.
	add(a.site(), http.StatusConflict)
	again := add(site, http.StatusOK)
	if again != first || len(a.hosts()) != 2 {
		t.Fatalf("member identity changed on reimport: first=%+v again=%+v", first, again)
	}
	// The row now has credentials, so another push cannot replace them.
	add(site, http.StatusConflict)
}

func TestAddHostAdoptsStandaloneInitializedCore(t *testing.T) {
	a := newClient(t)
	controller := controllerTLSServer(t, a.c)
	defer controller.Close()
	site := a.site()
	fake := newFakeLocalHost(t, "test password")

	// Initialize the Core host standalone (Controller-free) before enrolling to Controller.
	store, err := agent.OpenStore(fake.dir)
	if err != nil {
		t.Fatal(err)
	}
	membership, err := agent.InitializeStandaloneCluster(store, "Standalone Lab")
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	origHostID := store.State.HostID
	origClusterID := membership.ClusterID
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	host := httptest.NewTLSServer(fake)
	defer host.Close()

	var resp addHostResponse
	read(t, a.call("POST", "/api/v1/sites/"+site+"/hosts", addHostRequest{
		Address:       addr(host),
		Fingerprint:   fingerprintOf(host.Certificate()),
		RootPassword:  fake.password,
		ControllerURL: controller.URL,
	}, nil, http.StatusOK), &resp)

	if resp.HostID != origHostID {
		t.Fatalf("adopted host_id=%q want original standalone host_id=%q", resp.HostID, origHostID)
	}
	if resp.ClusterID != origClusterID {
		t.Fatalf("adopted cluster_id=%q want original standalone cluster_id=%q", resp.ClusterID, origClusterID)
	}
	var gotClusterName string
	if err := a.c.db.QueryRow("SELECT name FROM clusters WHERE id=?", origClusterID).Scan(&gotClusterName); err != nil {
		t.Fatal(err)
	}
	if gotClusterName != "Standalone Lab" {
		t.Fatalf("adopted cluster name=%q want Standalone Lab", gotClusterName)
	}
}

// TestReaddingAMemberBeforeItsMasterIsARetryableConflict: connecting a cluster member to a
// replacement Controller before its master has reported it is the documented order, not a
// broken host. It must not read as a transport failure.
func TestReaddingAMemberBeforeItsMasterIsARetryableConflict(t *testing.T) {
	a := newClient(t)
	controllerTLSServer(t, a.c).Close() // configures the served certificate the push sends as trust
	site := a.site()
	fake := newFakeLocalHost(t, "correct horse battery staple")
	fake.enrollErr = "controller rejected request (HTTP 409): " + clusterIdentityHeldRefusal
	host := httptest.NewTLSServer(fake)
	defer host.Close()
	var probe probeResponse
	read(t, a.call("POST", "/api/v1/hosts/probe", map[string]string{"address": addr(host)}, nil, 200), &probe)

	var body map[string]any
	read(t, a.call("POST", "/api/v1/sites/"+site+"/hosts", addHostRequest{
		Address: addr(host), Fingerprint: probe.Fingerprint, RootPassword: fake.password, ControllerURL: "https://controller.test",
	}, nil, http.StatusConflict), &body)
	message, _ := body["error"].(string)
	if !strings.Contains(message, "connect the cluster master first") {
		t.Fatalf("a normal, documented wait was not explained: %+v", body)
	}
	if body["retryable"] != true {
		t.Fatalf("the wait was not marked retryable: %+v", body)
	}
	if detailed, _ := body["host_error"].(string); !strings.Contains(detailed, clusterIdentityHeldRefusal) {
		t.Fatalf("the host's own error was lost: %+v", body)
	}

	// Any other host-side enrollment failure stays a 502: only this one refusal is special.
	fake.enrollErr = "controller rejected request (HTTP 500): enrollment storage failed"
	a.call("POST", "/api/v1/sites/"+site+"/hosts", addHostRequest{
		Address: addr(host), Fingerprint: probe.Fingerprint, RootPassword: fake.password, ControllerURL: "https://controller.test",
	}, nil, http.StatusBadGateway)
}
