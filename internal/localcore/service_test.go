// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/version"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func testRootAuth(_ context.Context, password string) error {
	if password != "local-admin-password" {
		return errors.New("invalid credentials")
	}
	return nil
}

func testService(t *testing.T) (*Service, Config) {
	t.Helper()
	dir := t.TempDir()
	cfg := Config{DataDir: filepath.Join(dir, "state"), AgentStateDir: filepath.Join(dir, "agent"), Authenticate: testRootAuth, Engine: vmhost.Config{StateDir: filepath.Join(dir, "vmstate"), StorageDir: filepath.Join(dir, "storage"), Bridge: "br0"}, ImageUpdate: idleUpdateEngine(t, dir)}
	s, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, cfg
}

// startMockHandoffAgent marks stateDir's handoff agent as running and runs loop until cleanup
// closes stop and waits for the goroutine to finish.
func startMockHandoffAgent(t *testing.T, stateDir string, init func(*runningAgent), loop func(a *runningAgent, stop <-chan struct{})) *runningAgent {
	t.Helper()
	handoffAgents.Lock()
	a, err := getHandoffAgent(stateDir)
	if err != nil {
		handoffAgents.Unlock()
		t.Fatal(err)
	}
	a.started = true
	done := make(chan struct{})
	a.done = done
	if init != nil {
		init(a)
	}
	handoffAgents.Unlock()

	stop := make(chan struct{})
	go func() {
		defer close(done)
		loop(a, stop)
	}()
	t.Cleanup(func() {
		close(stop)
		<-done
		handoffAgents.Lock()
		a.started = false
		handoffAgents.Unlock()
	})
	return a
}
func callLocal(s *Service, method, path string, in any, cookie, csrf, origin string) *httptest.ResponseRecorder {
	b, _ := json.Marshal(in)
	r := httptest.NewRequest(method, "https://core.test"+path, bytes.NewReader(b))
	r.TLS = &tls.ConnectionState{}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", origin)
	r.Header.Set("X-CSRF-Token", csrf)
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: "__Host-nex_local_session", Value: cookie})
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}
func loginLocal(t *testing.T, s *Service) (string, string) {
	t.Helper()
	w := callLocal(s, "POST", "/api/local/v1/session", map[string]string{"username": "root", "password": "local-admin-password"}, "", "", "https://core.test")
	if w.Code != 200 {
		t.Fatalf("login %d %s", w.Code, w.Body)
	}
	var v map[string]string
	json.Unmarshal(w.Body.Bytes(), &v)
	c := w.Result().Cookies()[0]
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatal("unsafe cookie")
	}
	return c.Value, v["csrf_token"]
}
func TestAuthOriginCSRFAndNoStoredCredentials(t *testing.T) {
	s, cfg := testService(t)
	if w := callLocal(s, "GET", "/api/local/v1/deployments", nil, "", "", ""); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := callLocal(s, "POST", "/api/local/v1/session", map[string]string{"username": "root", "password": "local-admin-password"}, "", "", "https://evil.test"); w.Code != 403 {
		t.Fatal(w.Code)
	}
	cookie, csrf := loginLocal(t, s)
	if w := callLocal(s, "DELETE", "/api/local/v1/session", nil, cookie, "", "https://core.test"); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := callLocal(s, "GET", "/api/local/v1/session", nil, cookie, "", ""); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := callLocal(s, "DELETE", "/api/local/v1/session", nil, cookie, csrf, "https://core.test"); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := callLocal(s, "GET", "/api/local/v1/session", nil, cookie, "", ""); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if _, err := os.Stat(filepath.Join(cfg.DataDir, "credentials.json")); !os.IsNotExist(err) {
		t.Fatal("local credential storage must not be created", err)
	}
	s.Close()
	reopened, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	loginLocal(t, reopened)
}
func TestInvalidDeploymentNeverPersistsOrMutates(t *testing.T) {
	s, _ := testService(t)
	cookie, csrf := loginLocal(t, s)
	valid := DeployRequest{RequestID: "request-001", Name: "nex-controller", Hostname: "controller", CPUs: 2, MemoryMiB: 4096, DiskGiB: 32, AddressCIDR: "192.168.1.10/24", Gateway: "192.168.1.1", DNS: []string{"192.168.1.1"}, AdminPassword: "controller-password", SiteName: "Site", Bridge: "br0", StorageDir: s.cfg.Engine.StorageDir}
	cases := []DeployRequest{}
	v := valid
	v.AdminPassword = ""
	cases = append(cases, v)
	v = valid
	v.Name = "not a DNS name"
	cases = append(cases, v)
	v = valid
	v.AddressCIDR = "192.168.1.255/24"
	cases = append(cases, v)
	v = valid
	v.DNS = []string{"2001:db8::1"}
	cases = append(cases, v)
	v = valid
	v.DiskGiB = 4096
	cases = append(cases, v)
	v = valid
	v.Bridge = "other"
	cases = append(cases, v)
	for _, v := range cases {
		w := callLocal(s, "POST", "/api/local/v1/deployments", v, cookie, csrf, "https://core.test")
		if w.Code != 400 {
			t.Fatalf("invalid accepted %d %s", w.Code, w.Body)
		}
		if len(s.operations) != 0 {
			t.Fatal("invalid request persisted deployment")
		}
	}
}
func TestReadyRetryIsDurableNoOpAndSecretsAreNotReturned(t *testing.T) {
	s, cfg := testService(t)
	cookie, csrf := loginLocal(t, s)
	s.operations["request-001"] = deployment{Operation: vmhost.Operation{ID: "request-001", Status: "ready", Progress: 100}, Request: DeployRequest{AdminPassword: "private-bootstrap-secret"}, Key: "private-TLS-key"}
	if err := s.persist(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/local/v1/deployments", "/api/local/v1/deployments/request-001"} {
		w := callLocal(s, "GET", path, nil, cookie, "", "")
		if w.Code != 200 || strings.Contains(w.Body.String(), "private-") {
			t.Fatal(w.Code, w.Body)
		}
	}
	w := callLocal(s, "POST", "/api/local/v1/deployments/request-001/retry", struct{}{}, cookie, csrf, "https://core.test")
	if w.Code != 202 || len(s.active) != 0 {
		t.Fatal(w.Code, s.active)
	}
	s.Close()
	again, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if again.operations["request-001"].Operation.Status != "ready" {
		t.Fatal("lost durable operation")
	}
}
func TestLoginThrottleAndStrictJSON(t *testing.T) {
	s, _ := testService(t)
	v := map[string]string{"username": "root", "password": "wrong"}
	for i := 0; i < 5; i++ {
		if w := callLocal(s, "POST", "/api/local/v1/session", v, "", "", "https://core.test"); w.Code != 401 {
			t.Fatal(w.Code)
		}
	}
	if w := callLocal(s, "POST", "/api/local/v1/session", v, "", "", "https://core.test"); w.Code != 429 {
		t.Fatal(w.Code)
	}
	v["extra"] = "rejected"
	if w := callLocal(s, "POST", "/api/local/v1/session", v, "", "", "https://core.test"); w.Code != 400 {
		t.Fatal(w.Code)
	}
}
func TestGeneratedTLSBindsOnlySelectedIP(t *testing.T) {
	cert, key, err := instanceTLS("192.168.1.10/24")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair([]byte(cert), []byte(key))
	if err != nil {
		t.Fatal(err)
	}
	if pair.Leaf.VerifyHostname("192.168.1.10") != nil || pair.Leaf.VerifyHostname("192.168.1.11") == nil {
		t.Fatal("TLS address binding failed")
	}
}

func TestDHCPDeploymentCertificate(t *testing.T) {
	v := DeployRequest{NetworkMode: "dhcp", Hostname: "controller"}
	cert, key, err := deploymentTLS(v)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair([]byte(cert), []byte(key))
	if err != nil {
		t.Fatal(err)
	}
	if pair.Leaf.VerifyHostname("controller") != nil || pair.Leaf.VerifyHostname("other") == nil {
		t.Fatal("DHCP certificate hostname identity incorrect")
	}
}

func TestPowerDoesNotRequireTypedHostname(t *testing.T) {
	s, _ := testService(t)
	cookie, csrf := loginLocal(t, s)
	for _, action := range []string{"start", "shutdown", "force-stop"} {
		w := callLocal(s, "POST", "/api/local/v1/vms/not-owned/actions", map[string]string{"request_id": "power-001", "action": action}, cookie, csrf, "https://core.test")
		if w.Code != 409 || !strings.Contains(w.Body.String(), "VM action refused") {
			t.Fatalf("action %s did not reach ownership validation: %d %s", action, w.Code, w.Body)
		}
	}
}

func TestExecChildDoesNotRetainServiceLock(t *testing.T) {
	s, cfg := testService(t)
	child := exec.Command("sleep", "30")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	// The external helper must not keep the service lock alive after shutdown.
	s.Close()
	again, err := Open(cfg)
	if err != nil {
		t.Fatalf("child retained service lock after owner closed: %v", err)
	}
	again.Close()
	_ = child.Process.Kill()
	_ = child.Wait()
	afterExit, err := Open(cfg)
	if err != nil {
		t.Fatalf("lock unavailable after helper exit: %v", err)
	}
	afterExit.Close()
}

func TestOperationsRequireLocalRootSessionAndCSRF(t *testing.T) {
	service, _ := testService(t)
	for _, path := range []string{"/api/local/v1/operations", "/api/local/v1/operations/diagnostics/absent"} {
		if response := callLocal(service, http.MethodGet, path, nil, "", "", ""); response.Code != 401 {
			t.Fatal("anonymous diagnostics accepted", response.Code, response.Body.String())
		}
	}
	if response := callLocal(service, http.MethodPut, "/api/local/v1/operations/policy", nil, "", "", "https://core.test"); response.Code != http.StatusMethodNotAllowed {
		t.Fatal("removed policy route remains", response.Code)
	}
	cookie, csrf := loginLocal(t, service)
	if response := callLocal(service, http.MethodPost, "/api/local/v1/operations/diagnostics", map[string]string{"request_id": "diagnostic-test"}, cookie, "", "https://core.test"); response.Code != 403 {
		t.Fatal("diagnostic capture accepted without CSRF", response.Code, response.Body.String())
	}
	if response := callLocal(service, http.MethodPost, "/api/local/v1/operations/diagnostics", map[string]string{"request_id": "diagnostic-test"}, cookie, csrf, "https://other.example.test"); response.Code != 403 {
		t.Fatal("cross-origin diagnostics accepted", response.Code, response.Body.String())
	}
	if response := callLocal(service, http.MethodGet, "/api/local/v1/operations", nil, cookie, "", ""); response.Code != 503 {
		t.Fatal("missing agent was not reported unavailable", response.Code, response.Body.String())
	}
	// An operator's unknown field is refused here, although Core's engine would accept it.
	if response := callLocal(service, http.MethodPost, "/api/local/v1/operations/diagnostics", map[string]any{"request_id": "diagnostic-test", "extra": true}, cookie, csrf, "https://core.test"); response.Code != 400 {
		t.Fatal("diagnostic request with an unknown field accepted", response.Code, response.Body.String())
	}
	if response := callLocal(service, http.MethodPost, "/api/local/v1/operations/diagnostics", map[string]string{"request_id": "diagnostic-test"}, cookie, csrf, "https://core.test"); response.Code != 503 {
		t.Fatal("valid diagnostic request did not reach Core's engine", response.Code, response.Body.String())
	}
}

func TestOperationsRoutesRejectUnsupportedMethods(t *testing.T) {
	service, _ := testService(t)
	for _, route := range []struct{ method, path string }{
		{http.MethodDelete, "/api/local/v1/operations"},
		{http.MethodPut, "/api/local/v1/operations/diagnostics"},
		{http.MethodPost, "/api/local/v1/operations/diagnostics/absent"},
	} {
		if response := callLocal(service, route.method, route.path, nil, "", "", "https://core.test"); response.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s %s = %d, want 405", route.method, route.path, response.Code)
		}
	}
}

func TestCapabilitiesEndpoint(t *testing.T) {
	svc, cfg := testService(t)
	agentDir := cfg.AgentStateDir

	// Unauthenticated request must return 401.
	req := httptest.NewRequest(http.MethodGet, "https://core.example:9443/api/local/v1/capabilities", nil)
	w := httptest.NewRecorder()
	svc.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated capabilities status = %d, want 401", w.Code)
	}

	// Authenticated via root socket on an unenrolled host returns role=unenrolled.
	req = httptest.NewRequest(http.MethodGet, "http://unix/api/local/v1/capabilities", nil)
	req = req.WithContext(context.WithValue(req.Context(), rootSocketKey{}, true))
	w = httptest.NewRecorder()
	svc.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("unenrolled capabilities status = %d, want 200: %s", w.Code, w.Body.String())
	}
	var capResp capabilitiesResponse
	if err := json.Unmarshal(w.Body.Bytes(), &capResp); err != nil {
		t.Fatal(err)
	}
	if capResp.APIVersion != 1 || capResp.Role != "unenrolled" || capResp.CoreVersion != version.Version {
		t.Fatalf("unexpected unenrolled capabilities: %+v", capResp)
	}

	// After standalone cluster initialization, role becomes master with host_id and cluster_id.
	handoffAgents.Lock()
	a, err := getHandoffAgent(agentDir)
	handoffAgents.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	m, err := agent.InitializeStandaloneCluster(a.store, "lab-cluster")
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "http://unix/api/local/v1/capabilities", nil)
	req = req.WithContext(context.WithValue(req.Context(), rootSocketKey{}, true))
	w = httptest.NewRecorder()
	svc.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("master capabilities status = %d, want 200: %s", w.Code, w.Body.String())
	}
	capResp = capabilitiesResponse{}
	if err := json.Unmarshal(w.Body.Bytes(), &capResp); err != nil {
		t.Fatal(err)
	}
	if capResp.Role != "master" || capResp.HostID == "" || capResp.ClusterID != m.ClusterID || capResp.MasterHostID != capResp.HostID {
		t.Fatalf("unexpected master capabilities: %+v", capResp)
	}
}

// The swap's readiness check trusts only the certificate pinned at deployment: a Controller that
// answers with another identity, or with an error, is not ready.
func TestControllerProbeVerifiesThePinnedCertificateAndStatus(t *testing.T) {
	status := http.StatusOK
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
	defer server.Close()
	pinned := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	s := &Service{operations: map[string]deployment{"d": {Operation: vmhost.Operation{Status: "ready"}, Certificate: pinned}}}
	ctx := context.Background()
	if err := s.controllerProbe(ctx, server.URL); err != nil {
		t.Fatalf("a Controller with the pinned certificate must be ready: %v", err)
	}
	status = http.StatusServiceUnavailable
	if err := s.controllerProbe(ctx, server.URL); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("an error answer must not be ready: %v", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "other"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	other := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	other.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	other.StartTLS()
	defer other.Close()
	if err := s.controllerProbe(ctx, other.URL); err == nil {
		t.Fatal("a Controller presenting another certificate must not be ready")
	}
	s.operations["d"] = deployment{Operation: vmhost.Operation{Status: "needs_attention"}, Certificate: pinned}
	if err := s.controllerProbe(ctx, server.URL); err == nil {
		t.Fatal("without a ready deployment there is no identity to verify against")
	}
}
