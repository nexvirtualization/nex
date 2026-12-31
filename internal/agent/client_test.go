// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"github.com/nexvirtualization/nex/internal/protocol"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private")
	s, e := OpenStore(dir)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	return s
}
func TestEnrollmentLostResponseAndIdentityPersistence(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	caDER, _ := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	calls := 0
	var first protocol.EnrollRequest
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var req protocol.EnrollRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		if calls == 1 {
			first = req
		} else if req != first {
			t.Errorf("retry changed the request: %+v != %+v", req, first)
		}
		if !uuidForm(req.HostID) || !uuidForm(req.ClusterID) || req.ClusterName == "" {
			t.Errorf("host did not present its own identity: %+v", req)
		}
		block, _ := pem.Decode([]byte(req.CSRPEM))
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			t.Error(err)
			return
		}
		cert := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: req.HostID}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
		der, _ := x509.CreateCertificate(rand.Reader, cert, ca, csr.PublicKey, caKey)
		if calls == 1 {
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
			return
		}
		json.NewEncoder(w).Encode(protocol.EnrollResponse{HostID: req.HostID, ClusterID: req.ClusterID, ClusterName: req.ClusterName, CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), CAPEM: caPEM})
	}))
	defer srv.Close()
	trust := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	s := testStore(t)
	if err := Enroll(context.Background(), s, srv.URL, trust, "token", "", ""); err == nil {
		t.Fatal("lost response accepted")
	}
	if s.State.HostID != "" || s.State.PendingHostID != first.HostID || s.State.ClusterID != first.ClusterID || s.State.ClusterName != first.ClusterName {
		t.Fatalf("identity not persisted before the request, or treated as enrolled: %+v", s.State)
	}
	key := s.State.KeyPEM
	dir := s.dir
	s.Close()
	var err error
	s, err = OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = Enroll(context.Background(), s, srv.URL, trust, "token", "", ""); err != nil {
		t.Fatal(err)
	}
	if s.State.KeyPEM != key || s.State.HostID != first.HostID || s.State.PendingHostID != "" || s.State.ClusterID != first.ClusterID {
		t.Fatalf("identity changed: %+v", s.State)
	}
	if err = Enroll(context.Background(), s, srv.URL, trust, "token", "", ""); err == nil {
		t.Fatal("silent replacement accepted")
	}
	info, _ := os.Stat(filepath.Join(dir, "state.json"))
	if info.Mode().Perm() != 0600 {
		t.Fatal("private state permissions")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "\n  ") {
		t.Fatal("state.json was pretty-printed instead of compact JSON")
	}
}
func TestTrustAndDirectorySafety(t *testing.T) {
	s := testStore(t)
	if _, err := OpenStore(s.dir); err == nil {
		t.Fatal("concurrent state owner accepted")
	}
	if _, err := client(State{Controller: "http://localhost", TrustPEM: "invalid"}, false); err == nil {
		t.Fatal("plaintext accepted")
	}
	if _, err := client(State{Controller: "https://localhost", TrustPEM: "invalid"}, false); err == nil {
		t.Fatal("invalid trust accepted")
	}
	dir := filepath.Join(t.TempDir(), "public")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(dir); err == nil {
		t.Fatal("public state directory accepted")
	}
}
func TestJournalReplayAndFreshInventory(t *testing.T) {
	s := testStore(t)
	cmd := protocol.Command{OperationID: "op-1", Kind: "refresh-inventory"}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
		t.Fatal(err)
	}
	requested := s.State.Journal[cmd.OperationID].RequestedAt
	completeJournal(s, &protocol.Inventory{ObservedAt: requested.Add(-time.Second)}, time.Hour)
	if s.State.Journal[cmd.OperationID].Status != "pending" {
		t.Fatal("old inventory completed command")
	}
	completeJournal(s, &protocol.Inventory{ObservedAt: requested.Add(time.Second)}, time.Hour)
	if err := applyResponse(s, protocol.ReportResponse{AcknowledgedResults: []string{cmd.OperationID}, Commands: []protocol.Command{cmd}}); err != nil {
		t.Fatal(err)
	}
	e := s.State.Journal[cmd.OperationID]
	if e.Status != "succeeded" || !e.Acknowledged || !e.RequestedAt.Equal(requested) {
		t.Fatal("replayed completed command")
	}
	s.Close()
	reopened, err := OpenStore(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if e := reopened.State.Journal[cmd.OperationID]; e.Status != "succeeded" || !e.Acknowledged {
		t.Fatal("journal not durable")
	}
	if err := applyResponse(reopened, protocol.ReportResponse{Commands: []protocol.Command{{OperationID: "bad", Kind: "start-vm"}}}); err != nil {
		t.Fatal(err)
	}
	if reopened.State.Journal["bad"].Status != "failed" {
		t.Fatal("mutation command accepted")
	}
}

func TestRunStopsOnJournalPersistenceFailure(t *testing.T) {
	s := testStore(t)
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		path := filepath.Join(s.dir, "state.json")
		if err := os.Remove(path); err != nil {
			t.Error(err)
		}
		if err := os.Mkdir(path, 0700); err != nil {
			t.Error(err)
		}
		json.NewEncoder(w).Encode(protocol.ReportResponse{Commands: []protocol.Command{{OperationID: "refresh", Kind: "refresh-inventory"}}})
	}))
	defer srv.Close()
	keyDER, err := x509.MarshalPKCS8PrivateKey(srv.TLS.Certificates[0].PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	s.State.Controller = srv.URL
	s.State.TrustPEM = certPEM
	s.State.CertificatePEM = certPEM
	s.State.KeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	// Bound a broken run without cancelling normal startup before the server can
	// inject the persistence failure on a loaded race-enabled CI runner.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err = Run(ctx, s, RunConfig{Heartbeat: 100 * time.Millisecond, ProbeInterval: 100 * time.Millisecond, ProbeTimeout: 20 * time.Millisecond})
	var persistence persistenceError
	if !errors.As(err, &persistence) {
		t.Fatalf("want fatal persistence failure, got %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("reported %d times after persistence failure", got)
	}
}

func uuidForm(s string) bool {
	return regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(s)
}

// issuingController returns a fake Controller with its own CA. Like a real one it adopts the
// presented host identity and mints a cluster ("cluster-of-"+host) for a host presenting none; with
// mint set it issues that host ID regardless, like a Controller ignoring presented identity.
func issuingController(t *testing.T, mint string) (*httptest.Server, string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA " + mint}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	caDER, _ := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent/enroll" { // it answers enrollment only
			http.NotFound(w, r)
			return
		}
		var req protocol.EnrollRequest
		json.NewDecoder(r.Body).Decode(&req)
		block, _ := pem.Decode([]byte(req.CSRPEM))
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			t.Error(err)
			return
		}
		resp := protocol.EnrollResponse{HostID: cmp.Or(mint, req.HostID), ClusterID: req.ClusterID, ClusterName: req.ClusterName}
		if resp.ClusterID == "" {
			resp.ClusterID, resp.ClusterName = "cluster-of-"+resp.HostID, req.Hostname
		}
		cert := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: resp.HostID}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
		der, _ := x509.CreateCertificate(rand.Reader, cert, ca, csr.PublicKey, caKey)
		resp.CertificatePEM, resp.CAPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), caPEM
		json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	return srv, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
}

// A host connects to a replacement Controller in place: a fresh credential there, the same
// host and cluster identity (so the cluster comes back with its original ID and name), the same
// state directory (so its managed journal is reported), pending results for the old one dropped.
func TestEnrollWithReplacementController(t *testing.T) {
	first, firstTrust := issuingController(t, "")
	second, secondTrust := issuingController(t, "")
	s := testStore(t)
	if err := Enroll(context.Background(), s, first.URL, firstTrust, "token", "", ""); err != nil {
		t.Fatal(err)
	}
	oldKey, host, cluster, clusterName := s.State.KeyPEM, s.State.HostID, s.State.ClusterID, s.State.ClusterName
	hostname, _ := os.Hostname()
	if !uuidForm(host) || !uuidForm(cluster) || clusterName != defaultClusterName(hostname) {
		t.Fatalf("host did not generate its own identity: %+v", s.State)
	}
	s.State.Journal["op-old"] = JournalEntry{Status: "pending"}
	if err := Enroll(context.Background(), s, second.URL, secondTrust, "token", host, ""); err == nil {
		t.Fatal("replace-host accepted against a different Controller")
	}
	if err := Enroll(context.Background(), s, second.URL, secondTrust, "token", "", ""); err != nil {
		t.Fatal("switching Controller refused:", err)
	}
	if s.State.HostID != host || s.State.ClusterID != cluster || s.State.ClusterName != clusterName || s.State.Controller != second.URL || s.State.TrustPEM != secondTrust || s.State.KeyPEM == oldKey || len(s.State.Journal) != 0 {
		t.Fatalf("replacement did not keep identity with a fresh credential: %+v", s.State)
	}
	if err := Enroll(context.Background(), s, second.URL, secondTrust, "token", "", ""); err == nil {
		t.Fatal("duplicate enrollment with the same Controller accepted")
	}
}

// A replacement response can be lost after the new Controller has accepted the
// CSR.  The active Controller identity must stay usable on disk while the new
// CSR remains pending, so retrying the exact request neither creates a hybrid
// credential nor a second remote identity.
func TestReplacementEnrollmentLostResponseKeepsActiveCredentialAndRetries(t *testing.T) {
	first, firstTrust := issuingController(t, "")
	s := testStore(t)
	if err := Enroll(context.Background(), s, first.URL, firstTrust, "first-token", "", ""); err != nil {
		t.Fatal(err)
	}
	oldController, oldTrust := s.State.Controller, s.State.TrustPEM
	oldKey, oldCSR, oldCertificate := s.State.KeyPEM, s.State.CSRPEM, s.State.CertificatePEM

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(31), Subject: pkix.Name{CommonName: "replacement CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	calls := 0
	var firstRequest protocol.EnrollRequest
	second := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req protocol.EnrollRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		calls++
		if calls == 1 {
			firstRequest = req
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.Close()
			return
		}
		if req != firstRequest {
			t.Errorf("replacement retry changed request: %+v != %+v", req, firstRequest)
		}
		block, _ := pem.Decode([]byte(req.CSRPEM))
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			t.Error(err)
			return
		}
		cert := &x509.Certificate{SerialNumber: big.NewInt(32), Subject: pkix.Name{CommonName: req.HostID}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
		der, err := x509.CreateCertificate(rand.Reader, cert, ca, csr.PublicKey, caKey)
		if err != nil {
			t.Error(err)
			return
		}
		json.NewEncoder(w).Encode(protocol.EnrollResponse{HostID: req.HostID, ClusterID: req.ClusterID, ClusterName: req.ClusterName, CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), CAPEM: caPEM})
	}))
	defer second.Close()
	secondTrust := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: second.Certificate().Raw}))

	if err := Enroll(context.Background(), s, second.URL, secondTrust, "replacement-token", "", ""); err == nil {
		t.Fatal("lost replacement response accepted")
	}
	if s.State.Controller != oldController || s.State.TrustPEM != oldTrust || s.State.KeyPEM != oldKey || s.State.CSRPEM != oldCSR || s.State.CertificatePEM != oldCertificate || s.State.PendingKeyPEM == "" || s.State.PendingCSRPEM == "" {
		t.Fatal("replacement failure left a hybrid active credential")
	}
	dir := s.dir
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.State.Controller != oldController || s.State.TrustPEM != oldTrust || s.State.KeyPEM != oldKey || s.State.CertificatePEM != oldCertificate || s.State.PendingKeyPEM == "" {
		t.Fatal("replacement failure was not durable")
	}
	if err := Enroll(context.Background(), s, second.URL, secondTrust, "replacement-token", "", ""); err != nil {
		t.Fatalf("replacement retry failed: %v", err)
	}
	if calls != 2 || s.State.Controller != second.URL || s.State.TrustPEM != secondTrust || s.State.KeyPEM == oldKey || s.State.PendingKeyPEM != "" || s.State.PendingCSRPEM != "" {
		t.Fatal("replacement retry did not atomically accept pending credential")
	}
}

// A failed pre-publication save must not leave a generated replacement CSR in
// memory only. The next in-process attempt must first save that exact pending
// identity, so a lost response remains retryable after a restart.
func TestReplacementEnrollmentPrePublishFailureDoesNotLeakUnsavedPendingCSR(t *testing.T) {
	first, firstTrust := issuingController(t, "")
	s := testStore(t)
	if err := Enroll(context.Background(), s, first.URL, firstTrust, "first-token", "", ""); err != nil {
		t.Fatal(err)
	}
	oldController, oldTrust := s.State.Controller, s.State.TrustPEM
	calls := 0
	var request protocol.EnrollRequest
	second := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		conn.Close()
	}))
	defer second.Close()
	secondTrust := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: second.Certificate().Raw}))

	s.beforePublish = func() error { return errors.New("injected pre-publication failure") }
	if err := Enroll(context.Background(), s, second.URL, secondTrust, "replacement-token", "", ""); err == nil {
		t.Fatal("pre-publication failure accepted")
	}
	if calls != 0 || s.State.Controller != oldController || s.State.TrustPEM != oldTrust || s.State.PendingKeyPEM != "" || s.State.PendingCSRPEM != "" {
		t.Fatal("pre-publication failure leaked an unsaved replacement attempt")
	}

	s.beforePublish = nil
	if err := Enroll(context.Background(), s, second.URL, secondTrust, "replacement-token", "", ""); err == nil {
		t.Fatal("lost replacement response accepted")
	}
	if calls != 1 || request.CSRPEM == "" || request.CSRPEM != s.State.PendingCSRPEM || s.State.Controller != oldController || s.State.TrustPEM != oldTrust {
		t.Fatal("same-process retry did not persist the exact pending replacement identity")
	}
	pending := s.State.PendingCSRPEM
	dir := s.dir
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if reopened.State.PendingCSRPEM != pending || reopened.State.PendingKeyPEM == "" || reopened.State.Controller != oldController || reopened.State.TrustPEM != oldTrust {
		t.Fatal("restart did not preserve the exact retry identity")
	}
}

func TestReplacementAcceptPublishedSaveFailureKeepsPublishedStateForReconciliation(t *testing.T) {
	first, firstTrust := issuingController(t, "")
	s := testStore(t)
	if err := Enroll(context.Background(), s, first.URL, firstTrust, "first-token", "", ""); err != nil {
		t.Fatal(err)
	}
	oldController, oldTrust, oldKey, oldCertificate := s.State.Controller, s.State.TrustPEM, s.State.KeyPEM, s.State.CertificatePEM
	key, csr, err := newKey()
	if err != nil {
		t.Fatal(err)
	}
	s.State.PendingKeyPEM, s.State.PendingCSRPEM = key, csr
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(41), Subject: pkix.Name{CommonName: "replacement CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(csr))
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: s.State.HostID}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, certificate, ca, request.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	response := protocol.EnrollResponse{HostID: s.State.HostID, ClusterID: s.State.ClusterID, ClusterName: s.State.ClusterName, CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), CAPEM: caPEM}
	s.afterPublish = func() error { return errors.New("injected directory sync failure") }
	err = acceptIdentity(s, response, key, csr, "https://replacement.example", caPEM, "", true)
	if err == nil {
		t.Fatal("replacement acceptance hid a final state save failure")
	}
	if !stateWasPublished(err) {
		t.Fatal("post-rename failure was not classified as published")
	}
	if s.State.Controller == oldController || s.State.TrustPEM == oldTrust || s.State.KeyPEM == oldKey || s.State.CertificatePEM == oldCertificate || s.State.PendingKeyPEM != "" || s.State.PendingCSRPEM != "" {
		t.Fatal("post-rename failure did not retain the published replacement state")
	}
	dir := s.dir
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if reopened.State.Controller != s.State.Controller || reopened.State.TrustPEM != s.State.TrustPEM || reopened.State.KeyPEM != s.State.KeyPEM || reopened.State.CertificatePEM != s.State.CertificatePEM || reopened.State.PendingKeyPEM != "" || reopened.State.PendingCSRPEM != "" {
		t.Fatal("post-rename failure left memory and durable state inconsistent")
	}
}

func TestReplacementMalformedResponseDoesNotMutateJournalOrProtocolState(t *testing.T) {
	first, firstTrust := issuingController(t, "")
	s := testStore(t)
	if err := Enroll(context.Background(), s, first.URL, firstTrust, "first-token", "", ""); err != nil {
		t.Fatal(err)
	}
	s.State.Journal["managed"] = JournalEntry{Command: &protocol.Command{Kind: "refresh-inventory"}, Status: "succeeded", Acknowledged: false}
	s.State.Journal["local"] = JournalEntry{Status: "pending"}
	key, csr, err := newKey()
	if err != nil {
		t.Fatal(err)
	}
	err = acceptIdentity(s, protocol.EnrollResponse{HostID: s.State.HostID, ClusterID: s.State.ClusterID, ClusterName: s.State.ClusterName, CertificatePEM: "malformed"}, key, csr, "https://replacement.example", "replacement trust", "", true)
	if err == nil {
		t.Fatal("malformed replacement response accepted")
	}
	if len(s.State.Journal) != 2 || s.State.Journal["managed"].Acknowledged || s.State.Journal["local"].Status != "pending" {
		t.Fatal("malformed replacement response mutated the active journal")
	}
}

// A host that already holds a host ID keeps it when it enrolls and adopts the cluster identity
// the Controller reports; a Controller that answers with a different host identity is
// refused and leaves the host unenrolled there.
func TestEnrollKeepsHostIDAdoptsClusterAndChangedIdentityRefused(t *testing.T) {
	srv, trust := issuingController(t, "")
	s := testStore(t)
	s.State.HostID = "existing-host"
	s.State.Controller, s.State.TrustPEM = "https://old.example", "old trust"
	if err := Enroll(context.Background(), s, srv.URL, trust, "token", "", ""); err != nil {
		t.Fatal(err)
	}
	hostname, _ := os.Hostname()
	if s.State.HostID != "existing-host" || s.State.ClusterID != "cluster-of-existing-host" || s.State.ClusterName != hostname {
		t.Fatalf("host did not keep its ID and adopt the reported cluster: %+v", s.State)
	}
	other, otherTrust := issuingController(t, "someone-else")
	fresh := testStore(t)
	if err := Enroll(context.Background(), fresh, other.URL, otherTrust, "token", "", ""); err == nil || fresh.State.HostID != "" || fresh.State.CertificatePEM != "" || fresh.State.PendingHostID == "" {
		t.Fatalf("Controller changing the host identity was accepted: %v %+v", err, fresh.State)
	}
	if err := Enroll(context.Background(), s, other.URL, otherTrust, "token", "", ""); err == nil || s.State.HostID != "existing-host" || s.State.CertificatePEM == "" {
		t.Fatalf("enrolled host accepted a changed identity: %v %+v", err, s.State)
	}
}

// Run's workers read the identity fields while the loop renews the credential; -race holds this.
func TestAssignChangedLeavesUnchangedFieldsAlone(t *testing.T) {
	live := State{HostID: "host-a", ClusterID: "cluster-1", Journal: map[string]JournalEntry{"op": {}}, KeyPEM: "old"}
	journal := reflect.ValueOf(live.Journal).Pointer()
	next := copyState(live)
	next.KeyPEM = "new"
	readers := make(chan string, 1)
	go func() { readers <- live.HostID + live.ClusterID }()
	assignChanged(&live, next)
	if got := <-readers; got != "host-acluster-1" || live.KeyPEM != "new" || reflect.ValueOf(live.Journal).Pointer() != journal {
		t.Fatalf("read %q, state %+v", got, live)
	}
}

func TestRenewCertificateIfDueRetriesWithTheSameKey(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(365 * 24 * time.Hour)}
	caDER, _ := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	serial := int64(1)
	issue := func(public any, lifetime time.Duration) string {
		serial++
		cert := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "host"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(lifetime), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
		der, err := x509.CreateCertificate(rand.Reader, cert, ca, public, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	csrKey := func(csrPEM string) any {
		block, _ := pem.Decode([]byte(csrPEM))
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return csr.PublicKey
	}
	var requests []protocol.RotateRequest
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req protocol.RotateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		requests = append(requests, req)
		if len(requests) == 1 { // the reply is lost after the Controller issued it
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
			return
		}
		json.NewEncoder(w).Encode(protocol.EnrollResponse{HostID: "host", CertificatePEM: issue(csrKey(req.CSRPEM), 90*24*time.Hour), CAPEM: caPEM})
	}))
	defer srv.Close()
	s := testStore(t)
	key, csrPEM, err := newKey()
	if err != nil {
		t.Fatal(err)
	}
	s.State.HostID, s.State.KeyPEM, s.State.CSRPEM = "host", key, csrPEM
	s.State.Controller = srv.URL
	s.State.TrustPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))

	s.State.CertificatePEM = issue(csrKey(csrPEM), 60*24*time.Hour)
	if err = renewCertificateIfDue(context.Background(), s, now); err != nil || len(requests) != 0 {
		t.Fatalf("renewed a certificate outside the window: %v, %d requests", err, len(requests))
	}

	s.State.CertificatePEM = issue(csrKey(csrPEM), 20*24*time.Hour)
	if err = saveControllerHandover(s, controllerHandoverFile{Pending: &protocol.ControllerHandoverDelivery{}}); err != nil {
		t.Fatal(err)
	}
	if err = renewCertificateIfDue(context.Background(), s, now); err != nil || len(requests) != 0 || s.State.PendingKeyPEM != "" {
		t.Fatalf("renewal took the pending key from a handover: %v, %d requests", err, len(requests))
	}
	if err = os.Remove(controllerHandoverPath(s)); err != nil {
		t.Fatal(err)
	}

	old := s.State.CertificatePEM
	if err = renewCertificateIfDue(context.Background(), s, now); err == nil || s.State.CertificatePEM != old || s.State.PendingKeyPEM == "" {
		t.Fatalf("lost reply: %v, certificate changed %v, pending kept %v", err, s.State.CertificatePEM != old, s.State.PendingKeyPEM != "")
	}
	pending := s.State.PendingKeyPEM
	if err = renewCertificateIfDue(context.Background(), s, now); err != nil {
		t.Fatal(err)
	}
	if len(requests) != 2 || requests[0] != requests[1] {
		t.Fatalf("retry changed the request: %+v", requests)
	}
	if s.State.CertificatePEM == old || s.State.KeyPEM != pending || s.State.PendingKeyPEM != "" || s.State.PendingCSRPEM != "" {
		t.Fatalf("renewal not adopted: pending %q", s.State.PendingKeyPEM)
	}
	if _, err = client(s.State, true); err != nil {
		t.Fatalf("renewed identity cannot build a client: %v", err)
	}
	if err = renewCertificateIfDue(context.Background(), s, now); err != nil || len(requests) != 2 {
		t.Fatalf("a fresh certificate was renewed again: %v, %d requests", err, len(requests))
	}
}
