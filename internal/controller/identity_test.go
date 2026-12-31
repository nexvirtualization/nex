// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"bufio"
	"cmp"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestStandaloneReturnClosesAttachedConsole(t *testing.T) {
	l := newTransferLab(t)
	l.send(&l.member, nil)
	var ticket struct{ Ticket, Websocket string }
	read(t, l.a.call(http.MethodPost, "/api/v1/hosts/"+l.member.id+"/console", map[string]any{}, nil, http.StatusCreated), &ticket)
	finished := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/hosts/{id}/console/{ticket}", l.a.c.admin(func(w http.ResponseWriter, r *http.Request, user, csrf string) {
		defer close(finished)
		l.a.c.browserConsole(w, r, user, csrf)
	}))
	mux.HandleFunc("POST /tunnel/{token}", func(w http.ResponseWriter, r *http.Request) { l.a.c.agentConsole(w, r, l.member.id) })
	server := httptest.NewServer(mux)
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")
	dial := func(request string) (net.Conn, *bufio.Reader) {
		t.Helper()
		connection, err := net.DialTimeout("tcp", host, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { connection.Close() })
		connection.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err = io.WriteString(connection, request); err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(connection)
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("console upgrade: %d", response.StatusCode)
		}
		return connection, reader
	}
	// The browser claims the terminal before the host is asked to open it.
	type attached struct {
		conn   net.Conn
		reader *bufio.Reader
	}
	browserReady := make(chan attached, 1)
	go func() {
		conn, reader := dial("GET " + ticket.Websocket + " HTTP/1.1\r\nHost: " + host + "\r\nOrigin: https://" + host + "\r\nCookie: " + l.a.cookie.Name + "=" + l.a.cookie.Value + "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
		browserReady <- attached{conn, reader}
	}()
	var response protocol.ReportResponse
	for deadline := time.Now().Add(5 * time.Second); len(response.Consoles) == 0 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		response = l.send(&l.member, nil)
	}
	if len(response.Consoles) != 1 || response.Consoles[0].Token != ticket.Ticket {
		t.Fatalf("console credential was not delivered: %+v", response)
	}
	tunnel, tunnelReader := dial("POST /tunnel/" + ticket.Ticket + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: Upgrade\r\nUpgrade: nex-console\r\nContent-Length: 0\r\n\r\n")
	var ready attached
	select {
	case ready = <-browserReady:
	case <-time.After(10 * time.Second):
		t.Fatal("browser terminal did not attach")
	}
	browser, browserReader := ready.conn, ready.reader
	if _, err := tunnel.Write([]byte("live")); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 6)
	if _, err := io.ReadFull(browserReader, frame); err != nil || string(frame) != "\x82\x04live" {
		t.Fatalf("attached host-to-browser stream: %x, %v", frame, err)
	}
	if _, err := browser.Write([]byte{0x82, 0x84, 1, 2, 3, 4, 'l' ^ 1, 'i' ^ 2, 'v' ^ 3, 'e' ^ 4}); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 4)
	if _, err := io.ReadFull(tunnelReader, payload); err != nil || string(payload) != "live" {
		t.Fatalf("attached browser-to-host stream: %q, %v", payload, err)
	}
	l.a.c.consoles.mu.Lock()
	session := l.a.c.consoles.sessions[ticket.Ticket]
	pending := &consoleSession{hostID: l.member.id, done: make(chan struct{}), agent: make(chan net.Conn, 1)}
	l.a.c.consoles.sessions["pending-console"] = pending
	l.a.c.consoles.mu.Unlock()
	if session == nil || session.tunnel == nil {
		t.Fatal("attached stream is not retained for revocation")
	}
	l.master.inv.Managed.Membership = evidenceEjection(l, 3, l.master.id)
	l.send(&l.master, nil)
	l.member.inv.Managed.Membership = selfMembership(l.member.id, "evidence-attached-return")
	l.send(&l.member, nil)
	for name, retired := range map[string]*consoleSession{"attached": session, "pending": pending} {
		select {
		case <-retired.done:
		default:
			t.Errorf("%s console retirement did not signal waiters", name)
		}
	}
	l.a.c.consoles.mu.Lock()
	retained := l.a.c.consoles.sessions[ticket.Ticket] != nil || l.a.c.consoles.sessions["pending-console"] != nil
	l.a.c.consoles.mu.Unlock()
	if retained {
		t.Error("retirement retained console credentials")
	}
	if _, err := tunnelReader.ReadByte(); err != io.EOF {
		t.Fatalf("retired attached tunnel did not close: %v", err)
	}
	if _, err := io.ReadFull(browserReader, frame[:4]); err != nil || string(frame[:4]) != "\x88\x02\x03\xe8" {
		t.Fatalf("retired browser did not receive a normal close: %x, %v", frame[:4], err)
	}
	if _, err := browserReader.ReadByte(); err != io.EOF {
		t.Fatalf("retired browser stream did not close: %v", err)
	}
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("retired console pipe did not finish")
	}
	l.a.c.revokeAccountConsoles("root")
}

func TestReportAcceptsCurrentCoreCapabilityCount(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	capabilities := make([]string, 36)
	for i := range capabilities {
		capabilities[i] = "capability-" + strconv.Itoa(i)
	}
	a.call("POST", "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: capabilities}, cert, 200)
	var stored string
	if err := a.c.db.QueryRow("SELECT capabilities FROM host_capabilities WHERE host_id=?", host.HostID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	var reported []string
	if err := json.Unmarshal([]byte(stored), &reported); err != nil || !slices.Equal(reported, capabilities) {
		t.Fatalf("stored capabilities = %v, error = %v", reported, err)
	}
	for i := len(capabilities); i < protocol.MaxReportCapabilities; i++ {
		capabilities = append(capabilities, "capability-"+strconv.Itoa(i))
	}
	a.call("POST", "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version, Sequence: 2, Capabilities: capabilities}, cert, 200)
	capabilities = append(capabilities, "one-too-many")
	if w := a.call("POST", "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version, Sequence: 3, Capabilities: capabilities}, cert, 400); !strings.Contains(w.Body.String(), "too many capabilities") {
		t.Fatalf("over the limit: %s", w.Body.String())
	}
}

func TestRevocationBetweenMiddlewareAndTransaction(t *testing.T) {
	a := newClient(t)
	cluster := a.site()
	original := a.enroll(a.token(cluster, ""), csr(t))
	old := certificate(t, original.CertificatePEM)
	a.call("POST", "/api/v1/hosts/"+original.HostID+"/revoke", nil, nil, 200)
	replacement := a.enroll(a.token(cluster, original.HostID), csr(t))
	for _, kind := range []string{"report", "rotate"} {
		var body any = protocol.ReportRequest{Version: protocol.Version, Sequence: 200, Inventory: &protocol.Inventory{Hostname: "stale-old-host", CPUCount: 99}}
		if kind == "rotate" {
			body = protocol.RotateRequest{Version: protocol.Version, CSRPEM: csr(t)}
		}
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", "https://nex.test/api/v1/agent/"+kind, strings.NewReader(string(raw)))
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{old}}
		w := httptest.NewRecorder()
		if kind == "report" {
			a.c.report(w, r, original.HostID)
		} else {
			a.c.rotate(w, r, original.HostID)
		}
		if w.Code != 401 {
			t.Fatalf("already-authorized stale %s accepted: %d %s", kind, w.Code, w.Body.String())
		}
	}
	var count int
	if err := a.c.db.QueryRow("SELECT count(*) FROM certificates WHERE host_id=?", original.HostID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("stale rotation created credential: %d %v", count, err)
	}
	if a.hosts()[0].Inventory != nil {
		t.Fatal("stale report mutated replacement inventory")
	}
	a.report(certificate(t, replacement.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1})
}

func (a *testClient) enrollWith(req protocol.EnrollRequest, want int) protocol.EnrollResponse {
	a.t.Helper()
	req.Version, req.Hostname = protocol.Version, cmp.Or(req.Hostname, "core")
	var v protocol.EnrollResponse
	read(a.t, a.call("POST", "/api/v1/agent/enroll", req, nil, want), &v)
	return v
}
func (a *testClient) clusters() []protocol.Cluster {
	a.t.Helper()
	var v []protocol.Cluster
	read(a.t, a.call("GET", "/api/v1/clusters", nil, nil, 200), &v)
	return v
}

// Identity is host-owned: the Controller adopts the host and cluster identity a host presents,
// a replacement Controller adopts the same one, a host that presents none is refused, and a
// token holder cannot claim an identity already on record.
func TestHostOwnedIdentity(t *testing.T) {
	const hostID, clusterID = "6f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c", "0a9b8c7d-6e5f-4a3b-9c2d-1e0f9a8b7c6d"
	a := newClient(t)
	site := a.site()
	key := csr(t)
	present := protocol.EnrollRequest{Token: a.token(site, ""), CSRPEM: key, HostID: hostID, ClusterID: clusterID, ClusterName: "Rack 1"}
	r := a.enrollWith(present, 200)
	if r.HostID != hostID || r.ClusterID != clusterID || r.ClusterName != "Rack 1" || certificate(t, r.CertificatePEM).Subject.CommonName != hostID {
		t.Fatalf("presented identity not adopted: %+v", r)
	}
	if h := a.hosts(); len(h) != 1 || h[0].ID != hostID || h[0].ClusterID != clusterID {
		t.Fatalf("host record: %+v", h)
	}
	if p := a.clusters(); len(p) != 1 || p[0].ID != clusterID || p[0].Name != "Rack 1" || p[0].MasterHostID != hostID {
		t.Fatalf("cluster record: %+v", p)
	}
	a.report(certificate(t, r.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1})

	// A retry with the same key but a new token (lost response) replays the recorded credential.
	again := a.enrollWith(protocol.EnrollRequest{Token: a.token(site, ""), CSRPEM: key, HostID: hostID, ClusterID: clusterID, ClusterName: "Rack 1"}, 200)
	if again.CertificatePEM != r.CertificatePEM || again.ClusterID != clusterID || len(a.hosts()) != 1 || len(a.clusters()) != 1 {
		t.Fatalf("same-key retry did not replay: %+v", again)
	}
	a.enrollWith(protocol.EnrollRequest{Token: a.token(site, ""), CSRPEM: key, HostID: "1f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c", ClusterID: clusterID}, 409)
	// A token from another site never replays a credential held under this one: the same key
	// presenting the active host is refused like any other claim on it.
	a.enrollWith(protocol.EnrollRequest{Token: a.token(a.site(), ""), CSRPEM: key, HostID: hostID, ClusterID: clusterID, ClusterName: "Rack 1"}, 409)

	// Another key claiming the active host, or its cluster as a different master, is refused.
	a.enrollWith(protocol.EnrollRequest{Token: a.token(site, ""), CSRPEM: csr(t), HostID: hostID, ClusterID: clusterID}, 409)
	a.enrollWith(protocol.EnrollRequest{Token: a.token(site, ""), CSRPEM: csr(t), HostID: "2f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c", ClusterID: clusterID}, 409)
	for _, bad := range []protocol.EnrollRequest{{HostID: "not-a-uuid"}, {ClusterID: "6F1C2A3E-9B7D-4C5E-8A1B-0D2E3F4A5B6C"}, {ClusterID: clusterID + "; drop"}, {ClusterName: "bad\nname"}} {
		bad.Token, bad.CSRPEM = a.token(site, ""), csr(t)
		a.enrollWith(bad, 400)
	}
	if len(a.hosts()) != 1 || len(a.clusters()) != 1 {
		t.Fatal("refused enrollments left records")
	}

	// A host must present its identity; the Controller never mints one.
	a.enrollWith(protocol.EnrollRequest{Token: a.token(site, ""), CSRPEM: csr(t), Hostname: "unnamed"}, 400)
	a.enrollWith(protocol.EnrollRequest{Token: a.token(site, ""), CSRPEM: csr(t), Hostname: "unnamed", HostID: "4f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c"}, 400)
	// A host enrolled by an earlier Controller keeps and re-presents its 64-hex identity.
	legacyHost, legacyCluster := strings.Repeat("a", 64), strings.Repeat("b", 64)
	legacy := a.enrollWith(protocol.EnrollRequest{Token: a.token(site, ""), CSRPEM: csr(t), Hostname: "unnamed", HostID: legacyHost, ClusterID: legacyCluster}, 200)
	if legacy.HostID != legacyHost || legacy.ClusterID != legacyCluster || legacy.ClusterName != "unnamed" {
		t.Fatalf("held identity not adopted: %+v", legacy)
	}

	// Replacing a revoked host must present that host and its cluster, nothing else.
	a.call("POST", "/api/v1/hosts/"+hostID+"/revoke", nil, nil, 200)
	a.enrollWith(protocol.EnrollRequest{Token: a.token(site, hostID), CSRPEM: csr(t), HostID: hostID, ClusterID: "3f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c"}, 409)
	a.enrollWith(protocol.EnrollRequest{Token: a.token(site, hostID), CSRPEM: csr(t), HostID: "3f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c"}, 409)
	replaced := a.enrollWith(protocol.EnrollRequest{Token: a.token(site, hostID), CSRPEM: csr(t), HostID: hostID, ClusterID: clusterID, ClusterName: "Rack 1"}, 200)
	if replaced.HostID != hostID || replaced.ClusterID != clusterID || replaced.ClusterName != "Rack 1" {
		t.Fatalf("replacement changed identity: %+v", replaced)
	}

	// A brand-new Controller adopts the same identity from the host's enrollment request.
	b := newClient(t)
	present.Token = b.token(b.site(), "")
	if r2 := b.enrollWith(present, 200); r2.HostID != hostID || r2.ClusterID != clusterID || r2.ClusterName != "Rack 1" {
		t.Fatalf("replacement Controller did not adopt identity: %+v", r2)
	}
	if p := b.clusters(); len(p) != 1 || p[0].ID != clusterID || p[0].Name != "Rack 1" || p[0].MasterHostID != hostID {
		t.Fatalf("replacement Controller cluster: %+v", p)
	}
}

func TestReplacementControllerAcknowledgesFormerResultsAndAdoptsZFS(t *testing.T) {
	const hostID = "51b68e3d-c902-4d14-bf31-b66d54bae65b"
	const clusterID = "9bb3babd-f22e-4932-b991-f4a8eed9178f"
	a := newClient(t)
	site := a.site()
	host := a.enrollWith(protocol.EnrollRequest{Token: a.token(site, ""), CSRPEM: csr(t), HostID: hostID, ClusterID: clusterID, ClusterName: "Recovered cluster"}, 200)
	cert := certificate(t, host.CertificatePEM)
	membership := protocol.ClusterMembership{ClusterID: clusterID, MasterHostID: hostID, Generation: 1, Members: []protocol.ClusterMember{{HostID: hostID, Hostname: hostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}}}
	storage := protocol.StorageRegistration{ID: "zfs-recovered", ClusterID: clusterID, HostID: hostID, Name: "Recovered ZFS", Path: "/var/lib/nex/storage/zfs-recovered", Kind: protocol.StorageKindZFS, Source: protocol.StorageSource{ZFS: &protocol.ZFSStorageSource{Pool: "nex-recovered", Dataset: "vms", MountPath: "/var/lib/nex/storage/zfs-recovered"}}, ZFSProvisioned: true, ZFSScope: "cluster", Capabilities: protocol.StorageCapabilities{VMDisk: true}, ZFSHostAccess: []protocol.ZFSHostAccess{{HostID: hostID, Path: "/var/lib/nex/storage/zfs-recovered", Readable: true, Writable: true, ObservedAt: time.Now().UTC()}}}
	response := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Results: []protocol.Result{{OperationID: "former-zfs-operation", Status: "succeeded"}}, Inventory: &protocol.Inventory{
		Managed: &protocol.ManagedState{Membership: &membership, Storage: []protocol.StorageRegistration{storage}, ZFSProvisions: []protocol.ZFSProvisionHostResult{{RepositoryID: storage.ID, ClusterID: clusterID, Name: storage.Name, Scope: "cluster", HostID: hostID, Status: "succeeded"}}},
		Checks:  []protocol.Check{{Name: "managed-journal", Status: "healthy", ObservedAt: time.Now().UTC()}},
	}})
	if len(response.AcknowledgedResults) != 1 || response.AcknowledgedResults[0] != "former-zfs-operation" {
		t.Fatalf("former Controller result was not safely acknowledged: %#v", response)
	}
	var repositories []protocol.StorageRegistration
	read(t, a.call(http.MethodGet, "/api/v1/storage", nil, nil, http.StatusOK), &repositories)
	if len(repositories) != 1 || repositories[0].ID != storage.ID || !repositories[0].ZFSProvisioned {
		t.Fatalf("fresh Controller did not adopt Core ZFS projection: %#v", repositories)
	}
	other := a.enroll(a.token(site, ""), csr(t))
	if _, err := a.c.db.Exec("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?)", "other-host-operation", other.HostID, "storage-register", "other-request", "succeeded", "", stamp(), stamp(), "system"); err != nil {
		t.Fatal(err)
	}
	a.call(http.MethodPost, "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version, Sequence: 2, Results: []protocol.Result{{OperationID: "other-host-operation", Status: "succeeded"}}}, cert, http.StatusBadRequest)
}

func TestFreshControllerAdoptsOnlyCoreReportedClusterMembers(t *testing.T) {
	const masterID = "6f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c"
	const clusterID = "0a9b8c7d-6e5f-4a3b-9c2d-1e0f9a8b7c6d"
	const memberID = "1f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c"
	a := newClient(t)
	site := a.site()
	master := a.enrollWith(protocol.EnrollRequest{Token: a.token(site, ""), CSRPEM: csr(t), HostID: masterID, ClusterID: clusterID, ClusterName: "Core cluster"}, http.StatusOK)
	cert := certificate(t, master.CertificatePEM)
	membership := protocol.ClusterMembership{ClusterID: clusterID, MasterHostID: masterID, Generation: 1, Members: []protocol.ClusterMember{
		{HostID: masterID, Hostname: masterID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
		{HostID: memberID, Hostname: memberID, CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"},
	}}
	a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership}}})
	// A proven member may still hold the name from before the master renamed its cluster.
	member := a.enrollWith(protocol.EnrollRequest{Token: a.token(site, ""), CSRPEM: csr(t), HostID: memberID, ClusterID: clusterID, ClusterName: "Former cluster name"}, http.StatusOK)
	if member.ClusterID != clusterID || member.HostID != memberID || member.ClusterName != "Core cluster" || len(a.clusters()) != 1 {
		t.Fatalf("Core-reported member was not adopted: %+v", member)
	}
	// A caller cannot add itself merely by knowing a cluster ID, including after another
	// member enrolled; only the master Core's record is admission authority.
	a.enrollWith(protocol.EnrollRequest{Token: a.token(site, ""), CSRPEM: csr(t), HostID: "2f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c", ClusterID: clusterID, ClusterName: "Core cluster"}, http.StatusConflict)
}

func TestCoreReportedJoinMovesExistingPeerIntoMasterCluster(t *testing.T) {
	a := newClient(t)
	site := a.site()
	master := a.enroll(a.token(site, ""), csr(t))
	member := a.enroll(a.token(site, ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	if cluster == a.clusterOf(member.HostID) {
		t.Fatal("test peers unexpectedly share an initial cluster")
	}
	memberCert := certificate(t, member.CertificatePEM)
	// This is the former standalone host's actual Core projection. It must remain
	// under that cluster until a later joined-host report confirms the same resource.
	a.report(memberCert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Managed: hostDefaults(member.HostID)}})
	former := a.clusterOf(member.HostID)
	const unrelated = "retained-empty-cluster"
	if _, err := a.c.db.Exec("INSERT INTO clusters(id,site_id,name,master_host_id) VALUES(?,?,?,?)", unrelated, site, "Other", "other-master"); err != nil {
		t.Fatal(err)
	}
	var before string
	if err := a.c.db.QueryRow("SELECT command FROM managed_resources WHERE id='host-iso'").Scan(&before); err != nil {
		t.Fatal(err)
	}
	membership := protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 1, Members: []protocol.ClusterMember{
		{HostID: master.HostID, Hostname: master.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
		{HostID: member.HostID, Hostname: member.HostID, CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"},
	}}
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership}}})
	// Membership changes the host projection, but an absent resource report must not
	// manufacture a destination assignment or rewrite the original command.
	a.report(memberCert, protocol.ReportRequest{Version: protocol.Version, Sequence: 2, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership}}})
	var heldCluster, heldCommand string
	if err := a.c.db.QueryRow("SELECT cluster_id,command FROM managed_resources WHERE id='host-iso'").Scan(&heldCluster, &heldCommand); err != nil || heldCluster != former || heldCommand != before {
		t.Fatalf("unreported resource was rehomed: cluster=%q err=%v", heldCluster, err)
	}
	// A full Core report re-adopts the resource under the joined cluster, allowing only
	// then the empty former auto-cluster to disappear.
	joined := hostDefaults(member.HostID)
	joined.Membership = &membership
	a.report(memberCert, protocol.ReportRequest{Version: protocol.Version, Sequence: 3, Inventory: &protocol.Inventory{Managed: joined}})
	for _, host := range a.hosts() {
		if host.ID == member.HostID && host.ClusterID != cluster {
			t.Fatalf("member stayed in obsolete Controller cluster: %+v", host)
		}
	}
	if clusters := a.clusters(); len(clusters) != 2 || !slices.ContainsFunc(clusters, func(p protocol.Cluster) bool { return p.ID == cluster }) || !slices.ContainsFunc(clusters, func(p protocol.Cluster) bool { return p.ID == unrelated }) || slices.ContainsFunc(clusters, func(p protocol.Cluster) bool { return p.ID == former }) {
		t.Fatalf("cleanup removed the wrong cluster or retained its source: %+v", clusters)
	}
	var got []protocol.StorageRegistration
	read(t, a.call("GET", "/api/v1/storage", nil, nil, http.StatusOK), &got)
	if len(got) != 1 || got[0].ClusterID != cluster || got[0].HostID != member.HostID {
		t.Fatalf("actual Core resource was not adopted: %+v", got)
	}
}

func TestCoreReportedJoinRemovesClusterWithOnlyStorageHistory(t *testing.T) {
	l := newManagedLab(t)
	a, former := l.a, l.cluster
	body, failed := refusedNFS(l, "before-join-refusal", "Refused repository", "/refused")
	// A request whose operation succeeded but which Core's report never matched is history too.
	_, unmatched := refusedNFS(l, "before-join-unmatched", "Unmatched repository", "/unmatched")
	if _, err := a.c.db.Exec("UPDATE operations SET status='succeeded',error='' WHERE id=?", unmatched.OperationID); err != nil {
		t.Fatal(err)
	}
	var beforePayload, beforeCommand string
	if err := a.c.db.QueryRow("SELECT payload,command FROM managed_resources WHERE operation_id=?", failed.OperationID).Scan(&beforePayload, &beforeCommand); err != nil {
		t.Fatal(err)
	}
	repository := protocol.StorageRegistration{ID: "detached-before-join", ClusterID: former, HostID: l.host.HostID, Name: "Detached repository", Kind: protocol.StorageKindNFS, Generation: 1,
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/detached"}}}
	reportCurrent(l, func(managed *protocol.ManagedState) { managed.Storage = append(managed.Storage, repository) })
	detachBody := storageLifecycleAPIRequest{RequestID: "before-join-detach", ClusterID: former, HostID: l.host.HostID, ExpectedGeneration: 1}
	var detach struct {
		Operation protocol.Operation `json:"operation"`
	}
	read(t, a.call(http.MethodPost, "/api/v1/storage/"+repository.ID+"/detach", detachBody, nil, http.StatusAccepted), &detach)
	if commands := reportCurrent(l, nil).Commands; len(commands) != 1 || commands[0].OperationID != detach.Operation.ID {
		t.Fatalf("detach was not delivered to Core: %+v", commands)
	}
	reportCurrent(l, func(managed *protocol.ManagedState) {
		managed.Storage = append(managed.Storage, protocol.StorageRegistration{ID: repository.ID, Tombstone: true})
	}, protocol.Result{OperationID: detach.Operation.ID, Status: "succeeded"})
	var detachPayload, detachCommand string
	if err := a.c.db.QueryRow("SELECT payload,command FROM managed_resources WHERE operation_id=?", detach.Operation.ID).Scan(&detachPayload, &detachCommand); err != nil {
		t.Fatal(err)
	}
	var site string
	if err := a.c.db.QueryRow("SELECT site_id FROM clusters WHERE id=?", former).Scan(&site); err != nil {
		t.Fatal(err)
	}
	master := a.enroll(a.token(site, ""), csr(t))
	retired := a.enroll(a.token(site, ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	retiredCluster := a.clusterOf(retired.HostID)
	const unrelated = "retained-unrelated-cluster"
	if _, err := a.c.db.Exec("INSERT INTO clusters(id,site_id,name,master_host_id) VALUES(?,?,?,?)", unrelated, site, "Other", "other-master"); err != nil {
		t.Fatal(err)
	}
	membership := protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 2, Members: []protocol.ClusterMember{
		{HostID: master.HostID, Hostname: "master", CertificateSHA256: strings.Repeat("a", 64), Generation: 2, Status: "ready"},
		{HostID: l.host.HostID, Hostname: "member", CertificateSHA256: strings.Repeat("b", 64), Generation: 2, Status: "ready"},
	}}
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: l.caps, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership}}})
	l.seq++
	a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership}}})
	if got := a.clusterOf(l.host.HostID); got != cluster {
		t.Fatalf("membership-only report did not adopt the member: %q", got)
	}
	if !slices.ContainsFunc(a.clusters(), func(p protocol.Cluster) bool { return p.ID == former }) {
		t.Fatal("join deleted the former cluster before Core re-reported its resources")
	}
	for range 2 {
		reportCurrent(l, func(managed *protocol.ManagedState) { managed.Membership = &membership })
		if got := a.clusterOf(l.host.HostID); got != cluster {
			t.Fatalf("Core-reported member was not adopted: %q", got)
		}
		clusters := a.clusters()
		if slices.ContainsFunc(clusters, func(p protocol.Cluster) bool { return p.ID == former }) {
			t.Fatalf("storage operation history retained the superseded singleton cluster: %+v", clusters)
		}
		for _, id := range []string{cluster, retiredCluster, unrelated} {
			if !slices.ContainsFunc(clusters, func(p protocol.Cluster) bool { return p.ID == id }) {
				t.Fatalf("join removed an unrelated cluster %q: %+v", id, clusters)
			}
		}
		for _, p := range clusters {
			if p.ID == cluster && p.MasterHostID != master.HostID {
				t.Fatalf("join changed the Core-reported master: %+v", p)
			}
		}
		if got := a.clusterOf(retired.HostID); got != retiredCluster {
			t.Fatalf("join moved the retired host identity: %q", got)
		}
		var payload, command string
		if err := a.c.db.QueryRow("SELECT payload,command FROM managed_resources WHERE operation_id=?", failed.OperationID).Scan(&payload, &command); err != nil || payload != beforePayload || command != beforeCommand {
			t.Fatalf("join lost or rewrote failed request history: payload=%q command=%q err=%v", payload, command, err)
		}
		var replay protocol.StorageRegistration
		read(t, a.call(http.MethodPost, "/api/v1/storage", body, nil, http.StatusOK), &replay)
		if replay.OperationID != failed.OperationID || replay.Status != "failed" {
			t.Fatalf("failed request no longer replays after join: %+v", replay)
		}
		if err := a.c.db.QueryRow("SELECT payload,command FROM managed_resources WHERE operation_id=?", detach.Operation.ID).Scan(&payload, &command); err != nil || payload != detachPayload || command != detachCommand {
			t.Fatalf("join lost or rewrote completed detach history: payload=%q command=%q err=%v", payload, command, err)
		}
		var detachReplay struct {
			Operation protocol.Operation `json:"operation"`
		}
		read(t, a.call(http.MethodPost, "/api/v1/storage/"+repository.ID+"/detach", detachBody, nil, http.StatusOK), &detachReplay)
		if detachReplay.Operation.ID != detach.Operation.ID || detachReplay.Operation.Status != "succeeded" {
			t.Fatalf("completed detach no longer replays after join: %+v", detachReplay)
		}
	}
}

func TestCoreReportedJoinRemovesRenamedSingleHostCluster(t *testing.T) {
	l := newManagedLab(t)
	a, former := l.a, l.cluster
	var site string
	if err := a.c.db.QueryRow("SELECT site_id FROM clusters WHERE id=?", former).Scan(&site); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := a.c.db.Exec("UPDATE clusters SET name='Renamed' WHERE id=?", former); err != nil {
		t.Fatal(err)
	}
	if _, err := a.c.db.Exec("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?)", "rename-op", l.host.HostID, "cluster-rename", "rename-request", "succeeded", "", now, now, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.c.db.Exec("INSERT INTO managed_resources VALUES(?,?,?,?,?,?,?,?,?)", "cluster-rename:rename-op", "cluster-rename", former, l.host.HostID, former, "rename-request", "{}", "{}", "rename-op"); err != nil {
		t.Fatal(err)
	}
	master := a.enroll(a.token(site, ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	membership := protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 2, Members: []protocol.ClusterMember{
		{HostID: master.HostID, Hostname: "master", CertificateSHA256: strings.Repeat("a", 64), Generation: 2, Status: "ready"},
		{HostID: l.host.HostID, Hostname: "member", CertificateSHA256: strings.Repeat("b", 64), Generation: 2, Status: "ready"},
	}}
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: l.caps, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership}}})
	for range 2 {
		reportCurrent(l, func(managed *protocol.ManagedState) { managed.Membership = &membership })
	}
	if got := a.clusterOf(l.host.HostID); got != cluster {
		t.Fatalf("member was not adopted: %q", got)
	}
	if clusters := a.clusters(); slices.ContainsFunc(clusters, func(p protocol.Cluster) bool { return p.ID == former }) {
		t.Fatalf("rename history retained the superseded singleton cluster: %+v", clusters)
	}
}

// A single host that ran restores and VM requests on its own cluster joins another cluster, which
// the operator had renamed. Its settled requests are history that follows it, so the former
// cluster goes once nothing in it is still open, on whichever later report that is.
func TestCoreReportedJoinRemovesClusterWithSettledRequestHistory(t *testing.T) {
	l := newManagedLab(t)
	a, former := l.a, l.cluster
	var site string
	if err := a.c.db.QueryRow("SELECT site_id FROM clusters WHERE id=?", former).Scan(&site); err != nil {
		t.Fatal(err)
	}
	// An ejected member does not keep the cluster.
	if _, err := a.c.db.Exec("UPDATE clusters SET name='Renamed',membership=? WHERE id=?", `{"cluster_id":"`+former+`","master_host_id":"`+l.host.HostID+`","members":[{"host_id":"`+l.host.HostID+`","status":"ready"},{"host_id":"member-b","status":"ejected"}]}`, former); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	kinds := []string{"backup-restore-as-new", "vm-power", "snapshot-create", protocol.ControllerHandoverCommandKind, "cluster-maintenance", "cluster-evacuate", "cluster-transfer"}
	for _, kind := range kinds {
		if _, err := a.c.db.Exec("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?)", kind+"-op", l.host.HostID, kind, kind+"-request", "dispatched", "", now, now, "admin"); err != nil {
			t.Fatal(err)
		}
		if _, err := a.c.db.Exec("INSERT INTO managed_resources VALUES(?,?,?,?,?,?,?,?,?)", kind+"-row", kind, former, l.host.HostID, l.host.HostID, kind+"-request", `{"cluster_id":"`+former+`"}`, "{}", kind+"-op"); err != nil {
			t.Fatal(err)
		}
	}
	master := a.enroll(a.token(site, ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	membership := protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 2, Members: []protocol.ClusterMember{
		{HostID: master.HostID, Hostname: "master", CertificateSHA256: strings.Repeat("a", 64), Generation: 2, Status: "ready"},
		{HostID: l.host.HostID, Hostname: "member", CertificateSHA256: strings.Repeat("b", 64), Generation: 2, Status: "ready"},
	}}
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: l.caps, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership}}})
	reportCurrent(l, func(managed *protocol.ManagedState) { managed.Membership = &membership })
	if got := a.clusterOf(l.host.HostID); got != cluster {
		t.Fatalf("member was not adopted: %q", got)
	}
	if !slices.ContainsFunc(a.clusters(), func(p protocol.Cluster) bool { return p.ID == former }) {
		t.Fatal("join deleted the former cluster while its operations were still open")
	}
	if _, err := a.c.db.Exec("UPDATE operations SET status=CASE WHEN kind='vm-power' OR kind LIKE 'cluster-%' THEN 'failed' ELSE 'succeeded' END,error='boom' WHERE id LIKE '%-op'"); err != nil {
		t.Fatal(err)
	}
	reportCurrent(l, func(managed *protocol.ManagedState) { managed.Membership = &membership })
	if slices.ContainsFunc(a.clusters(), func(p protocol.Cluster) bool { return p.ID == former }) {
		t.Fatal("settled request history kept the former cluster listed")
	}
	var moved, audited int
	if err := a.c.db.QueryRow("SELECT count(*) FROM managed_resources WHERE id LIKE '%-row' AND cluster_id=?", cluster).Scan(&moved); err != nil || moved != len(kinds) {
		t.Fatalf("request history did not follow the host: %d, %v", moved, err)
	}
	// The former cluster's own requests are not the new cluster's.
	tx, err := a.c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	handover, err := lastControllerHandover(tx, cluster)
	if err != nil || handover != nil {
		t.Fatalf("the new cluster shows the former cluster's handover: %+v, %v", handover, err)
	}
	maintenance, err := lastMaintenanceOperations(tx, cluster)
	if err != nil || len(maintenance) != 0 {
		t.Fatalf("the new cluster shows the former cluster's maintenance: %+v, %v", maintenance, err)
	}
	evacuation, err := lastEvacuationOperations(tx, cluster)
	if err != nil || len(evacuation) != 0 {
		t.Fatalf("the new cluster shows the former cluster's evacuation: %+v, %v", evacuation, err)
	}
	if transfer, err := lastClusterOperation(tx, cluster, "cluster-transfer", ""); err != nil || transfer != nil {
		t.Fatalf("the new cluster shows the former cluster's transfer: %+v, %v", transfer, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := a.c.db.QueryRow("SELECT count(*) FROM audit WHERE action='cluster.remove' AND resource_id=? AND actor=?", former, "host:"+l.host.HostID).Scan(&audited); err != nil || audited != 1 {
		t.Fatalf("the removal was audited %d times: %v", audited, err)
	}
}

func TestCoreReportedJoinPreservesClaimedFormerCluster(t *testing.T) {
	for _, claim := range []string{"queued", "dispatched", "needs_attention", "foreign-failure", "uncertain-detach", "enrolled-host", "unenrolled-member", "appliance", "different-master"} {
		t.Run(claim, func(t *testing.T) {
			l := newManagedLab(t)
			a, former := l.a, l.cluster
			_, failed := refusedNFS(l, "before-join-refusal", "Refused repository", "/refused")
			var site string
			if err := a.c.db.QueryRow("SELECT site_id FROM clusters WHERE id=?", former).Scan(&site); err != nil {
				t.Fatal(err)
			}
			master := a.enroll(a.token(site, ""), csr(t))
			cluster := a.clusterOf(master.HostID)
			var err error
			switch claim {
			case "queued", "dispatched", "needs_attention":
				_, err = a.c.db.Exec("UPDATE operations SET status=? WHERE id=?", claim, failed.OperationID)
			case "foreign-failure":
				_, err = a.c.db.Exec("UPDATE managed_resources SET host_id=? WHERE operation_id=?", master.HostID, failed.OperationID)
			case "uncertain-detach":
				lifecycle := protocol.StorageLifecycleRequest{Action: "detach", RepositoryID: "detached-repository", ClusterID: former, HostID: l.host.HostID, ExpectedGeneration: 1}
				command, encodeErr := json.Marshal(protocol.Command{OperationID: failed.OperationID, Kind: "storage-detach", StorageLifecycle: &lifecycle})
				if encodeErr != nil {
					t.Fatal(encodeErr)
				}
				if _, err = a.c.db.Exec("UPDATE operations SET kind='storage-detach',status='needs_attention' WHERE id=?", failed.OperationID); err != nil {
					t.Fatal(err)
				}
				_, err = a.c.db.Exec("UPDATE managed_resources SET id=?,kind='storage-detach',command=? WHERE operation_id=?", "storage-operation-"+failed.OperationID, string(command), failed.OperationID)
			case "enrolled-host":
				_, err = a.c.db.Exec("INSERT INTO hosts(id,cluster_id,hostname) VALUES(?,?,?)", "retained-peer", former, "retained-peer")
			case "unenrolled-member":
				// A member of the former cluster still waiting for its Controller handover token.
				_, err = a.c.db.Exec("UPDATE clusters SET membership=? WHERE id=?", `{"cluster_id":"`+former+`","master_host_id":"`+l.host.HostID+`","members":[{"host_id":"`+l.host.HostID+`","status":"ready"},{"host_id":"member-b","status":"ready"}]}`, former)
			case "appliance":
				_, err = a.c.db.Exec("INSERT INTO appliances(id,cluster_id,host_id,name,request_id) VALUES(?,?,?,?,?)", "retained-appliance", former, l.host.HostID, "Controller", "retained-appliance-request")
			case "different-master":
				_, err = a.c.db.Exec("UPDATE clusters SET master_host_id=? WHERE id=?", master.HostID, former)
			}
			if err != nil {
				t.Fatal(err)
			}
			membership := protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 2, Members: []protocol.ClusterMember{
				{HostID: master.HostID, Hostname: "master", CertificateSHA256: strings.Repeat("a", 64), Generation: 2, Status: "ready"},
				{HostID: l.host.HostID, Hostname: "member", CertificateSHA256: strings.Repeat("b", 64), Generation: 2, Status: "ready"},
			}}
			a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: l.caps, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership}}})
			for range 2 {
				reportCurrent(l, func(managed *protocol.ManagedState) { managed.Membership = &membership })
				if got := a.clusterOf(l.host.HostID); got != cluster {
					t.Fatalf("Core-reported member was not adopted: %q", got)
				}
				if !slices.ContainsFunc(a.clusters(), func(p protocol.Cluster) bool { return p.ID == former }) {
					t.Fatal("join deleted a cluster with a retained claim")
				}
				var historyCluster string
				if err := a.c.db.QueryRow("SELECT cluster_id FROM managed_resources WHERE operation_id=?", failed.OperationID).Scan(&historyCluster); err != nil || historyCluster != former {
					t.Fatalf("join moved history out of a claimed cluster: cluster=%q err=%v", historyCluster, err)
				}
			}
		})
	}
}

// Only a durable ZFS provision recovers from needs_attention through a result; every other
// kind settles through Core's reported managed outcome. Unknown result IDs are echoed back
// only when they are well formed.
func TestOnlyZFSProvisionResultsRecoverFromAttention(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(host.HostID)
	cert := certificate(t, host.CertificatePEM)
	caps := []string{}
	a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: caps})
	var network protocol.NetworkRegistration
	read(t, a.call(http.MethodPost, "/api/v1/networks", registrationRequest{RequestID: "net-attention", ClusterID: cluster, HostID: host.HostID, Name: "Servers", Kind: "bridge", Source: "br0"}, nil, 201), &network)
	if len(a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 2, Capabilities: caps}).Commands) != 1 {
		t.Fatal("network registration was not dispatched")
	}
	status := func() string {
		var ops []protocol.Operation
		read(t, a.call(http.MethodGet, "/api/v1/operations", nil, nil, 200), &ops)
		for _, op := range ops {
			if op.ID == network.OperationID {
				return op.Status
			}
		}
		return ""
	}
	a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 3, Capabilities: caps, Results: []protocol.Result{{OperationID: network.OperationID, Status: "needs_attention", Error: "interrupted"}}})
	if got := status(); got != "needs_attention" {
		t.Fatalf("host result was not recorded: %q", got)
	}
	oversized := strings.Repeat("x", 129)
	acknowledged := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 4, Capabilities: caps, Results: []protocol.Result{
		{OperationID: network.OperationID, Status: "succeeded"}, {OperationID: oversized, Status: "succeeded"}, {OperationID: "former-controller:op 1", Status: "succeeded"}}})
	if got := status(); got != "needs_attention" {
		t.Fatalf("a non-ZFS result reopened a settled attention operation: %q", got)
	}
	// Core journals any command ID up to 128 bytes, so such a result from a former
	// Controller is acknowledged (or Core re-sends it forever); a longer one is not.
	if !slices.Contains(acknowledged.AcknowledgedResults, network.OperationID) || !slices.Contains(acknowledged.AcknowledgedResults, "former-controller:op 1") || slices.Contains(acknowledged.AcknowledgedResults, oversized) {
		t.Fatalf("unexpected acknowledged result IDs: %#v", acknowledged.AcknowledgedResults)
	}
	// Core's own managed outcome is what settles the entry it owns.
	a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 5, Capabilities: caps, Inventory: &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{
		Outcomes: []protocol.ManagedOutcome{{OperationID: network.OperationID, Kind: "network-register", ID: network.ID, Name: network.Name, Status: "succeeded"}}}}})
	if got := status(); got != "succeeded" {
		t.Fatalf("Core outcome did not settle the operation: %q", got)
	}

	// A storage-zfs-provision operation in needs_attention settles to terminal
	// failed when Core completes cleanup of an all-pre-mutation refusal.
	zfsOpID := "zfs-cleanup-op-1"
	if _, err := a.c.db.Exec("INSERT INTO operations(id,host_id,kind,request_id,status,error,created_at,updated_at,actor) VALUES(?,?,?,?,?,?,?,?,?)",
		zfsOpID, host.HostID, "storage-zfs-provision", "req-"+zfsOpID, "needs_attention", "cleanup pending", stamp(), stamp(), "admin"); err != nil {
		t.Fatal(err)
	}
	a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 6, Capabilities: caps, Results: []protocol.Result{
		{OperationID: zfsOpID, Status: "failed", Error: "selected disk has existing partitions"},
	}})
	var zfsStatus, zfsErr string
	if err := a.c.db.QueryRow("SELECT status,error FROM operations WHERE id=?", zfsOpID).Scan(&zfsStatus, &zfsErr); err != nil {
		t.Fatal(err)
	}
	if zfsStatus != "failed" || !strings.Contains(zfsErr, "existing partitions") {
		t.Fatalf("storage-zfs-provision recovery from needs_attention to failed = (%q, %q), want (failed, existing partitions)", zfsStatus, zfsErr)
	}
}

// An adopted cluster-update mirror has an operation row but no stored command. A later result for
// it is acknowledged without recovering the mirror, never a 500 that stalls every report.
func TestResultForAdoptedClusterUpdateMirrorIsAcknowledged(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	if _, err := a.c.db.Exec("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?)", "adopted-update", host.HostID, "cluster-update", "adopt-outcome:"+host.HostID+":core-op", "needs_attention", "", stamp(), stamp(), "system"); err != nil {
		t.Fatal(err)
	}
	response := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Results: []protocol.Result{{OperationID: "adopted-update", Status: "succeeded"}}})
	if len(response.AcknowledgedResults) != 1 || response.AcknowledgedResults[0] != "adopted-update" {
		t.Fatalf("result not acknowledged: %+v", response.AcknowledgedResults)
	}
	var status string
	if err := a.c.db.QueryRow("SELECT status FROM operations WHERE id='adopted-update'").Scan(&status); err != nil || status != "needs_attention" {
		t.Fatalf("mirror status %q err %v; want needs_attention", status, err)
	}
}

func TestRotationKeepsOldCertificateUntilNewAuthenticates(t *testing.T) {
	a := newClient(t)
	cluster := a.site()
	original := a.enroll(a.token(cluster, ""), csr(t))
	old := certificate(t, original.CertificatePEM)
	expiry := func(cert *x509.Certificate) int64 {
		t.Helper()
		var expires int64
		if err := a.c.db.QueryRow("SELECT expires FROM certificates WHERE serial=?", cert.SerialNumber.String()).Scan(&expires); err != nil {
			t.Fatal(err)
		}
		return expires
	}
	oldExpiry := expiry(old)
	rotate := protocol.RotateRequest{Version: protocol.Version, CSRPEM: csr(t)}
	var rotated, retry protocol.EnrollResponse
	read(t, a.call("POST", "/api/v1/agent/rotate", rotate, old, 200), &rotated)
	read(t, a.call("POST", "/api/v1/agent/rotate", rotate, old, 200), &retry)
	if rotated != retry {
		t.Fatal("lost-reply retry issued a different certificate")
	}
	current := certificate(t, rotated.CertificatePEM)
	currentExpiry := expiry(current)
	// The reply may have been lost: the host still has only the old certificate.
	a.report(old, protocol.ReportRequest{Version: protocol.Version, Sequence: 1})
	if got := expiry(old); got != oldExpiry {
		t.Fatalf("old certificate changed before the new one was used: %d != %d", got, oldExpiry)
	}
	a.report(current, protocol.ReportRequest{Version: protocol.Version, Sequence: 2})
	cut := expiry(old)
	if limit := time.Now().Add(certificateOverlap).Unix(); cut > limit || cut <= time.Now().Unix() {
		t.Fatalf("old certificate expiry %d, want within the overlap ending %d", cut, limit)
	}
	a.report(current, protocol.ReportRequest{Version: protocol.Version, Sequence: 3})
	if got := expiry(old); got != cut {
		t.Fatalf("later authentication moved the old expiry: %d != %d", got, cut)
	}
	// A request still in flight on the old certificate must not shorten its replacement.
	a.report(old, protocol.ReportRequest{Version: protocol.Version, Sequence: 4})
	if got := expiry(current); got != currentExpiry {
		t.Fatalf("old certificate shortened the new one: %d != %d", got, currentExpiry)
	}
	a.call("POST", "/api/v1/hosts/"+original.HostID+"/revoke", nil, nil, 200)
	var count int
	if err := a.c.db.QueryRow("SELECT count(*) FROM certificates WHERE host_id=?", original.HostID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("revoke left %d certificates: %v", count, err)
	}
}

func TestResultForQueuedRowDoesNotFailReport(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	if _, err := a.c.db.Exec("INSERT INTO operations VALUES('restored',?,'refresh-inventory','req-restored','queued','',?,?,'root')", host.HostID, stamp(), stamp()); err != nil {
		t.Fatal(err)
	}
	result := []protocol.Result{{OperationID: "restored", Status: "succeeded"}}
	first := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Results: result})
	if len(first.AcknowledgedResults) != 0 {
		t.Fatalf("result for an undelivered row acknowledged: %+v", first.AcknowledgedResults)
	}
	if len(first.Commands) != 1 || first.Commands[0].OperationID != "restored" {
		t.Fatalf("queued row not dispatched: %+v", first.Commands)
	}
	status := func() (status string) {
		t.Helper()
		if err := a.c.db.QueryRow("SELECT status FROM operations WHERE id='restored'").Scan(&status); err != nil {
			t.Fatal(err)
		}
		return status
	}
	if got := status(); got != "dispatched" {
		t.Fatalf("status %q, want dispatched", got)
	}
	second := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 2, Results: result})
	if !slices.Contains(second.AcknowledgedResults, "restored") || status() != "succeeded" {
		t.Fatalf("redelivered result not settled: %+v status %s", second.AcknowledgedResults, status())
	}
}

func TestExpiredCertificateRequiresAuthenticatedRecovery(t *testing.T) {
	client := newClient(t)
	host := client.enroll(client.token(client.site(), ""), csr(t))
	original := certificate(t, host.CertificatePEM)
	template := *original
	template.NotBefore = time.Now().Add(-2 * time.Hour)
	template.NotAfter = time.Now().Add(-time.Hour)
	encoded, err := x509.CreateCertificate(rand.Reader, &template, client.c.ca.cert, original.PublicKey, client.c.ca.key)
	if err != nil {
		t.Fatal(err)
	}
	expired, err := x509.ParseCertificate(encoded)
	if err != nil {
		t.Fatal(err)
	}
	client.call("POST", "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version, Sequence: 1}, expired, 401)
	client.call("POST", "/api/v1/agent/rotate", protocol.RotateRequest{Version: protocol.Version, CSRPEM: csr(t)}, expired, 401)
	var sequence uint64
	if err := client.c.db.QueryRow("SELECT sequence FROM hosts WHERE id=?", host.HostID).Scan(&sequence); err != nil || sequence != 0 {
		t.Fatalf("expired credential changed host state: %d, %v", sequence, err)
	}
	client.report(original, protocol.ReportRequest{Version: protocol.Version, Sequence: 1})
}

func TestProtocolMismatchDoesNotChangeHost(t *testing.T) {
	lab := newManagedLab(t)
	var beforeInventory, beforeCapabilities string
	var beforeSequence uint64
	if err := lab.a.c.db.QueryRow("SELECT inventory,sequence FROM hosts WHERE id=?", lab.host.HostID).Scan(&beforeInventory, &beforeSequence); err != nil {
		t.Fatal(err)
	}
	if err := lab.a.c.db.QueryRow("SELECT capabilities FROM host_capabilities WHERE host_id=?", lab.host.HostID).Scan(&beforeCapabilities); err != nil {
		t.Fatal(err)
	}
	lab.a.call("POST", "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version + 1,
		Sequence: beforeSequence + 1, Capabilities: []string{protocol.OperationsCapability},
		Inventory: &protocol.Inventory{Hostname: "rejected-example", AgentVersion: "9999.0.0-example"}}, lab.cert, 409)
	var afterInventory, afterCapabilities string
	var afterSequence uint64
	if err := lab.a.c.db.QueryRow("SELECT inventory,sequence FROM hosts WHERE id=?", lab.host.HostID).Scan(&afterInventory, &afterSequence); err != nil {
		t.Fatal(err)
	}
	if err := lab.a.c.db.QueryRow("SELECT capabilities FROM host_capabilities WHERE host_id=?", lab.host.HostID).Scan(&afterCapabilities); err != nil {
		t.Fatal(err)
	}
	if afterInventory != beforeInventory || afterSequence != beforeSequence || afterCapabilities != beforeCapabilities {
		t.Fatal("unsupported protocol changed accepted host state")
	}
	lab.report()
}

func TestEnrollmentConsumedReplayAfterTokenExpiry(t *testing.T) {
	for _, outcome := range []string{"valid", "revoked", "certificate expired", "certificate missing", "different CSR"} {
		t.Run(outcome, func(t *testing.T) {
			a := newClient(t)
			req := protocol.EnrollRequest{Token: a.token(a.site(), ""), CSRPEM: csr(t), HostID: testUUID(), ClusterID: testUUID()}
			first := a.enrollWith(req, 200)
			if _, err := a.c.db.Exec("UPDATE tokens SET expires=? WHERE hash=?", time.Now().Add(-time.Minute).Unix(), digest(req.Token)); err != nil {
				t.Fatal(err)
			}
			want := 401
			switch outcome {
			case "valid":
				want = 200
			case "revoked":
				if _, err := a.c.db.Exec("UPDATE hosts SET revoked=1 WHERE id=?", first.HostID); err != nil {
					t.Fatal(err)
				}
			case "certificate expired":
				if _, err := a.c.db.Exec("UPDATE certificates SET expires=? WHERE host_id=?", time.Now().Add(-time.Minute).Unix(), first.HostID); err != nil {
					t.Fatal(err)
				}
			case "certificate missing":
				if _, err := a.c.db.Exec("DELETE FROM certificates WHERE host_id=?", first.HostID); err != nil {
					t.Fatal(err)
				}
			case "different CSR":
				req.CSRPEM, want = csr(t), 409
			}
			replay := a.enrollWith(req, want)
			if want == 200 && replay != first {
				t.Fatal("replay did not return the committed identity unchanged")
			}
			var count int
			if err := a.c.db.QueryRow("SELECT count(*) FROM certificates").Scan(&count); err != nil {
				t.Fatal(err)
			}
			expected := 1
			if outcome == "certificate missing" {
				expected = 0
			}
			if count != expected {
				t.Fatalf("replay issued a certificate: count=%d", count)
			}
		})
	}
}

func TestEnrollmentExpiredUnusedTokenCannotIssueIdentity(t *testing.T) {
	a := newClient(t)
	req := protocol.EnrollRequest{Token: a.token(a.site(), ""), CSRPEM: csr(t), HostID: testUUID(), ClusterID: testUUID()}
	if _, err := a.c.db.Exec("UPDATE tokens SET expires=? WHERE hash=?", time.Now().Add(-time.Minute).Unix(), digest(req.Token)); err != nil {
		t.Fatal(err)
	}
	a.enrollWith(req, 401)
	var count int
	if err := a.c.db.QueryRow("SELECT count(*) FROM hosts").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("expired unused token created a host")
	}
}
