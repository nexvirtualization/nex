// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

type libvirtTLSInstalls struct {
	applied  []vmhost.LibvirtTLS
	disabled int
}

func fakeLibvirtTLSHost(t *testing.T) *libvirtTLSInstalls {
	t.Helper()
	installs := &libvirtTLSInstalls{}
	oldEnsure, oldDisable := ensureLibvirtTLS, disableLibvirtTLS
	oldBootID := clusterLibvirtTLSBootID
	clusterLibvirtTLSBootID = func() (string, error) { return "test-boot", nil }
	t.Cleanup(func() { clusterLibvirtTLSBootID = oldBootID })
	t.Cleanup(func() { ensureLibvirtTLS, disableLibvirtTLS = oldEnsure, oldDisable })
	ensureLibvirtTLS = func(_ context.Context, want vmhost.LibvirtTLS) error {
		installs.applied = append(installs.applied, want)
		return nil
	}
	disableLibvirtTLS = func(context.Context) error {
		installs.disabled++
		return nil
	}
	return installs
}

func editPeerState(t *testing.T, s *Store, edit func(*clusterPeerState)) {
	t.Helper()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		t.Fatal(err)
	}
	edit(&state)
	if err = saveClusterPeer(s, state); err != nil {
		t.Fatal(err)
	}
}

func parseCertificatePEM(t *testing.T, certPEM string) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode([]byte(certPEM))
	if b == nil {
		t.Fatalf("no certificate in %q", certPEM)
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func installedLibvirtTLS(t *testing.T, s *Store) *clusterLibvirtTLSRecord {
	t.Helper()
	record, err := loadClusterLibvirtTLS(s)
	if err != nil || record == nil {
		t.Fatalf("installed libvirt TLS record: %v %v", record, err)
	}
	return record
}

func postLibvirtCSR(t *testing.T, client *http.Client, origin, csrPEM string) (*http.Response, clusterLibvirtTLSReply) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"csr_pem": csrPEM})
	response, err := client.Post(origin+clusterLibvirtTLSPath, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var reply clusterLibvirtTLSReply
	if response.StatusCode == http.StatusOK {
		if err := json.NewDecoder(response.Body).Decode(&reply); err != nil {
			t.Fatal(err)
		}
	}
	return response, reply
}

func clusterMemberOf(t *testing.T, s *Store, hostID string) protocol.ClusterMember {
	t.Helper()
	member, ok := clusterMemberByID(peerState(t, s).Membership, hostID)
	if !ok {
		t.Fatalf("no member %s", hostID)
	}
	return member
}

func TestClusterLibvirtTLSMasterSignsOnlyForTheAuthenticatedReadyMember(t *testing.T) {
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	client, err := ClusterPeerClient(member, lab.origin["master-1"])
	if err != nil {
		t.Fatal(err)
	}
	_, csrPEM, err := peerKeyCSR("member-1")
	if err != nil {
		t.Fatal(err)
	}
	response, reply := postLibvirtCSR(t, client, lab.origin["master-1"], csrPEM)
	caPEM := peerState(t, master).CAPEM
	if response.StatusCode != http.StatusOK || reply.CAPEM != caPEM {
		t.Fatalf("member CSR: status %d", response.StatusCode)
	}
	cert := parseCertificatePEM(t, reply.CertificatePEM)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(caPEM))
	intermediates := x509.NewCertPool()
	_, chain := pem.Decode([]byte(reply.CertificatePEM))
	intermediates.AppendCertsFromPEM(chain)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("not a cluster-CA client certificate: %v", err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("not a cluster-CA server certificate: %v", err)
	}
	if cert.Subject.String() != "CN=member-1" || len(cert.IPAddresses) != 1 || !cert.IPAddresses[0].Equal([]byte{127, 0, 0, 1}) || len(cert.DNSNames) != 0 {
		t.Fatalf("issued subject %s, IPs %v, names %v", cert.Subject, cert.IPAddresses, cert.DNSNames)
	}

	// The request cannot name another host.
	_, otherCSR, _ := peerKeyCSR("master-1")
	if response, _ := postLibvirtCSR(t, client, lab.origin["master-1"], otherCSR); response.StatusCode != http.StatusBadRequest {
		t.Fatalf("CSR for another host: status %d", response.StatusCode)
	}
	// A member is not a signer.
	toMember, err := ClusterMemberPeerClient(master, lab.origin["member-1"], "member-1")
	if err != nil {
		t.Fatal(err)
	}
	_, masterCSR, _ := peerKeyCSR("master-1")
	if response, _ := postLibvirtCSR(t, toMember, lab.origin["member-1"], masterCSR); response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("member signed: status %d", response.StatusCode)
	}
	// Only a ready member is answered.
	setMemberStatus(t, master, "member-1", "failed")
	if response, _ := postLibvirtCSR(t, client, lab.origin["master-1"], csrPEM); response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("failed member answered: status %d", response.StatusCode)
	}
}

// A live move started right after a member joins must not wait for either host's periodic
// pass: the hosts it involves install their migration TLS themselves.
func TestClusterLibvirtTLSLiveMoveRightAfterJoinNeedsNoPass(t *testing.T) {
	installs := fakeLibvirtTLSHost(t)
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	pushReplicas(t, master)
	step := clusterVMMigrateStep{Live: true, VMID: "vm-1"}
	for _, host := range []*Store{master, member} {
		if err := clusterLibvirtTLSReady(host); err == nil {
			t.Fatalf("host %s ready before anything was installed", host.State.HostID)
		}
		before := len(installs.applied)
		// The step goes on to ask libvirt, which the test host lacks; only the TLS gate matters.
		_, err := nativeClusterVMMigrate{}.export(context.Background(), host, step)
		if err != nil && strings.Contains(err.Error(), "libvirt TLS is not ready") {
			t.Fatalf("live move on host %s right after the join: %v", host.State.HostID, err)
		}
		if len(installs.applied) != before+1 {
			t.Fatalf("host %s installs = %d, want one more than %d", host.State.HostID, len(installs.applied), before)
		}
	}
}

// A pass that fails before it touches the runtime (here an unresolvable peer) must not veto a
// live move on a host whose installed TLS already matches its membership.
func TestClusterLibvirtTLSInstallFailureKeepsReadyHostMovable(t *testing.T) {
	fakeLibvirtTLSHost(t)
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	pushReplicas(t, master)
	ctx := context.Background()
	if err := EnsureClusterLibvirtTLS(ctx, member); err != nil {
		t.Fatal(err)
	}
	oldResolve := resolveClusterLibvirtTLS
	t.Cleanup(func() { resolveClusterLibvirtTLS = oldResolve })
	resolveClusterLibvirtTLS = func(context.Context, []string) ([]netip.Addr, error) {
		return nil, errors.New("resolve cluster host peer.example: temporary failure")
	}
	if err := ensureClusterLibvirtTLSReady(ctx, member); err != nil {
		t.Fatalf("ready host vetoed by a failed install: %v", err)
	}
	if err := ensureClusterLibvirtTLSReady(ctx, master); err == nil || !strings.Contains(err.Error(), "temporary failure") {
		t.Fatalf("host without TLS: %v", err)
	}
}

func TestClusterLibvirtTLSFollowsMembership(t *testing.T) {
	installs := fakeLibvirtTLSHost(t)
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	ctx := context.Background()
	// A member learns other hosts' peer origins from the master's signed replica.
	pushReplicas(t, master)
	if err := clusterLibvirtTLSReady(member); err == nil {
		t.Fatal("ready before anything was installed")
	}
	if err := EnsureClusterLibvirtTLS(ctx, member); err != nil {
		t.Fatal(err)
	}
	first := installs.applied[0]
	loopback := netip.MustParseAddr("127.0.0.1")
	if !slices.Equal(first.AllowedHostIDs, []string{"master-1", "member-1"}) || !slices.Equal(first.PeerAddresses, []netip.Addr{loopback}) || parseCertificatePEM(t, first.CAPEM).Subject.CommonName != clusterLibvirtTLSCAName(peerState(t, master).Membership) {
		t.Fatalf("installed %+v", first)
	}
	if cert := parseCertificatePEM(t, first.CertificatePEM); cert.Subject.CommonName != "member-1" {
		t.Fatalf("installed certificate for %s", cert.Subject)
	}
	if err := clusterLibvirtTLSReady(member); err != nil {
		t.Fatal(err)
	}
	if err := EnsureClusterLibvirtTLS(ctx, member); err != nil || installs.applied[1].CertificatePEM != first.CertificatePEM {
		t.Fatalf("an unchanged pass renewed the certificate: %v", err)
	}
	if err := EnsureClusterLibvirtTLS(ctx, master); err != nil {
		t.Fatal(err)
	}

	// The master's peer origin moved: the member is not ready until its allow-list and
	// firewall name the new address; its own certificate stays.
	masterOrigin := clusterMemberOf(t, master, "master-1").PeerOrigin
	setMemberPeerOrigin(t, master, "master-1", "https://192.0.2.30:8443")
	pushReplicas(t, master)
	if err := clusterLibvirtTLSReady(member); err == nil {
		t.Fatal("ready with a firewall for the old peer origin")
	}
	if err := EnsureClusterLibvirtTLS(ctx, member); err != nil {
		t.Fatal(err)
	}
	moved := installs.applied[len(installs.applied)-1]
	if moved.CertificatePEM != first.CertificatePEM || !slices.Equal(moved.PeerAddresses, []netip.Addr{loopback, netip.MustParseAddr("192.0.2.30")}) || clusterLibvirtTLSReady(member) != nil {
		t.Fatalf("member after the move: %+v", moved)
	}
	// The master's own certificate must name its new host.
	if err := EnsureClusterLibvirtTLS(ctx, master); err != nil {
		t.Fatal(err)
	}
	if cert := parseCertificatePEM(t, installs.applied[len(installs.applied)-1].CertificatePEM); cert.VerifyHostname("192.0.2.30") != nil || cert.VerifyHostname("127.0.0.1") == nil {
		t.Fatalf("master certificate names %v", cert.IPAddresses)
	}
	if host, err := clusterLibvirtTLSHost(clusterMemberOf(t, master, "master-1")); err != nil || host != "192.0.2.30" {
		t.Fatalf("migration host %q %v", host, err)
	}

	// Restore the live test master origin so later member certificate renewal reaches it,
	// and verify a new membership generation needs a fresh pass.
	setMemberPeerOrigin(t, master, "master-1", masterOrigin)
	editPeerState(t, master, func(state *clusterPeerState) {
		state.Membership.Generation++
		for i := range state.Membership.Members {
			state.Membership.Members[i].Generation = state.Membership.Generation
		}
	})
	if err := clusterLibvirtTLSReady(master); err == nil {
		t.Fatal("ready for an older membership generation")
	}
	if err := EnsureClusterLibvirtTLS(ctx, master); err != nil {
		t.Fatal(err)
	}
	if err := clusterLibvirtTLSReady(master); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)

	// A certificate from another CA is replaced.
	otherCA, otherKey, _, _, err := newClusterCA("master-1")
	if err != nil {
		t.Fatal(err)
	}
	_, csrPEM, _ := peerKeyCSR("member-1")
	csr, _ := parsePeerCSR(csrPEM, "member-1")
	self := clusterMemberOf(t, master, "member-1")
	foreign, err := signClusterLibvirtCSR(clusterPeerState{CAPEM: otherCA, CAKeyPEM: otherKey}, csr, self)
	if err != nil {
		t.Fatal(err)
	}
	record := installedLibvirtTLS(t, member)
	record.CertificatePEM = foreign
	b, _ := json.Marshal(record)
	if err := vmhost.AtomicWrite(clusterLibvirtTLSStatePath(member), b, 0600); err != nil {
		t.Fatal(err)
	}
	if err := clusterLibvirtTLSReady(member); err == nil {
		t.Fatal("ready with a certificate from another CA")
	}
	if err := EnsureClusterLibvirtTLS(ctx, member); err != nil {
		t.Fatal(err)
	}
	if installed := installedLibvirtTLS(t, member).CertificatePEM; installed == foreign || clusterLibvirtTLSReady(member) != nil {
		t.Fatal("the foreign certificate was kept")
	}

	// Leaving the cluster turns the transport off once.
	editPeerState(t, member, func(state *clusterPeerState) { state.Membership = protocol.ClusterMembership{} })
	for range 2 {
		if err := EnsureClusterLibvirtTLS(ctx, member); err != nil {
			t.Fatal(err)
		}
	}
	if record, err := loadClusterLibvirtTLS(member); installs.disabled != 1 || record != nil || err != nil {
		t.Fatalf("after leaving: disabled %d times, record %v %v", installs.disabled, record, err)
	}
	if err := clusterLibvirtTLSReady(member); err == nil {
		t.Fatal("ready after leaving the cluster")
	}
}

func TestClusterLibvirtTLSMasterIssuesItsOwnAndSoloHostsStayOff(t *testing.T) {
	installs := fakeLibvirtTLSHost(t)
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	if err := EnsureClusterLibvirtTLS(context.Background(), master); err != nil {
		t.Fatal(err)
	}
	if cert := parseCertificatePEM(t, installs.applied[0].CertificatePEM); cert.Subject.CommonName != "master-1" || clusterLibvirtTLSReady(master) != nil {
		t.Fatalf("master certificate for %s", cert.Subject)
	}

	solo := peerStore(t, "solo-host", "solo-cluster")
	if err := EnsureClusterMembership(solo); err != nil {
		t.Fatal(err)
	}
	if err := EnsureClusterLibvirtTLS(context.Background(), solo); err != nil || len(installs.applied) != 1 || installs.disabled != 0 {
		t.Fatalf("solo host: err=%v installs=%+v", err, installs)
	}
	if clusterLibvirtTLSReady(solo) == nil {
		t.Fatal("a single-host cluster reported ready")
	}
}

// An installation that fails part way may already have opened the listener; it is recorded
// first, never counted ready, and a host that then leaves the cluster turns the listener off.
func TestClusterLibvirtTLSRecordsAPartialInstallSoLeavingTurnsItOff(t *testing.T) {
	installs := fakeLibvirtTLSHost(t)
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	pushReplicas(t, master)
	ensureLibvirtTLS = func(_ context.Context, want vmhost.LibvirtTLS) error {
		installs.applied = append(installs.applied, want)
		return errors.New("restart libvirtd for its TLS listener: busy")
	}
	if err := EnsureClusterLibvirtTLS(context.Background(), member); err == nil {
		t.Fatal("a failed installation was reported done")
	}
	if err := clusterLibvirtTLSReady(member); err == nil {
		t.Fatal("a partial installation was counted ready")
	}
	editPeerState(t, member, func(state *clusterPeerState) { state.Membership = protocol.ClusterMembership{} })
	if err := EnsureClusterLibvirtTLS(context.Background(), member); err != nil {
		t.Fatal(err)
	}
	if record, err := loadClusterLibvirtTLS(member); installs.disabled != 1 || record != nil || err != nil {
		t.Fatalf("after leaving: disabled %d times, record %v %v", installs.disabled, record, err)
	}
}

func TestClusterLibvirtTLSHostBracketsIPv6(t *testing.T) {
	for origin, want := range map[string]string{"https://[2001:db8::5]:8443": "[2001:db8::5]", "https://node.example.test:8443": "node.example.test"} {
		member := protocol.ClusterMember{HostID: "member-1", PeerOrigin: origin}
		if got, err := clusterLibvirtTLSHost(member); err != nil || got != want {
			t.Fatalf("%s: %q %v", origin, got, err)
		}
	}
}

func TestClusterLibvirtTLSRevokesEjectedHostsAtTheQEMUTrustBoundary(t *testing.T) {
	installs := fakeLibvirtTLSHost(t)
	lab := promotionLab(t, 2)
	master, ejected := lab.host("master-1"), lab.host("member-2")
	pushReplicas(t, master)
	if err := EnsureClusterLibvirtTLS(context.Background(), ejected); err != nil {
		t.Fatal(err)
	}
	retired := parseCertificatePEM(t, installs.applied[len(installs.applied)-1].CertificatePEM)
	if err := EnsureClusterLibvirtTLS(context.Background(), master); err != nil {
		t.Fatal(err)
	}
	oldCA := installs.applied[len(installs.applied)-1].CAPEM
	editPeerState(t, master, func(state *clusterPeerState) {
		state.Membership.Members = slices.DeleteFunc(state.Membership.Members, func(member protocol.ClusterMember) bool { return member.HostID == "member-2" })
		state.Membership.Generation++
		for i := range state.Membership.Members {
			state.Membership.Members[i].Generation = state.Membership.Generation
		}
	})
	if clusterLibvirtTLSReady(master) == nil {
		t.Fatal("membership change retained stale runtime readiness")
	}
	if err := EnsureClusterLibvirtTLS(context.Background(), master); err != nil {
		t.Fatal(err)
	}
	current := installs.applied[len(installs.applied)-1]
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(current.CAPEM))
	if current.CAPEM == oldCA {
		t.Fatal("ejection retained the direct-QEMU trust key")
	}
	if _, err := retired.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("an ejected host can authenticate directly to QEMU")
	}
	active := parseCertificatePEM(t, current.CertificatePEM)
	if _, err := active.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("current member cannot authenticate with rotated QEMU trust: %v", err)
	}
}

func TestClusterLibvirtTLSReadinessMustBeReinstalledAfterBootAndAfterFailure(t *testing.T) {
	installs := fakeLibvirtTLSHost(t)
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	if err := EnsureClusterLibvirtTLS(context.Background(), master); err != nil {
		t.Fatal(err)
	}
	certificate := installedLibvirtTLS(t, master).CertificatePEM
	clusterLibvirtTLSBootID = func() (string, error) { return "next-boot", nil }
	if clusterLibvirtTLSReady(master) == nil {
		t.Fatal("a prior boot's receipt claimed runtime readiness")
	}
	if err := EnsureClusterLibvirtTLS(context.Background(), master); err != nil || clusterLibvirtTLSReady(master) != nil {
		t.Fatalf("boot reconciliation: %v", err)
	}
	if len(installs.applied) != 2 || installedLibvirtTLS(t, master).CertificatePEM != certificate {
		t.Fatal("boot reconciliation did not reinstall the existing valid identity")
	}
	ensureLibvirtTLS = func(context.Context, vmhost.LibvirtTLS) error { return errors.New("runtime listener unavailable") }
	if err := EnsureClusterLibvirtTLS(context.Background(), master); err == nil || clusterLibvirtTLSReady(master) == nil {
		t.Fatal("a failed runtime reconciliation retained readiness")
	}
}
