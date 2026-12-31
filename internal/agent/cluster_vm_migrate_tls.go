// SPDX-License-Identifier: AGPL-3.0-only
package agent

// Live migration uses libvirt's own TLS transport between cluster hosts. A cluster-CA-signed,
// membership-specific CA issues each host's identity, binding its host ID and peer address.
// Host private keys never leave their host; retiring a membership also retires direct
// QEMU trust in its credentials, independently of the firewall.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const (
	clusterLibvirtTLSPath = "/api/v1/cluster/libvirt-tls"
	// clusterLibvirtTLSStateFile is private Core state: the identity and allow-list this host
	// last installed, which the readiness check compares with the current membership.
	clusterLibvirtTLSStateFile   = "cluster/libvirt-tls.json"
	clusterLibvirtTLSRenewBefore = 30 * 24 * time.Hour
)

// Host installation seams: tests must not touch the host's /etc, units or firewall.
var (
	ensureLibvirtTLS         = vmhost.EnsureLibvirtTLS
	disableLibvirtTLS        = vmhost.DisableLibvirtTLS
	clusterLibvirtTLSBootID  = clusterVMAutostartBootID
	resolveClusterLibvirtTLS = resolveClusterLibvirtTLSPeers
)

// clusterLibvirtTLSMu serializes installs and readiness checks: the periodic pass and a live
// move's own install may run at once, and a check must never see another's half-done install.
var clusterLibvirtTLSMu sync.Mutex

type clusterLibvirtTLSRecord struct {
	Generation     uint64   `json:"generation"`
	BootID         string   `json:"boot_id"`
	AllowedHostIDs []string `json:"allowed_host_ids"`
	PeerHosts      []string `json:"peer_hosts"`
	CertificatePEM string   `json:"certificate_pem"`
	KeyPEM         string   `json:"key_pem"`
	// Pending is an installation begun and not yet confirmed complete: enough for a host
	// that then leaves the cluster to turn the listener off, never enough to be ready.
	Pending bool `json:"pending,omitempty"`
}

type clusterLibvirtTLSReply struct {
	CertificatePEM string `json:"certificate_pem"`
	CAPEM          string `json:"ca_pem"`
}

// ClusterLibvirtTLSHandler is the master's signer for a current ready member's libvirt
// identity. The subject and name come from the authenticated member's membership record,
// never from the request.
func ClusterLibvirtTLSHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		member, err := AuthenticateClusterPeer(s, r)
		if err != nil {
			http.Error(w, "peer rejected", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var v struct {
			CSRPEM string `json:"csr_pem"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&v) != nil {
			http.Error(w, "invalid member CSR", http.StatusBadRequest)
			return
		}
		csr, err := parsePeerCSR(v.CSRPEM, member.HostID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		clusterPeerMu.Lock()
		state, err := loadClusterPeer(s)
		clusterPeerMu.Unlock()
		var certPEM string
		if err == nil && !clusterPeerMemberCurrent(state.Membership, member) {
			err = errors.New("member no longer belongs to the current cluster membership")
		}
		if err == nil {
			certPEM, err = signClusterLibvirtCSR(state, csr, member)
		}
		if err != nil {
			http.Error(w, "libvirt TLS certificate unavailable: "+err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(clusterLibvirtTLSReply{CertificatePEM: certPEM, CAPEM: state.CAPEM})
	})
}

func clusterLibvirtTLSCAName(membership protocol.ClusterMembership) string {
	return fmt.Sprintf("nex-migration-%s-%d", membership.ClusterID, membership.Generation)
}

// Each membership gets a distinct QEMU trust key. Ejected hosts keep only a leaf
// signed by the retired key, which direct QEMU TLS can no longer authenticate.
func clusterLibvirtTLSCA(state clusterPeerState) (tls.Certificate, string, error) {
	parent, err := tls.X509KeyPair([]byte(state.CAPEM), []byte(state.CAKeyPEM))
	if err != nil {
		return tls.Certificate{}, "", errors.New("invalid cluster CA")
	}
	name := clusterLibvirtTLSCAName(state.Membership)
	seed := hmac.New(sha256.New, []byte(state.CAKeyPEM))
	seed.Write([]byte(name))
	key := ed25519.NewKeyFromSeed(seed.Sum(nil))
	digest := sha256.Sum256([]byte(name))
	cert := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(digest[:20]), Subject: pkix.Name{CommonName: name},
		NotBefore: parent.Leaf.NotBefore, NotAfter: parent.Leaf.NotAfter,
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, parent.Leaf, key.Public(), parent.PrivateKey)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	leaf, err := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), err
}

func clusterLibvirtTLSMigrationCA(certPEM string, membership protocol.ClusterMembership) (string, error) {
	_, chain := pem.Decode([]byte(certPEM))
	block, _ := pem.Decode(chain)
	if block == nil {
		return "", errors.New("membership-bound migration CA is missing")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !cert.IsCA || cert.Subject.CommonName != clusterLibvirtTLSCAName(membership) {
		return "", errors.New("migration identity belongs to another cluster membership")
	}
	return string(pem.EncodeToMemory(block)), nil
}

// signClusterLibvirtCSR issues a host identity under this membership's migration CA,
// with the member's dialled host as its only name.
func signClusterLibvirtCSR(state clusterPeerState, csr *x509.CertificateRequest, member protocol.ClusterMember) (string, error) {
	host, err := clusterLibvirtTLSAddress(member)
	if err != nil {
		return "", err
	}
	ca, caPEM, err := clusterLibvirtTLSCA(state)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	cert := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: member.HostID}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(2, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	if ip := net.ParseIP(host); ip != nil {
		cert.IPAddresses = []net.IP{ip}
	} else {
		cert.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, ca.Leaf, csr.PublicKey, ca.PrivateKey)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + caPEM, nil
}

// clusterLibvirtTLSAddress is the bare host of a member's peer origin: its certificate name.
func clusterLibvirtTLSAddress(member protocol.ClusterMember) (string, error) {
	u, err := peerOrigin(member.PeerOrigin)
	if err != nil {
		return "", fmt.Errorf("cluster host %s has no recorded peer origin", member.HostID)
	}
	return u.Hostname(), nil
}

// clusterLibvirtTLSHost is the host for a member's qemu+tls:// and tcp:// migration URIs.
func clusterLibvirtTLSHost(member protocol.ClusterMember) (string, error) {
	host, err := clusterLibvirtTLSAddress(member)
	if err != nil {
		return "", err
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]", nil
	}
	return host, nil
}

// clusterLibvirtTLSWant is what this host's libvirt TLS must match for the membership it
// holds: on a member, the verified authority replica, because its own copy never takes the
// peer origins and joins recorded after it joined. ok is false unless this host is a ready
// host of a cluster with more than one.
func clusterLibvirtTLSWant(s *Store, state clusterPeerState) (want clusterLibvirtTLSRecord, self protocol.ClusterMember, ok bool) {
	membership := maintenanceMembershipFor(s, state.Membership)
	if membership.Valid() != nil {
		return want, self, false
	}
	want.Generation = membership.Generation
	for _, member := range membership.Members {
		if member.Status != "ready" {
			continue
		}
		want.AllowedHostIDs = append(want.AllowedHostIDs, member.HostID)
		if member.HostID == s.State.HostID {
			self, ok = member, true
		}
		if host, err := clusterLibvirtTLSAddress(member); err == nil {
			want.PeerHosts = append(want.PeerHosts, host)
		}
	}
	slices.Sort(want.AllowedHostIDs)
	slices.Sort(want.PeerHosts)
	return want, self, ok && len(want.AllowedHostIDs) > 1
}

// clusterLibvirtTLSCertificate checks that a certificate is this host's current libvirt
// identity: its own subject, issued by the cluster CA it holds now, naming the host its peers
// dial, and matching its key.
func clusterLibvirtTLSCertificate(certPEM, keyPEM, caPEM string, self protocol.ClusterMember) (*x509.Certificate, error) {
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, errors.New("its certificate is missing or does not match its key")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(caPEM)) {
		return nil, errors.New("the cluster CA is unavailable")
	}
	host, err := clusterLibvirtTLSAddress(self)
	if err != nil {
		return nil, err
	}
	leaf := pair.Leaf
	intermediates := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		intermediates.AddCert(cert)
	}
	if leaf.Subject.CommonName != self.HostID {
		return nil, errors.New("its certificate names another host")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return nil, errors.New("its certificate has expired or was not issued by the current cluster CA")
	}
	if leaf.VerifyHostname(host) != nil {
		return nil, fmt.Errorf("its certificate does not name its peer host %s", host)
	}
	return leaf, nil
}

// EnsureClusterLibvirtTLS brings this host's libvirt TLS transport in line with its cluster
// membership. On a ready host of a multi-host cluster it renews the certificate when it is
// missing, near expiry, from another CA or names another host, then installs it with the
// current members as the only allowed clients and sources. Elsewhere it turns off what it
// turned on before.
func EnsureClusterLibvirtTLS(ctx context.Context, s *Store) error {
	clusterLibvirtTLSMu.Lock()
	defer clusterLibvirtTLSMu.Unlock()
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return err
	}
	applied, err := loadClusterLibvirtTLS(s)
	if err != nil {
		return err
	}
	want, self, ok := clusterLibvirtTLSWant(s, state)
	if !ok {
		if applied == nil {
			return nil
		}
		if err := disableLibvirtTLS(ctx); err != nil {
			return err
		}
		if err := os.Remove(clusterLibvirtTLSStatePath(s)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	want.BootID, err = clusterLibvirtTLSBootID()
	if err != nil || want.BootID == "" {
		return errors.New("cannot establish this boot's migration TLS readiness")
	}
	if applied != nil {
		want.CertificatePEM, want.KeyPEM = applied.CertificatePEM, applied.KeyPEM
	}
	_, membershipErr := clusterLibvirtTLSMigrationCA(want.CertificatePEM, maintenanceMembershipFor(s, state.Membership))
	if leaf, err := clusterLibvirtTLSCertificate(want.CertificatePEM, want.KeyPEM, state.CAPEM, self); err != nil || membershipErr != nil || time.Until(leaf.NotAfter) < clusterLibvirtTLSRenewBefore {
		if want.CertificatePEM, want.KeyPEM, err = issueClusterLibvirtTLS(ctx, s, state, self); err != nil {
			return err
		}
	}
	migrationCA, err := clusterLibvirtTLSMigrationCA(want.CertificatePEM, maintenanceMembershipFor(s, state.Membership))
	if err != nil {
		return err
	}
	peers, err := resolveClusterLibvirtTLS(ctx, want.PeerHosts)
	if err != nil {
		return err
	}
	b, err := json.Marshal(want)
	if err != nil {
		return err
	}
	// A failed runtime reinstall invalidates even an earlier successful receipt.
	pending := want
	pending.Pending = true
	if pendingBytes, err := json.Marshal(pending); err != nil {
		return err
	} else if err = vmhost.AtomicWrite(clusterLibvirtTLSStatePath(s), pendingBytes, 0600); err != nil {
		return err
	}
	if err := ensureLibvirtTLS(ctx, vmhost.LibvirtTLS{CAPEM: migrationCA, CertificatePEM: want.CertificatePEM, KeyPEM: want.KeyPEM, AllowedHostIDs: want.AllowedHostIDs, PeerAddresses: peers}); err != nil {
		return err
	}
	return vmhost.AtomicWrite(clusterLibvirtTLSStatePath(s), b, 0600)
}

// issueClusterLibvirtTLS makes a new key here and has it certified: by its own CA on the
// master, by the master over the cluster's mTLS on a member.
func issueClusterLibvirtTLS(ctx context.Context, s *Store, state clusterPeerState, self protocol.ClusterMember) (string, string, error) {
	keyPEM, csrPEM, err := peerKeyCSR(self.HostID)
	if err != nil {
		return "", "", err
	}
	var certPEM string
	if state.Membership.MasterHostID == s.State.HostID {
		csr, err := parsePeerCSR(csrPEM, self.HostID)
		if err != nil {
			return "", "", err
		}
		certPEM, err = signClusterLibvirtCSR(state, csr, self)
		if err != nil {
			return "", "", err
		}
	} else if certPEM, err = requestClusterLibvirtTLS(ctx, s, state.CAPEM, csrPEM); err != nil {
		return "", "", err
	}
	// The master names this host from its own record; until this host holds the same
	// record the certificate is not installed.
	if _, err := clusterLibvirtTLSCertificate(certPEM, keyPEM, state.CAPEM, self); err != nil {
		return "", "", fmt.Errorf("libvirt TLS certificate from the cluster master: %w", err)
	}
	return certPEM, keyPEM, nil
}

func requestClusterLibvirtTLS(ctx context.Context, s *Store, caPEM, csrPEM string) (string, error) {
	master, err := ClusterMasterURL(s)
	if err != nil {
		return "", err
	}
	client, err := ClusterPeerClient(s, master)
	if err != nil {
		return "", err
	}
	defer client.CloseIdleConnections()
	body, _ := json.Marshal(map[string]string{"csr_pem": csrPEM})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(master, "/")+clusterLibvirtTLSPath, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("cluster master refused the libvirt TLS certificate: status %d", response.StatusCode)
	}
	var reply clusterLibvirtTLSReply
	if err := json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(&reply); err != nil {
		return "", errors.New("invalid libvirt TLS certificate reply")
	}
	if reply.CAPEM != caPEM {
		return "", errors.New("cluster master answered with another cluster CA")
	}
	return reply.CertificatePEM, nil
}

// resolveClusterLibvirtTLSPeers turns peer hosts into the addresses the firewall admits.
func resolveClusterLibvirtTLSPeers(ctx context.Context, hosts []string) ([]netip.Addr, error) {
	var peers []netip.Addr
	for _, host := range hosts {
		if addr, err := netip.ParseAddr(host); err == nil {
			peers = append(peers, addr.Unmap())
			continue
		}
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("resolve cluster host %s: %w", host, err)
		}
		for _, addr := range addrs {
			peers = append(peers, addr.Unmap())
		}
	}
	// Hosts may share an address (or a name may repeat one); nft refuses duplicate elements.
	slices.SortFunc(peers, netip.Addr.Compare)
	return slices.Compact(peers), nil
}

// ensureClusterLibvirtTLSReady installs what this host's current membership needs before a live
// move checks it, so a move right after a join, a restart or a peer address change does not
// wait for the next periodic pass.
func ensureClusterLibvirtTLSReady(ctx context.Context, s *Store) error {
	installErr := EnsureClusterLibvirtTLS(ctx, s)
	if err := clusterLibvirtTLSReady(s); err != nil {
		return errors.Join(err, installErr)
	}
	return nil
}

// clusterLibvirtTLSReady is nil only when the libvirt identity and allow-list installed on
// this host match the membership it holds now.
func clusterLibvirtTLSReady(s *Store) error {
	notReady := func(reason string) error {
		return fmt.Errorf("libvirt TLS is not ready on host %s: %s", s.State.HostID, reason)
	}
	clusterLibvirtTLSMu.Lock()
	defer clusterLibvirtTLSMu.Unlock()
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return notReady(err.Error())
	}
	want, self, ok := clusterLibvirtTLSWant(s, state)
	if !ok {
		return notReady("it is not a ready host of a multi-host cluster")
	}
	bootID, bootErr := clusterLibvirtTLSBootID()
	if bootErr != nil || bootID == "" {
		return notReady("the current boot identity is unavailable")
	}
	applied, err := loadClusterLibvirtTLS(s)
	switch {
	case err != nil:
		return notReady(err.Error())
	case applied == nil:
		return notReady("its certificate has not been installed yet")
	case applied.Pending:
		return notReady("its last installation did not finish; Core retries it on its next pass")
	case applied.BootID != bootID:
		return notReady("its runtime installation belongs to a previous boot")
	case applied.Generation != want.Generation || !slices.Equal(applied.AllowedHostIDs, want.AllowedHostIDs) || !slices.Equal(applied.PeerHosts, want.PeerHosts):
		return notReady("its allow-list was installed for another cluster membership; Core updates it on its next pass")
	}
	if _, err := clusterLibvirtTLSMigrationCA(applied.CertificatePEM, maintenanceMembershipFor(s, state.Membership)); err != nil {
		return notReady(err.Error())
	}
	if _, err := clusterLibvirtTLSCertificate(applied.CertificatePEM, applied.KeyPEM, state.CAPEM, self); err != nil {
		return notReady(err.Error())
	}
	return nil
}

func clusterLibvirtTLSStatePath(s *Store) string {
	return filepath.Join(s.dir, clusterLibvirtTLSStateFile)
}

func loadClusterLibvirtTLS(s *Store) (*clusterLibvirtTLSRecord, error) {
	b, err := os.ReadFile(clusterLibvirtTLSStatePath(s))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var record clusterLibvirtTLSRecord
	if err := json.Unmarshal(b, &record); err != nil {
		return nil, fmt.Errorf("invalid libvirt TLS state: %w", err)
	}
	return &record, nil
}
