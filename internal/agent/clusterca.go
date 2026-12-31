// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const clusterPeerStateFile = "cluster/peer.json"

// A single agent process owns an agent state directory. This lock additionally serializes
// peer HTTP handlers, whose requests can arrive concurrently in that process.
var clusterPeerMu sync.Mutex

type clusterPeerState struct {
	CAPEM, CAKeyPEM, CertificatePEM, KeyPEM string
	PendingKeyPEM, PendingCSRPEM            string
	MasterURL                               string
	PendingPeerOrigin                       string
	PendingRehome                           *clusterRehome
	PendingJoin                             *clusterPendingJoin
	PendingBondJoin                         *pendingBondJoin
	SourceBondJoin                          *sourceBondJoin
	Membership                              protocol.ClusterMembership
	Offers                                  map[string]clusterJoinOffer
	// AuthorityGeneration is the cluster master's own monotonic counter for the signed
	// authority replica it pushes to its members, and AuthorityDigest the content it last
	// numbered. It is persisted before any replica is pushed, so it never goes backwards
	// after a crash; generations may skip. A member leaves both empty.
	AuthorityGeneration uint64
	AuthorityDigest     string
	// BackupActiveRoot names a complete, versioned backup store tree. Promotion sets
	// it in the same atomic peer-state write that makes this host master.
	BackupActiveRoot string
	// Transfer persists the freeze and handoff across restarts and Controller loss.
	// The freeze blocks new grants during transfer. Once this host signs away authority,
	// it cannot write under that generation, preventing two writers.
	Transfer *clusterTransferRecord
	// Restricted is this host's own durable refusal to act on cluster authority once it has
	// found a higher authority elsewhere. It is read by Core alone, including by the libvirt
	// start hook, so it holds through a reboot and through the complete loss of the Controller.
	Restricted *clusterRestrictedRecord
	// SilentSince is each member's current run of unanswered authority replica pushes. The master
	// keeps it so the grace before it records a member behind survives a restart; an answer drops it.
	SilentSince map[string]clusterMemberSilence
	// AppsSwarmEver records that this host has started or joined an applications Swarm, so
	// recovery waits for silent hosts only after a Swarm has existed.
	AppsSwarmEver bool `json:"apps_swarm_ever,omitempty"`
}

// clusterMemberSilence is when a run of unanswered pushes began and when one last went unanswered.
type clusterMemberSilence struct{ Since, Last time.Time }

type clusterRehome struct {
	ClusterID, ClusterName string
	BondSourceClusterID    string
	RetainedBonds          []protocol.BondRegistration
}

type clusterJoinOffer struct {
	Digest, ClusterID, Master, HostID, CSRHash string
	CertificatePEM                             string
	RecoveryAdmission                          string
	Expires                                    time.Time
}

func clusterStatePath(s *Store) string { return filepath.Join(s.dir, clusterPeerStateFile) }

func loadClusterPeer(s *Store) (clusterPeerState, error) {
	var state clusterPeerState
	b, err := os.ReadFile(clusterStatePath(s))
	if os.IsNotExist(err) {
		state.Offers = map[string]clusterJoinOffer{}
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if err = json.Unmarshal(b, &state); err != nil {
		return state, fmt.Errorf("invalid cluster peer state: %w", err)
	}
	if state.Offers == nil {
		state.Offers = map[string]clusterJoinOffer{}
	}
	return state, nil
}

func saveClusterPeer(s *Store, state clusterPeerState) error {
	b, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return vmhost.AtomicWrite(clusterStatePath(s), b, 0600)
}

func newClusterCA(master string) (caPEM, keyPEM, certPEM, hostKeyPEM string, err error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return
	}
	now := time.Now().UTC()
	ca := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "Nex cluster " + master}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return
	}
	caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyDER, err := x509.MarshalPKCS8PrivateKey(caKey)
	if err != nil {
		return
	}
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	hostKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		err = e
		return
	}
	hostDER, e := x509.MarshalPKCS8PrivateKey(hostKey)
	if e != nil {
		err = e
		return
	}
	hostKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: hostDER}))
	host := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: master}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(2, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	hostCert, e := x509.CreateCertificate(rand.Reader, host, ca, &hostKey.PublicKey, caKey)
	if e != nil {
		err = e
		return
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: hostCert}))
	return
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		panic(err)
	}
	return n
}

func certificateHash(certPEM string) (string, error) {
	b, _ := pem.Decode([]byte(certPEM))
	if b == nil || b.Type != "CERTIFICATE" {
		return "", errors.New("invalid certificate")
	}
	return fmt.Sprintf("%x", sha256.Sum256(b.Bytes)), nil
}

// clusterTLSConfig runs for every peer handshake, so it must not wait on clusterPeerMu: holders of
// that mutex can be blocked on storage or libvirt. saveClusterPeer renames a complete file into
// place, so an unlocked read sees a whole state.
func clusterTLSConfig(s *Store) (*tls.Config, error) {
	state, err := loadClusterPeer(s)
	if err != nil {
		return nil, err
	}
	if state.CertificatePEM == "" || state.KeyPEM == "" || state.CAPEM == "" {
		return nil, errors.New("cluster peer identity is unavailable")
	}
	cert, err := tls.X509KeyPair([]byte(state.CertificatePEM), []byte(state.KeyPEM))
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(state.CAPEM)) {
		return nil, errors.New("invalid cluster CA")
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots}, nil
}

// ClusterPeerTLSConfig is the TLS configuration for a cluster peer listener. It requests and
// verifies a peer certificate when one exists; the one-time join endpoint permits an
// unauthenticated capability preflight and requires an unredeemed offer for admission.
func ClusterPeerTLSConfig(s *Store) (*tls.Config, error) { return clusterTLSConfig(s) }
