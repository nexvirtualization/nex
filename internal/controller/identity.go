// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/nexvirtualization/nex/internal/protocol"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"
)

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func loadAuthority(dir string) (*authority, error) {
	certPath, keyPath := filepath.Join(dir, "host-ca.pem"), filepath.Join(dir, "host-ca-key.pem")
	certPEM, err := os.ReadFile(certPath)
	if os.IsNotExist(err) {
		if _, e := os.Stat(keyPath); !os.IsNotExist(e) {
			return nil, errors.New("host CA certificate missing but key exists; restore matching identity")
		}
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			return nil, e
		}
		serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Nex host identity CA"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
		der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if e != nil {
			return nil, e
		}
		keyDER, e := x509.MarshalECPrivateKey(key)
		if e != nil {
			return nil, e
		}
		if e = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); e != nil {
			return nil, e
		}
		certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		if e = os.WriteFile(certPath, certPEM, 0600); e != nil {
			return nil, e
		}
	} else if err != nil {
		return nil, err
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("unsupported CA key")
	}
	return &authority{cert, key, string(certPEM)}, nil
}
func (c *Controller) TLSConfig() *tls.Config {
	// Advertise HTTP/2 for multiplexed browser/API requests alongside HTTP/1.1;
	// browsers automatically use HTTP/1.1 for WebSocket upgrades (no Extended CONNECT),
	// and host console/stats tunnels explicitly request http/1.1 in ALPN.
	return &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequestClientCert, NextProtos: []string{"h2", "http/1.1"}}
}
func (c *Controller) issue(csrPEM, hostID string) (string, string, error) {
	block, rest := pem.Decode([]byte(csrPEM))
	if block == nil || len(rest) > 0 || block.Type != "CERTIFICATE REQUEST" {
		return "", "", errors.New("invalid CSR")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return "", "", errors.New("invalid CSR signature")
	}
	switch key := csr.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if key.Curve != elliptic.P256() {
			return "", "", errors.New("P-256 host key required")
		}
	default:
		return "", "", errors.New("P-256 host key required")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", err
	}
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: hostID}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(90 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.ca.cert, csr.PublicKey, c.ca.key)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), serial.String(), nil
}

// clusterIdentityHeldRefusal is the enrollment refusal a cluster member gets while its cluster master
// has not yet told this Controller that the member is ready. It is a normal, documented wait
// during a Controller replacement, so the add-host route recognises it by name and answers a
// retryable conflict instead of a transport failure.
const clusterIdentityHeldRefusal = "cluster identity is held; the cluster master has not reported this ready member"

func (c *Controller) enroll(w http.ResponseWriter, r *http.Request) {
	var v protocol.EnrollRequest
	if !decodeHost(w, r, &v, 1<<20) {
		return
	}
	if v.Version != protocol.Version {
		fail(w, 409, "unsupported protocol version")
		return
	}
	if !nameValid(v.Hostname) {
		fail(w, 400, "hostname required")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	var site, host string
	var expiry int64
	var csr, response sql.NullString
	err = tx.QueryRow("SELECT site_id,host_id,expires,csr,response FROM tokens WHERE hash=?", digest(v.Token)).Scan(&site, &host, &expiry, &csr, &response)
	if err != nil {
		fail(w, 401, "enrollment token invalid or expired")
		return
	}
	if csr.Valid {
		if csr.String != digest(v.CSRPEM) {
			fail(w, 409, "enrollment token already consumed")
			return
		}
		var previous protocol.EnrollResponse
		if json.Unmarshal([]byte(response.String), &previous) != nil {
			fail(w, 500, "enrollment response unavailable")
			return
		}
		// A consumed token only recovers its exact committed response, even after token
		// expiry. Revocation or certificate expiry still ends access to that identity.
		var valid int
		if tx.QueryRow("SELECT count(*) FROM certificates c JOIN hosts h ON h.id=c.host_id WHERE c.host_id=? AND c.csr=? AND c.pem=? AND c.expires>? AND h.revoked=0", previous.HostID, csr.String, previous.CertificatePEM, time.Now().Unix()).Scan(&valid) != nil || valid != 1 {
			fail(w, 401, "host identity revoked or expired")
			return
		}
		write(w, 200, previous)
		return
	}
	if expiry < time.Now().Unix() {
		fail(w, 401, "enrollment token invalid or expired")
		return
	}
	// Identity is host-owned: the host presents the host and cluster identity it generated and
	// keeps, and any Controller adopts it unchanged. A token bound to a revoked host
	// re-issues that host's credential and keeps its cluster; only that path may reuse a host ID
	// already on record with credentials, so a token holder cannot claim an active host.
	// A credential-free Core mirror may be adopted from accepted membership below.
	if (v.HostID != "" && !identityValid(v.HostID)) || (v.ClusterID != "" && !identityValid(v.ClusterID)) || (v.ClusterName != "" && !nameValid(v.ClusterName)) {
		fail(w, 400, "host_id and cluster_id must be UUIDs and cluster_name a name")
		return
	}
	var cluster, clusterName string
	fresh := host == ""
	// A token bound to a host this Controller has no record of is a handover token: the cluster
	// master asked that member to come across, so it enrolls afresh as that host and only into
	// the cluster its master already reports here. Any other holder presenting it is refused.
	bound := false
	if !fresh {
		var known int
		if bound = tx.QueryRow("SELECT count(*) FROM hosts WHERE id=?", host).Scan(&known) == nil && (known == 0 || c.adoptableCorePlaceholder(tx, site, v.ClusterID, host)); bound {
			if v.HostID != host {
				fail(w, 409, "enrollment token is bound to another host")
				return
			}
			fresh = true
		}
	}
	if fresh {
		if v.HostID == "" || v.ClusterID == "" {
			fail(w, 400, "host_id and cluster_id are required")
			return
		}
		host, cluster, clusterName = v.HostID, v.ClusterID, v.ClusterName
		if clusterName == "" {
			clusterName = v.Hostname
		}
		// The same key is the same host: a retry after a lost response, even with a new
		// token from the same site, gets the credential already recorded instead of a
		// duplicate or a refusal. A token from another site enrolls afresh under its own site.
		previous := protocol.EnrollResponse{CAPEM: c.ca.pem}
		if tx.QueryRow("SELECT c.host_id,h.cluster_id,p.name,c.pem FROM certificates c JOIN hosts h ON h.id=c.host_id JOIN clusters p ON p.id=h.cluster_id WHERE c.csr=? AND c.expires>? AND h.revoked=0 AND p.site_id=?", digest(v.CSRPEM), time.Now().Unix(), site).Scan(&previous.HostID, &previous.ClusterID, &previous.ClusterName, &previous.CertificatePEM) == nil {
			if (v.HostID != "" && v.HostID != previous.HostID) || (v.ClusterID != "" && v.ClusterID != previous.ClusterID) {
				fail(w, 409, "presented identity does not match the host holding this key")
				return
			}
			b, _ := json.Marshal(previous)
			if _, err = tx.Exec("UPDATE tokens SET csr=?,response=?,host_id=? WHERE hash=?", digest(v.CSRPEM), string(b), previous.HostID, digest(v.Token)); err != nil || c.audit(tx, "host:"+previous.HostID, "", "host.enroll", previous.HostID) != nil || tx.Commit() != nil {
				fail(w, 500, "the Controller could not save the enrollment")
				return
			}
			write(w, 200, previous)
			return
		}
		var n int
		if tx.QueryRow("SELECT count(*) FROM hosts WHERE id=?", host).Scan(&n) != nil || n != 0 && !c.adoptableCorePlaceholder(tx, site, cluster, host) {
			fail(w, 409, "host identity already enrolled; revoke it and use a token targeting that host")
			return
		}
		if tx.QueryRow("SELECT count(*) FROM clusters WHERE id=?", cluster).Scan(&n) != nil {
			fail(w, 500, "cluster lookup failed")
			return
		}
		if bound && n == 0 {
			fail(w, 409, clusterIdentityHeldRefusal)
			return
		}
		if n != 0 {
			if !c.coreReportedClusterMember(tx, site, cluster, host) {
				fail(w, 409, clusterIdentityHeldRefusal)
				return
			}
			if tx.QueryRow("SELECT name FROM clusters WHERE id=?", cluster).Scan(&clusterName) != nil {
				fail(w, 500, "cluster name lookup failed")
				return
			}
			fresh = false // The master Core already owns this cluster's durable identity.
		}
	} else {
		var revoked bool
		if tx.QueryRow("SELECT h.revoked,h.cluster_id,p.name FROM hosts h JOIN clusters p ON p.id=h.cluster_id WHERE h.id=? AND p.site_id=?", host, site).Scan(&revoked, &cluster, &clusterName) != nil || !revoked {
			fail(w, 409, "replacement host must still be revoked")
			return
		}
		if v.HostID != "" && v.HostID != host {
			fail(w, 409, "presented identity does not match the host this token replaces")
			return
		}
		if v.ClusterID != "" && v.ClusterID != cluster {
			// The revoked host may have completed a join while it could not report here.
			// A token alone cannot change its cluster: the destination master must have
			// reported this exact host as ready in the same site.
			if !c.coreMasterReportedClusterMember(tx, site, v.ClusterID, host) {
				fail(w, 409, "presented identity does not match the host this token replaces")
				return
			}
			cluster = v.ClusterID
			if err = tx.QueryRow("SELECT name FROM clusters WHERE id=? AND site_id=?", cluster, site).Scan(&clusterName); err != nil {
				fail(w, 500, "cluster name lookup failed")
				return
			}
		}
	}
	cert, serial, err := c.issue(v.CSRPEM, host)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if fresh {
		if _, err = tx.Exec("INSERT INTO clusters(id,site_id,name,master_host_id) VALUES(?,?,?,?)", cluster, site, clusterName, host); err != nil || c.audit(tx, "host:"+host, "", "cluster.create", cluster) != nil {
			fail(w, 500, "the Controller could not save the cluster")
			return
		}
	}
	_, err = tx.Exec("INSERT INTO hosts(id,cluster_id,hostname) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET cluster_id=excluded.cluster_id,revoked=0,hostname=excluded.hostname,sequence=0,last_seen=NULL,inventory=NULL", host, cluster, v.Hostname)
	if err != nil {
		fail(w, 500, "the Controller could not save the host")
		return
	}
	// A recorded master enrolling late (the cluster's own record named it while it was away)
	// takes back the mirror rows another host held meanwhile.
	var master string
	if err = tx.QueryRow("SELECT master_host_id FROM clusters WHERE id=?", cluster).Scan(&master); err != nil || (master == host && rekeyClusterMirrors(tx, cluster, host) != nil) {
		fail(w, 500, "cluster mirror storage failed")
		return
	}
	if _, err = tx.Exec("DELETE FROM certificates WHERE host_id=?", host); err != nil {
		fail(w, 500, "certificate storage failed")
		return
	}
	if _, err = tx.Exec("INSERT INTO certificates VALUES(?,?,?,?,?)", serial, host, digest(v.CSRPEM), cert, time.Now().Add(90*24*time.Hour).Unix()); err != nil {
		fail(w, 500, "certificate storage failed")
		return
	}
	out := protocol.EnrollResponse{HostID: host, ClusterID: cluster, ClusterName: clusterName, CertificatePEM: cert, CAPEM: c.ca.pem}
	b, _ := json.Marshal(out)
	if _, err = tx.Exec("UPDATE tokens SET csr=?,response=?,host_id=? WHERE hash=?", digest(v.CSRPEM), string(b), host, digest(v.Token)); err != nil || c.audit(tx, "host:"+host, "", "host.enroll", host) != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the enrollment")
		return
	}
	c.mu.Lock()
	delete(c.seen, host)
	delete(c.hostUsage, host)
	delete(c.membershipSeen, host)
	c.mu.Unlock()
	write(w, 200, out)
}

// adoptableCorePlaceholder distinguishes a passive master-reported mirror from a host
// with a credential or revocation. A token cannot resurrect a revoked host,
// cross a site/cluster boundary, or bypass accepted Core membership.
func (c *Controller) adoptableCorePlaceholder(tx *sql.Tx, site, cluster, host string) bool {
	var master string
	if tx.QueryRow("SELECT p.master_host_id FROM hosts h JOIN clusters p ON p.id=h.cluster_id WHERE h.id=? AND h.cluster_id=? AND p.site_id=? AND h.revoked=0 AND NOT EXISTS (SELECT 1 FROM certificates c WHERE c.host_id=h.id)", host, cluster, site).Scan(&master) != nil {
		return false
	}
	c.mu.Lock()
	membershipSeen := c.membershipSeen[master]
	c.mu.Unlock()
	return !membershipSeen.IsZero() && time.Since(membershipSeen) <= c.cfg.StaleAfter &&
		c.coreReportedClusterMember(tx, site, cluster, host)
}

// coreReportedClusterMember allows a new Controller to adopt a peer only after its
// already-enrolled master has reported the Core-owned membership record.  The database
// copy is a disposable inventory projection, never an authority to add or retain members.
func (c *Controller) coreReportedClusterMember(tx *sql.Tx, site, cluster, host string) bool {
	var master string
	if tx.QueryRow("SELECT master_host_id FROM clusters WHERE id=? AND site_id=?", cluster, site).Scan(&master) != nil {
		return false
	}
	membership, lookupErr := clusterMembershipProjection(tx, cluster)
	if lookupErr != nil {
		return false
	}
	var raw sql.NullString
	var revoked bool
	switch err := tx.QueryRow("SELECT revoked,inventory FROM hosts WHERE id=?", master).Scan(&revoked, &raw); {
	case err == sql.ErrNoRows:
		// A recorded master that never enrolled here: the cluster's record as its enrolled
		// hosts reported it is the only evidence there is (see adoptReportedMaster).
		if membership == nil {
			if membership, err = clusterRecordNaming(tx, cluster, master); err != nil {
				return false
			}
		}
	case err != nil || revoked:
		return false
	default:
		if membership == nil {
			var inventory protocol.Inventory
			if raw.Valid && json.Unmarshal([]byte(raw.String), &inventory) == nil {
				membership = reportedMembership(inventory)
			}
		}
	}
	if membership == nil {
		return false
	}
	// The recorded master's own report is the evidence, and it settles two cases: it names
	// itself master, or it names the host now presenting this cluster identity. The second is a
	// replacement Controller where a member reconnected first and so holds the cluster row it
	// created: its report is the cluster's own record that the host enrolling now is the master,
	// and adoptReportedMaster moves the row once that master reports for itself.
	if membership.Valid() != nil || membership.ClusterID != cluster || (membership.MasterHostID != master && membership.MasterHostID != host) {
		return false
	}
	for _, member := range membership.Members {
		if member.HostID == host && member.Status == "ready" {
			return true
		}
	}
	return false
}

// Replacing an existing identity into another cluster requires a report from that cluster's
// enrolled master, not only a member's claim or a recorded master that is absent here.
func (c *Controller) coreMasterReportedClusterMember(tx *sql.Tx, site, cluster, host string) bool {
	if !c.coreReportedClusterMember(tx, site, cluster, host) {
		return false
	}
	var master, raw string
	if tx.QueryRow("SELECT h.id,h.inventory FROM clusters p JOIN hosts h ON h.id=p.master_host_id AND h.cluster_id=p.id WHERE p.id=? AND p.site_id=? AND h.revoked=0 AND h.inventory IS NOT NULL", cluster, site).Scan(&master, &raw) != nil {
		return false
	}
	if c.managedHost(tx, cluster, master) != nil {
		return false
	}
	c.mu.Lock()
	membershipSeen := c.membershipSeen[master]
	c.mu.Unlock()
	if membershipSeen.IsZero() || time.Since(membershipSeen) > c.cfg.StaleAfter {
		return false
	}
	var inventory protocol.Inventory
	if json.Unmarshal([]byte(raw), &inventory) != nil {
		return false
	}
	membership := reportedMembership(inventory)
	if membership == nil || membership.Valid() != nil || membership.ClusterID != cluster || membership.MasterHostID != master {
		return false
	}
	for _, member := range membership.Members {
		if member.HostID == host && member.Status == "ready" {
			return true
		}
	}
	return false
}

// adoptReportedClusterAssignment moves an already-enrolled peer's disposable Controller
// projection only after the destination master has reported it as a ready Core member.
// Joining never deletes the peer's existing journal mirrors; its next report reprojects
// them under the Core-owned cluster identity.
func (c *Controller) adoptReportedClusterAssignment(tx *sql.Tx, host string, inventory *protocol.Inventory) error {
	if inventory == nil || inventory.Managed == nil || inventory.Managed.Membership == nil {
		return nil
	}
	membership := inventory.Managed.Membership
	if membership.Valid() != nil || membership.MasterHostID == host {
		return nil
	}
	ready := false
	for _, member := range membership.Members {
		ready = ready || member.HostID == host && member.Status == "ready"
	}
	if !ready {
		return nil
	}
	var site, current string
	if err := tx.QueryRow("SELECT p.site_id,h.cluster_id FROM hosts h JOIN clusters p ON p.id=h.cluster_id WHERE h.id=?", host).Scan(&site, &current); err != nil {
		return err
	}
	if current != membership.ClusterID && c.coreReportedClusterMember(tx, site, membership.ClusterID, host) {
		_, err := tx.Exec("UPDATE hosts SET cluster_id=? WHERE id=?", membership.ClusterID, host)
		return err
	}
	return nil
}

// clusterResourceKinds are the rows that define a resource rather than record a request: one Core
// has not reprojected keeps its cluster.
var clusterResourceKinds = []string{"vm-create", "storage-register", "network-register", "iso-import", "bond-create"}

// cleanupJoinedAutoCluster removes the clusters this host was the recorded master of once Core
// reports it a ready member of another cluster and no host row names them: nothing reports them
// any more. A master that stops reporting keeps its host row, so its cluster stays. So does one
// whose recorded membership names another member not ejected, which may not have enrolled here
// yet, or that still holds an operation not yet settled, another host's record, a Controller
// appliance or a resource definition Core has not reprojected; a failed, unapplied storage request
// is only history. This host's settled requests are replay history: they follow the host, with their
// original commands and payloads, and the empty cluster goes.
func (c *Controller) cleanupJoinedAutoCluster(tx *sql.Tx, host string, inventory *protocol.Inventory) error {
	if inventory == nil || inventory.Managed == nil || inventory.Managed.Membership == nil {
		return nil
	}
	membership := inventory.Managed.Membership
	if membership.Valid() != nil || membership.MasterHostID == host {
		return nil
	}
	var site, current string
	if err := tx.QueryRow("SELECT p.site_id,h.cluster_id FROM hosts h JOIN clusters p ON p.id=h.cluster_id WHERE h.id=?", host).Scan(&site, &current); err != nil || current != membership.ClusterID || !c.coreReportedClusterMember(tx, site, membership.ClusterID, host) {
		return err
	}
	rows, err := tx.Query(`SELECT id,name FROM clusters p WHERE master_host_id=?1 AND site_id=?2 AND id<>?3
		AND NOT EXISTS (SELECT 1 FROM hosts h WHERE h.cluster_id=p.id) AND NOT EXISTS (SELECT 1 FROM appliances a WHERE a.cluster_id=p.id)
		AND NOT EXISTS (SELECT 1 FROM json_each(p.membership,'$.members') m WHERE json_extract(m.value,'$.host_id')<>?1 AND json_extract(m.value,'$.status')<>'ejected')`, host, site, current)
	if err != nil {
		return err
	}
	formers := map[string]string{}
	for rows.Next() {
		var id, name string
		if err = rows.Scan(&id, &name); err != nil {
			rows.Close()
			return err
		}
		formers[id] = name
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for id, name := range formers {
		history, err := c.joinedClusterHistory(tx, host, id)
		if err != nil {
			return err
		}
		if !history {
			continue
		}
		if _, err = tx.Exec("UPDATE managed_resources SET cluster_id=? WHERE cluster_id=? AND host_id=?", current, id, host); err != nil {
			return err
		}
		if _, err = tx.Exec("DELETE FROM clusters WHERE id=?", id); err != nil {
			return err
		}
		if err = c.auditWithDetail(tx, "host:"+host, "", "cluster.remove", id, fmt.Sprintf("empty former cluster %q (%s); its master joined cluster %s", name, id, current)); err != nil {
			return err
		}
	}
	return nil
}

// joinedClusterHistory reports whether every row cluster still holds is this host's settled
// request history (see cleanupJoinedAutoCluster).
func (c *Controller) joinedClusterHistory(tx *sql.Tx, host, cluster string) (bool, error) {
	var resources int
	if err := tx.QueryRow("SELECT count(*) FROM managed_resources WHERE cluster_id=?", cluster).Scan(&resources); err != nil {
		return false, err
	}
	rows, err := tx.Query("SELECT r.id,r.kind,o.id,o.status FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.cluster_id=? AND r.host_id=? AND o.host_id=? AND o.kind=r.kind", cluster, host, host)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	history := 0
	for rows.Next() {
		var rowID, kind, operation, status string
		if err = rows.Scan(&rowID, &kind, &operation, &status); err != nil {
			return false, err
		}
		// A settled storage request is replay history: a repository Core applied has its own row.
		unapplied := kind == "storage-register" && rowID == "pending-storage-"+operation
		if status != "succeeded" && status != "failed" || slices.Contains(clusterResourceKinds, kind) && !unapplied {
			return false, nil
		}
		history++
	}
	return history == resources, rows.Err()
}

// identityValid accepts a host-generated lowercase UUID or a 64-hex ID issued by an earlier
// Controller to a host that keeps and re-presents it.
var identityValid = regexp.MustCompile(`^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{64})$`).MatchString

// certificateOverlap is how long an older host certificate stays valid after its replacement
// first authenticates, so requests already in flight with it can finish.
const certificateOverlap = 10 * time.Minute

type agentHandler func(http.ResponseWriter, *http.Request, string)

func (c *Controller) agent(next agentHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			fail(w, 401, "host certificate required")
			return
		}
		cert := r.TLS.PeerCertificates[0]
		roots := x509.NewCertPool()
		roots.AddCert(c.ca.cert)
		if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			fail(w, 401, "invalid host certificate")
			return
		}
		var host string
		var replacesOlder bool
		serial, now := cert.SerialNumber.String(), time.Now()
		cutoff := now.Add(certificateOverlap).Unix()
		err := c.db.QueryRow("SELECT certificates.host_id,EXISTS(SELECT 1 FROM certificates older WHERE older.host_id=certificates.host_id AND older.rowid<certificates.rowid AND older.expires>?) FROM certificates JOIN hosts ON hosts.id=certificates.host_id WHERE serial=? AND expires>? AND revoked=0", cutoff, serial, now.Unix()).Scan(&host, &replacesOlder)
		if err != nil || cert.Subject.CommonName != host {
			fail(w, 401, "host identity revoked or expired")
			return
		}
		// The host has proved it holds this certificate, so older ones may now end. A failed
		// update is retried by the next request; it only leaves the old certificate valid longer.
		if replacesOlder {
			if _, err = c.db.Exec("UPDATE certificates SET expires=? WHERE host_id=? AND rowid<(SELECT rowid FROM certificates WHERE serial=?) AND expires>?", cutoff, host, serial, cutoff); err != nil {
				log.Printf("host %s: older certificates not shortened: %v", host, err)
			}
		}
		next(w, r, host)
	}
}
func (c *Controller) rotate(w http.ResponseWriter, r *http.Request, host string) {
	var v protocol.RotateRequest
	if !decodeHost(w, r, &v, 1<<20) {
		return
	}
	if v.Version != protocol.Version {
		fail(w, 409, "unsupported protocol version")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if !transactionIdentity(tx, r, host) {
		fail(w, 401, "host credential no longer valid")
		return
	}
	var cert string
	err = tx.QueryRow("SELECT pem FROM certificates WHERE host_id=? AND csr=? AND expires>?", host, digest(v.CSRPEM), time.Now().Unix()).Scan(&cert)
	if err == nil {
		write(w, 200, protocol.EnrollResponse{HostID: host, CertificatePEM: cert, CAPEM: c.ca.pem})
		return
	}
	cert, serial, err := c.issue(v.CSRPEM, host)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	// The old certificate keeps its own expiry: a reply lost in an outage must not lock the
	// host out. agent() shortens it when this certificate first authenticates.
	if _, err = tx.Exec("INSERT INTO certificates VALUES(?,?,?,?,?)", serial, host, digest(v.CSRPEM), cert, time.Now().Add(90*24*time.Hour).Unix()); err != nil || c.audit(tx, "host:"+host, "", "host.rotate", host) != nil || tx.Commit() != nil {
		fail(w, 500, "rotation storage failed")
		return
	}
	write(w, 200, protocol.EnrollResponse{HostID: host, CertificatePEM: cert, CAPEM: c.ca.pem})
}
func (c *Controller) report(w http.ResponseWriter, r *http.Request, host string) {
	var v protocol.ReportRequest
	if !decodeHost(w, r, &v, 16<<20) {
		return
	}
	if v.Version != protocol.Version {
		fail(w, 409, "unsupported protocol version")
		return
	}
	if v.Inventory != nil {
		if u := v.Inventory.CurrentUsage; u != nil && (!validUsageSample(*u, time.Now()) || u.CPUPercent != nil && *u.CPUPercent > 100) {
			// A bad optional measurement must not discard the host's operation results.
			v.Inventory.CurrentUsage = nil
		}
	}
	if err := validateInventory(v.Inventory); err != nil {
		fail(w, 400, err.Error())
		return
	}
	if v.Inventory != nil && v.Inventory.Managed != nil {
		managed := v.Inventory.Managed
		if managed.ClusterVMSnapshotsReported || managed.RecoveryReservationsReported ||
			managed.BackupRepositoriesReported ||
			managed.BackupPoliciesReported || managed.SnapshotPoliciesReported {
			if managed.Membership == nil || managed.Membership.Valid() != nil || managed.Membership.MasterHostID != host {
				fail(w, 400, "snapshot authority must be reported by the cluster master")
				return
			}
		}
	}
	if len(v.Capabilities) > protocol.MaxReportCapabilities {
		fail(w, 400, "too many capabilities")
		return
	}
	for _, capability := range v.Capabilities {
		if len(capability) > 100 {
			fail(w, 400, "invalid capability")
			return
		}
	}
	if v.Sequence == 0 || v.Sequence > 1<<63-1 || len(v.Results) > 100 {
		fail(w, 400, "invalid report sequence or result count")
		return
	}
	for _, res := range v.Results {
		if (res.Status != "succeeded" && res.Status != "failed" && res.Status != "needs_attention" && res.Status != "running") || len(res.Error) > 4096 {
			fail(w, 400, "invalid operation result")
			return
		}
	}
	if len(v.ClusterResults) > 32 {
		fail(w, 400, "too many cluster results")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if !transactionIdentity(tx, r, host) {
		fail(w, 401, "host credential no longer valid")
		return
	}
	var previous sql.NullString
	var merged *protocol.Inventory
	var storedRaw string
	var storedInv protocol.Inventory
	var storedValid bool
	var vmDefinitionChanged bool
	var reportCluster string
	previousSamples := map[string]time.Time{}
	var seq uint64
	var revoked bool
	if tx.QueryRow("SELECT sequence,revoked,inventory,cluster_id FROM hosts WHERE id=?", host).Scan(&seq, &revoked, &previous, &reportCluster) != nil || revoked {
		fail(w, 401, "host revoked")
		return
	}
	out := protocol.ReportResponse{Commands: []protocol.Command{}, AcknowledgedResults: []string{}}
	c.completeStorageDiscoveries(host, v.StorageDiscoveries)
	c.completeClusterResults(host, v.ClusterResults)
	out.CredentialOffers = c.credentials.offers(host)
	out.StorageDiscoveries = c.takeStorageDiscoveries(host)
	if v.Sequence > seq && v.Inventory != nil && v.Inventory.Managed != nil {
		known, filterErr := filterISODownloadProgress(tx, host, v.Inventory.Managed.ISODownloads, v.Results)
		if filterErr != nil {
			fail(w, filterErr.status, filterErr.message)
			return
		}
		v.Inventory.Managed.ISODownloads = known
	}
	for _, res := range v.Results {
		var status, kind, stored string
		err = tx.QueryRow("SELECT status,kind,error FROM operations WHERE id=? AND host_id=?", res.OperationID, host).Scan(&status, &kind, &stored)
		if err != nil {
			if err == sql.ErrNoRows {
				// A replacement Controller has no record of terminal work that Core
				// completed under the former Controller. Acknowledge that host's
				// retained result without manufacturing state from it. An operation
				// known for another host is still a rejected cross-host result.
				var owner string
				ownerErr := tx.QueryRow("SELECT host_id FROM operations WHERE id=?", res.OperationID).Scan(&owner)
				if ownerErr == nil && owner != host {
					fail(w, 400, "result operation does not belong to host")
					return
				}
				if ownerErr == sql.ErrNoRows {
					// Nothing here is stored. Echo any ID the agent accepts for a command
					// (non-empty, at most 128 bytes) so a former Controller's result is
					// acknowledged instead of being re-sent forever.
					if res.OperationID != "" && len(res.OperationID) <= 128 {
						out.AcknowledgedResults = append(out.AcknowledgedResults, res.OperationID)
					}
					continue
				}
				if ownerErr != nil {
					fail(w, 500, "result lookup failed")
					return
				}
			}
			fail(w, 400, "result operation does not belong to host")
			return
		}
		// Core holds a result for a row this Controller still has queued: the database was
		// restored from before delivery. Neither settled nor acknowledged here; dispatching
		// the row below hands Core the same ID, which it treats as a duplicate, and Core's
		// next report settles it.
		if status == "queued" {
			continue
		}
		// A later result from the same authenticated Core can settle an uncertain
		// operation after Core has reconciled its durable outcome.
		clusterUpdateRecovered := false
		if kind == "cluster-update" && status == "needs_attention" {
			var raw string
			var cmd protocol.Command
			commandErr := tx.QueryRow("SELECT command FROM managed_resources WHERE operation_id=? AND host_id=? AND kind='cluster-update'", res.OperationID, host).Scan(&raw)
			if commandErr != nil && commandErr != sql.ErrNoRows {
				fail(w, 500, "cluster update command lookup failed")
				return
			}
			// An adopted mirror has no stored command: it is simply not recovered.
			if commandErr == nil {
				clusterUpdateRecovered = json.Unmarshal([]byte(raw), &cmd) == nil && cmd.OperationID == res.OperationID &&
					cmd.Kind == "cluster-update" && cmd.Cluster != nil && cmd.Cluster.Action == "update-control" &&
					cmd.Cluster.Membership.MasterHostID == host && cmd.Cluster.Valid() == nil
			}
		}
		recovered := status == "needs_attention" && (res.Status == "succeeded" || res.Status == "failed") &&
			(kind == "storage-zfs-provision" || (kind == "cluster-promote" || kind == "cluster-transfer") && res.Status == "succeeded" || kind == "cluster-migrate" || kind == protocol.CrossSiteKindMigrate || kind == "cluster-join" || backupOutcomeKind(kind) || kind == "cluster-rename" || clusterUpdateRecovered) ||
			status == "needs_attention" && res.Status == "running" && (kind == "cluster-migrate" || kind == protocol.CrossSiteKindMigrate || kind == "cluster-join")
		if kind == "cluster-rename" && res.Status == "succeeded" {
			var raw string
			var cmd protocol.Command
			if tx.QueryRow("SELECT command FROM managed_resources WHERE operation_id=?", res.OperationID).Scan(&raw) != nil || json.Unmarshal([]byte(raw), &cmd) != nil || cmd.ClusterRename == nil || v.Inventory == nil || v.Inventory.Managed == nil || v.Inventory.Managed.Membership == nil || v.Inventory.Managed.Membership.Renames[res.OperationID] != *cmd.ClusterRename {
				res.Status, res.Error = "needs_attention", "the cluster master has not confirmed the new cluster name; refresh and try again"
			}
		}
		// A running operation takes each later report: its current step, or its outcome.
		if (status == "dispatched" || status == "running" || recovered) && (res.Status != status || res.Error != stored) {
			if _, err = tx.Exec("UPDATE operations SET status=?,error=?,updated_at=? WHERE id=?", res.Status, res.Error, stamp(), res.OperationID); err != nil {
				fail(w, 500, "result storage failed")
				return
			}
			if res.Status != status && c.audit(tx, "host:"+host, "", "operation."+res.Status, res.OperationID) != nil {
				fail(w, 500, "result storage failed")
				return
			}
			if res.Status == "failed" && kind == "vm-create" {
				if _, err = tx.Exec("UPDATE managed_resources SET id=? WHERE operation_id=? AND kind='vm-create'", failedVMCreateRecordID(res.OperationID), res.OperationID); err != nil {
					fail(w, 500, "VM replay record storage failed")
					return
				}
			}
			if res.Status == "succeeded" {
				if kind == "vm-media" {
					if err = c.mirrorVMMedia(tx, res.OperationID); err != nil {
						fail(w, 500, "media mirror failed")
						return
					}
				}
			}
		}
		out.AcknowledgedResults = append(out.AcknowledgedResults, res.OperationID)
	}
	if err = c.settleExpiredClusterJoins(tx, host, v.ClusterResults); err != nil {
		fail(w, 500, "join fence result storage failed")
		return
	}
	if v.Sequence > seq {
		if v.Inventory != nil && previous.Valid {
			if err = json.Unmarshal([]byte(previous.String), &merged); err != nil {
				fail(w, 500, "stored inventory invalid")
				return
			}
		}
		if v.Inventory != nil && v.Inventory.Managed != nil {
			v.Inventory.Managed.ISODownloads = slices.DeleteFunc(v.Inventory.Managed.ISODownloads, func(progress protocol.ISODownloadProgress) bool {
				return slices.ContainsFunc(v.Results, func(result protocol.Result) bool { return result.OperationID == progress.OperationID })
			})
		}
		capabilities, _ := json.Marshal(v.Capabilities)
		if _, err = tx.Exec("INSERT INTO host_capabilities VALUES(?,?) ON CONFLICT(host_id) DO UPDATE SET capabilities=excluded.capabilities", host, string(capabilities)); err != nil {
			fail(w, 500, "capability storage failed")
			return
		}
		if v.Inventory != nil {
			if err = c.adoptReportedClusterAssignment(tx, host, v.Inventory); err != nil {
				fail(w, 500, "cluster membership adoption failed")
				return
			}
			// The hosts own the cluster master. A host reporting itself master with newer
			// evidence than this Controller mirrors is followed here, before its journal is
			// projected, so the projection is keyed to the master the cluster now names.
			if err = c.adoptReportedMaster(tx, host, v.Inventory); err != nil {
				fail(w, 500, "cluster master adoption failed")
				return
			}
			if err = c.adoptClusterName(tx, host, v.Inventory); errors.Is(err, errClusterNameMismatch) {
				fail(w, 400, err.Error())
				return
			} else if err != nil {
				fail(w, 500, "cluster name adoption failed")
				return
			}
			if managed := v.Inventory.Managed; managed != nil && len(managed.StorageInitializations) != 0 {
				var cluster, master string
				if err = tx.QueryRow("SELECT h.cluster_id,p.master_host_id FROM hosts h JOIN clusters p ON p.id=h.cluster_id WHERE h.id=?", host).Scan(&cluster, &master); err != nil {
					fail(w, 500, "storage initialization authority lookup failed")
					return
				}
				for _, initialization := range managed.StorageInitializations {
					if master != host || initialization.ClusterID != cluster || initialization.HostID != host {
						fail(w, 400, "storage initialization must belong to the reporting cluster master")
						return
					}
				}
			}
			if managed := v.Inventory.Managed; managed != nil && (managed.ClusterVMSnapshotsReported || managed.RecoveryReservationsReported ||
				managed.BackupRepositoriesReported ||
				managed.BackupPoliciesReported || managed.SnapshotPoliciesReported) {
				var cluster, master string
				if err = tx.QueryRow("SELECT h.cluster_id,p.master_host_id FROM hosts h JOIN clusters p ON p.id=h.cluster_id WHERE h.id=?", host).Scan(&cluster, &master); err != nil {
					fail(w, 500, "snapshot authority lookup failed")
					return
				}
				if master != host || managed.Membership.ClusterID != cluster {
					// A demoted master still believes it is master. Its cluster catalogs are not
					// authority, but its own operation outcomes still settle its rows.
					managed.ClusterVMSnapshots, managed.ClusterVMSnapshotsReported = nil, false
					managed.RecoveryReservations, managed.RecoveryReservationsReported = nil, false
					managed.BackupRepositories, managed.BackupRepositoriesReported = nil, false
					managed.BackupPolicies, managed.BackupPoliciesReported = nil, false
					managed.SnapshotPolicies, managed.SnapshotPoliciesReported = nil, false
				}
				for _, reservation := range managed.RecoveryReservations {
					if reservation.ClusterID != cluster {
						fail(w, 400, "snapshot reservation belongs to another cluster")
						return
					}
				}
				for _, repo := range managed.BackupRepositories {
					if repo.ClusterID != cluster {
						fail(w, 400, "backup repository belongs to another cluster")
						return
					}
				}
				for _, policy := range managed.BackupPolicies {
					if policy.ClusterID != cluster {
						fail(w, 400, "backup policy belongs to another cluster")
						return
					}
				}
				for _, policy := range managed.SnapshotPolicies {
					if policy.ClusterID != cluster {
						fail(w, 400, "snapshot policy belongs to another cluster")
						return
					}
				}
			}
			if v.Inventory.Managed != nil {
				c.credentials.observeReceipts(host, v.Inventory.Managed.CredentialReceipts)
			}
			if merged != nil {
				for _, check := range merged.Checks {
					previousSamples[check.Name] = check.ObservedAt
				}
			}
			firstMembership := merged == nil || merged.Managed == nil || merged.Managed.Membership == nil
			merged = mergeInventory(merged, v.Inventory)
			if len(merged.Checks) > 256 {
				fail(w, 400, "too many distinct health checks")
				return
			}
			// A previous Controller may have acknowledged the recovered result without
			// settling it. Only the joining host's fresh, exact terminal journal observation
			// can settle a command that was actually dispatched.
			if v.Inventory.Managed != nil {
				join := v.Inventory.Managed.Join
				if join != nil && join.OperationID != "" && (join.Status == "succeeded" && join.Stage == "ready" || join.Status == "failed" && (join.Stage == "precheck" || join.Stage == "csr")) {
					var updated sql.Result
					updated, err = tx.Exec("UPDATE operations SET status=?,error=?,updated_at=? WHERE id=? AND host_id=? AND kind='cluster-join' AND status IN ('dispatched','running','needs_attention')", join.Status, clip(join.Error, 4096), stamp(), join.OperationID, host)
					if err == nil {
						var count int64
						count, err = updated.RowsAffected()
						if err == nil && count == 1 {
							err = c.audit(tx, "host:"+host, "", "operation."+join.Status, join.OperationID)
						}
					}
					if err != nil {
						fail(w, 500, "join result storage failed")
						return
					}
				}
			}
			settledOps := map[string]bool{}
			for _, res := range v.Results {
				if res.OperationID != "" && res.Status == "succeeded" {
					settledOps[res.OperationID] = true
				}
			}
			err = c.adoptManagedWithSettled(tx, host, merged, settledOps, &vmDefinitionChanged)
			if err == nil && merged.Managed != nil && len(merged.Managed.DiskMigrations) > 0 {
				// Check after adoption so progress survives Controller replacement.
				var active bool
				err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM operations WHERE id=? AND host_id=? AND kind='vm-disk-migrate' AND status IN ('dispatched','running'))", merged.Managed.DiskMigrations[0].OperationID, host).Scan(&active)
				if !active {
					merged.Managed.DiskMigrations = nil
				}
			}
			if err == nil {
				err = c.importClusterMembers(tx, host, v.Inventory, firstMembership)
			}
			if err == nil {
				err = c.cleanupJoinedAutoCluster(tx, host, merged)
			}
			// Managed definitions are mirrored into managed_resources. Keep only the
			// master-owned membership and ZFS outcomes needed for host status here.
			stored := *merged
			stored.CurrentUsage = nil
			// Keep only Core-reported targets for task labels; the journal owns history.
			var taskTargets []protocol.ManagedOutcome
			if merged.Managed != nil {
				for _, outcome := range merged.Managed.Outcomes {
					if snapshotOutcomeKind(outcome.Kind) || outcome.Kind == "vm-power" || outcome.Kind == "vm-disk-detach" || outcome.Kind == "vm-disk-migrate" || outcome.Kind == protocol.BackupKindBackupNow || outcome.Kind == protocol.BackupKindAppBackupNow || outcome.Kind == protocol.BackupKindPolicyRunNow {
						taskTargets = append(taskTargets, protocol.ManagedOutcome{OperationID: outcome.OperationID, Kind: outcome.Kind, ID: outcome.ID, Action: outcome.Action, DetachedID: outcome.DetachedID, Status: outcome.Status})
					}
				}
			}
			// Membership is retained only as the master's latest Core report so a
			// replacement Controller can enroll a proven peer. Other managed state is
			// projected into managed_resources and must not be duplicated in inventory.
			if merged.Managed != nil && (len(taskTargets) != 0 || merged.Managed.ClusterConvergence != nil || merged.Managed.Membership != nil || merged.Managed.Join != nil || merged.Managed.Replica != nil || merged.Managed.Transfer != nil || merged.Managed.Authority != nil || merged.Managed.Promotion != nil || merged.Managed.Restricted != nil || merged.Managed.Recovery != nil || len(merged.Managed.HARefusals) != 0 || len(merged.Managed.HAStatus) != 0 || len(merged.Managed.HAApprovals) != 0 || len(merged.Managed.HAEvents) != 0 || merged.Managed.Apps != nil || len(merged.Managed.ZFSProvisions) != 0 || merged.Managed.PeerOrigin != "" || len(merged.Managed.ISODownloads) != 0 || len(merged.Managed.DiskMigrations) != 0 || len(merged.Managed.DetectedOS) != 0 || len(merged.Managed.StorageInitializations) != 0 || len(merged.Managed.RetainedOriginals) != 0 || len(merged.Managed.Bonds) != 0 || len(merged.Managed.PrivateTransports) != 0 || len(merged.Managed.BondMemberChoices) != 0 || len(merged.Managed.BondLocalOutcomes) != 0 || len(merged.Managed.BondNetworkOperations) != 0) {
				// Keep the latest journal outcomes, join, replica, transfer and authority
				// reports for display only. A replacement Controller gets them on the next
				// report. After restart, operators still need the last promotion and
				// restriction status while the master is offline.
				// PeerOrigin suggests an address at join time. The master persists it on join.
				// Each VM shows the master's active moves and the host's retained originals.
				stored.Managed = &protocol.ManagedState{Outcomes: taskTargets, Membership: merged.Managed.Membership, UpdateRollout: merged.Managed.UpdateRollout, Join: merged.Managed.Join, Replica: merged.Managed.Replica, Transfer: merged.Managed.Transfer, Authority: merged.Managed.Authority, Promotion: merged.Managed.Promotion, Restricted: merged.Managed.Restricted, ZFSProvisions: merged.Managed.ZFSProvisions, PeerOrigin: merged.Managed.PeerOrigin,
					BondNetworkOperations: merged.Managed.BondNetworkOperations, BondManagementChanges: merged.Managed.BondManagementChanges, Bonds: merged.Managed.Bonds, BondMemberChoices: merged.Managed.BondMemberChoices, BondLocalOutcomes: merged.Managed.BondLocalOutcomes, PrivateTransports: merged.Managed.PrivateTransports,
					ClusterConvergence: merged.Managed.ClusterConvergence,
					Evacuations:        merged.Managed.Evacuations,
					ClusterVMSnapshots: merged.Managed.ClusterVMSnapshots, ClusterVMSnapshotsReported: merged.Managed.ClusterVMSnapshotsReported,
					StorageInitializations: merged.Managed.StorageInitializations,
					RecoveryReservations:   merged.Managed.RecoveryReservations, RecoveryReservationsReported: merged.Managed.RecoveryReservationsReported,
					BackupRepositories: merged.Managed.BackupRepositories, BackupRepositoriesReported: merged.Managed.BackupRepositoriesReported,
					BackupPolicies: merged.Managed.BackupPolicies, BackupPoliciesReported: merged.Managed.BackupPoliciesReported,
					SnapshotPolicies: merged.Managed.SnapshotPolicies, SnapshotPoliciesReported: merged.Managed.SnapshotPoliciesReported,
					ISODownloads: merged.Managed.ISODownloads, DiskMigrations: merged.Managed.DiskMigrations, DetectedOS: merged.Managed.DetectedOS, ClusterVMMigrations: merged.Managed.ClusterVMMigrations, ClusterVMCrossSite: merged.Managed.ClusterVMCrossSite,
					ClusterVMOwners: merged.Managed.ClusterVMOwners, ClusterVMOwnersReported: merged.Managed.ClusterVMOwnersReported,
					Recovery: merged.Managed.Recovery, HARefusals: merged.Managed.HARefusals, HAStatus: merged.Managed.HAStatus, HAApprovals: merged.Managed.HAApprovals, HAEvents: merged.Managed.HAEvents, Apps: merged.Managed.Apps,
					RetainedOriginals: merged.Managed.RetainedOriginals}
			} else {
				stored.Managed = nil
			}
			b, _ := json.Marshal(stored)
			if err == nil {
				storedRaw = string(b)
				storedInv = stored
				storedValid = true
				_, err = tx.Exec("UPDATE hosts SET inventory=?,last_seen=?,sequence=? WHERE id=?", storedRaw, stamp(), v.Sequence, host)
			}
		} else {
			_, err = tx.Exec("UPDATE hosts SET last_seen=?,sequence=? WHERE id=?", stamp(), v.Sequence, host)
		}
		if err != nil {
			fail(w, 500, "report storage failed")
			return
		}
	}
	var active int
	if err = tx.QueryRow("SELECT count(*) FROM active_cluster_hosts WHERE id=? AND cluster_id=?", host, reportCluster).Scan(&active); err != nil {
		fail(w, 500, "host lookup failed")
		return
	}
	if active != 0 {
		out.Consoles = c.consoles.pending(host)
		out.StatsChannels = c.stats.pending(host)
	} else {
		connections := c.retireHostRelays(host)
		defer func() {
			for _, connection := range connections {
				connection.SetDeadline(time.Now())
				connection.Close()
			}
		}()
	}
	// Adopted outcome mirrors are passive history: never dispatch them, including snapshot
	// rows whose Controller id was remapped away from the Core operation id in the request key.
	rows, err := tx.Query("SELECT o.id,o.kind FROM operations o JOIN active_cluster_hosts h ON h.id=o.host_id WHERE o.host_id=? AND o.status IN ('queued','dispatched') AND o.request_id NOT LIKE 'adopt-outcome:'||o.host_id||':%' AND (o.kind='refresh-inventory' OR EXISTS (SELECT 1 FROM active_cluster_resources r WHERE r.operation_id=o.id AND r.host_id=o.host_id)) ORDER BY o.rowid", host)
	if err != nil {
		fail(w, 500, "command lookup failed")
		return
	}
	for rows.Next() {
		var cmd protocol.Command
		if rows.Scan(&cmd.OperationID, &cmd.Kind) != nil {
			rows.Close()
			fail(w, 500, "command decode failed")
			return
		}
		out.Commands = append(out.Commands, cmd)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		fail(w, 500, "command lookup failed")
		return
	}
	filtered := out.Commands[:0]
	for _, cmd := range out.Commands {
		var created, opStatus string
		var joinStored storedClusterJoinCommand
		if cmd.Kind != "refresh-inventory" {
			var raw string
			if tx.QueryRow("SELECT r.command,o.created_at,o.status FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.operation_id=?", cmd.OperationID).Scan(&raw, &created, &opStatus) != nil || json.Unmarshal([]byte(raw), &cmd) != nil {
				fail(w, 500, "command payload unavailable")
				return
			}
			if cmd.Kind == "cluster-join" && json.Unmarshal([]byte(raw), &joinStored) != nil {
				fail(w, 500, "join delivery metadata unavailable")
				return
			}
		}
		// Do not deliver an expired invitation even if the periodic scrub has not run.
		// A dispatched command may already be on Core, so only an undelivered queued
		// command can be failed here.
		if cmd.Kind == "cluster-join" && cmd.Cluster != nil && cmd.Cluster.Invitation != "" {
			if clusterJoinDeliveryExpired(created, joinStored.InvitationExpiresAt) {
				cmd.Cluster.Invitation, cmd.Cluster.ClusterCAPEM = "", ""
				joinStored.Command = cmd
				raw, marshalErr := json.Marshal(joinStored)
				if marshalErr != nil {
					fail(w, 500, "command payload unavailable")
					return
				}
				if _, err = tx.Exec("UPDATE managed_resources SET command=? WHERE operation_id=?", string(raw), cmd.OperationID); err != nil {
					fail(w, 500, "command storage failed")
					return
				}
				if opStatus == "queued" {
					if _, err = tx.Exec("UPDATE operations SET status='failed',error=?,updated_at=? WHERE id=? AND status='queued'", clusterJoinInvitationExpired, stamp(), cmd.OperationID); err != nil {
						fail(w, 500, "command storage failed")
						return
					}
				}
				continue
			}
		}
		// A scrubbed join cannot be redelivered, but its outcome remains uncertain.
		if cmd.Kind == "cluster-join" && cmd.Cluster != nil && cmd.Cluster.Invitation == "" {
			continue
		}
		if cmd.ControllerHandover != nil && len(cmd.ControllerHandover.Members) > 0 && cmd.ControllerHandover.Members[0].Token == "" {
			continue // scrubbed after the master collected it, like a cluster-join invitation
		}
		if crossSiteScrubbed(cmd) {
			continue // the destination's credential was scrubbed after delivery or expiry
		}
		filtered = append(filtered, cmd)
		if len(filtered) == 100 {
			break
		}
	}
	out.Commands = filtered
	for _, cmd := range out.Commands {
		if _, err = tx.Exec("UPDATE operations SET status='dispatched',updated_at=? WHERE id=? AND status='queued'", stamp(), cmd.OperationID); err != nil {
			fail(w, 500, "command dispatch failed")
			return
		}
	}
	fences, err := expiredClusterJoinRequests(tx, host)
	if err != nil {
		fail(w, 500, "join fence lookup failed")
		return
	}
	if room := 32 - len(out.ClusterRequests); room > 0 && len(fences) > 0 {
		start := int(v.Sequence % uint64(len(fences)))
		for i := range min(room, len(fences)) {
			request := fences[(start+i)%len(fences)]
			if _, err = tx.Exec("UPDATE operations SET updated_at=? WHERE id=? AND host_id=? AND kind='cluster-join' AND status='dispatched'", stamp(), request.RequestID, host); err != nil {
				fail(w, 500, "join fence dispatch storage failed")
				return
			}
			out.ClusterRequests = append(out.ClusterRequests, request)
		}
	}
	if tx.Commit() != nil {
		fail(w, 500, "report commit failed")
		return
	}
	var structChanged, appsChanged bool
	if storedValid {
		structChanged, appsChanged = c.invCache.set(host, storedRaw, storedInv)
	}
	if v.Sequence > seq {
		c.mu.Lock()
		prevSeen, hadSeen := c.seen[host]
		wasOffline := !hadSeen || time.Since(prevSeen) > c.cfg.StaleAfter
		c.seen[host] = time.Now()
		if v.Inventory != nil && v.Inventory.CurrentUsage != nil {
			c.hostUsage[host] = v.Inventory.CurrentUsage
		} else {
			delete(c.hostUsage, host)
		}
		// Unlike a heartbeat, a fresh master membership report directly observes the
		// authority used for re-enrollment. Its receipt time is Controller-local.
		if v.Inventory != nil && v.Inventory.Managed != nil {
			membership := v.Inventory.Managed.Membership
			if membership != nil && membership.MasterHostID == host && membership.Valid() == nil {
				c.membershipSeen[host] = time.Now()
			}
		}
		if merged != nil {
			present := make(map[string]struct{}, len(merged.Checks))
			for _, check := range merged.Checks {
				present[check.Name] = struct{}{}
				key := host + "/" + check.Name
				old, ok := c.observed[key]
				if !check.ObservedAt.IsZero() && ((!ok && !check.ObservedAt.Equal(previousSamples[check.Name])) || (ok && !check.ObservedAt.Equal(old.sample))) {
					c.observed[key] = observationReceipt{sample: check.ObservedAt, received: time.Now()}
				}
			}
			for name := range previousSamples {
				if _, ok := present[name]; !ok {
					delete(c.observed, host+"/"+name)
				}
			}
		}
		c.mu.Unlock()
		var topics []string
		if len(v.Results) > 0 {
			topics = append(topics, "operations", "audit")
		}
		if len(v.Results) > 0 || wasOffline || structChanged {
			topics = append(topics, "hosts", "vms", "storage", "networks", "media")
		} else if vmDefinitionChanged {
			topics = append(topics, "vms")
		}
		if appsChanged {
			topics = append(topics, "apps")
		}
		if len(topics) > 0 {
			siteID, clusterID := c.hostScope(host)
			c.eventsHub.publishScoped(siteID, clusterID, topics...)
		}
	}
	c.cleanMedia()
	out.ClusterRequests = append(out.ClusterRequests, c.takeClusterRequests(host, out)...)
	write(w, 200, out)
}

// retireHostRelays invalidates live credentials when the host leaves its
// operational cluster. Close sockets after the report transaction, outside hub locks.
func (c *Controller) retireHostRelays(host string) []net.Conn {
	var connections []net.Conn
	c.consoles.mu.Lock()
	for token, session := range c.consoles.sessions {
		if session.hostID != host {
			continue
		}
		if !session.dead && session.done != nil {
			close(session.done)
		}
		session.dead = true
		if session.tunnel != nil {
			connections = append(connections, session.tunnel)
		}
		delete(c.consoles.sessions, token)
		select {
		case connection := <-session.agent:
			connections = append(connections, connection)
		default:
		}
	}
	c.consoles.mu.Unlock()
	c.stats.mu.Lock()
	if channel := c.stats.channels[host]; channel != nil {
		delete(c.stats.channels, host)
		channel.dead = true
		if channel.idle != nil {
			channel.idle.Stop()
		}
		channel.readyOnce.Do(func() { close(channel.ready) })
		if channel.conn != nil {
			connections = append(connections, channel.conn)
		}
	}
	c.stats.mu.Unlock()
	return connections
}

type isoProgressFilterError struct {
	status  int
	message string
}

func (e *isoProgressFilterError) Error() string { return e.message }

func isoDownloadProgressBelongs(host, operationID, owner, kind, status string, results []protocol.Result) bool {
	if owner != host || kind != "iso-import" {
		return false
	}
	if status == "dispatched" {
		return true
	}
	if status != "succeeded" && status != "failed" && status != "needs_attention" {
		return false
	}
	return slices.ContainsFunc(results, func(result protocol.Result) bool { return result.OperationID == operationID })
}

// filterISODownloadProgress keeps progress that belongs to this host's URL imports.
// One batched lookup covers the report (capped at 16 entries) instead of one query per row.
func filterISODownloadProgress(tx *sql.Tx, host string, progress []protocol.ISODownloadProgress, results []protocol.Result) ([]protocol.ISODownloadProgress, *isoProgressFilterError) {
	if len(progress) == 0 {
		return progress, nil
	}
	query := "SELECT o.id,o.host_id,o.kind,o.status,coalesce(r.command,'') FROM operations o LEFT JOIN managed_resources r ON r.operation_id=o.id WHERE o.id IN ("
	args := make([]any, 0, len(progress))
	for i, entry := range progress {
		if i > 0 {
			query += ","
		}
		query += "?"
		args = append(args, entry.OperationID)
	}
	query += ")"
	rows, err := tx.Query(query, args...)
	if err != nil {
		return nil, &isoProgressFilterError{status: 500, message: "ISO download operation lookup failed"}
	}
	defer rows.Close()
	type row struct {
		owner, kind, status, raw string
	}
	byID := map[string]row{}
	for rows.Next() {
		var id string
		var r row
		if rows.Scan(&id, &r.owner, &r.kind, &r.status, &r.raw) != nil {
			return nil, &isoProgressFilterError{status: 500, message: "ISO download operation lookup failed"}
		}
		byID[id] = r
	}
	if rows.Err() != nil {
		return nil, &isoProgressFilterError{status: 500, message: "ISO download operation lookup failed"}
	}
	known := progress[:0]
	for _, entry := range progress {
		r, ok := byID[entry.OperationID]
		if !ok {
			// Core may still be downloading an ISO started under a replaced Controller.
			continue
		}
		if !isoDownloadProgressBelongs(host, entry.OperationID, r.owner, r.kind, r.status, results) {
			return nil, &isoProgressFilterError{status: 400, message: "ISO download progress does not belong to an active host operation"}
		}
		var cmd protocol.Command
		if json.Unmarshal([]byte(r.raw), &cmd) != nil || cmd.Media == nil || cmd.Media.URL == "" {
			return nil, &isoProgressFilterError{status: 400, message: "ISO download progress requires a URL import"}
		}
		known = append(known, entry)
	}
	return known, nil
}

func transactionIdentity(tx *sql.Tx, r *http.Request, host string) bool {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return false
	}
	var n int
	return tx.QueryRow("SELECT count(*) FROM certificates JOIN hosts ON hosts.id=certificates.host_id WHERE serial=? AND certificates.host_id=? AND expires>? AND revoked=0", r.TLS.PeerCertificates[0].SerialNumber.String(), host, time.Now().Unix()).Scan(&n) == nil && n == 1
}
