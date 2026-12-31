// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"crypto/x509"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// recordedMaster is the cluster row's master, which is the mirror the adoption rules move.
func recordedMaster(t *testing.T, l *joinLab, cluster string) string {
	t.Helper()
	var master string
	if err := l.a.c.db.QueryRow("SELECT master_host_id FROM clusters WHERE id=?", cluster).Scan(&master); err != nil {
		t.Fatal(err)
	}
	return master
}

// TestSelfClaimedMasteryIsRefusedWithoutMirroredEvidence: a member's own report is a payload
// it fully controls. Adoption needs the recorded master's mirrored membership as evidence, so
// a recorded master that has never reported one must fail the claim closed, not wave it
// through and hand the claimant the cluster row and every mirror.
func TestSelfClaimedMasteryIsRefusedWithoutMirroredEvidence(t *testing.T) {
	l := newTransferLab(t)
	l.clusterLabResources(l.member.id, nil, nil)
	l.send(&l.master, nil)
	// Remove both the latest inventory and the accepted master report to model a
	// Controller that has never received trustworthy membership evidence.
	if _, err := l.a.c.db.Exec("UPDATE hosts SET inventory=NULL WHERE id=?", l.master.id); err != nil {
		t.Fatal(err)
	}
	if _, err := l.a.c.db.Exec("UPDATE clusters SET membership=NULL WHERE id=?", l.master.cluster); err != nil {
		t.Fatal(err)
	}
	// The member now claims the cluster for itself, at the lowest generation there is.
	claim := l.transferMembership(1, l.member.id)
	l.member.inv.Managed.Membership = claim
	l.send(&l.member, nil)
	if got := recordedMaster(t, l, l.master.cluster); got != l.master.id {
		t.Fatalf("a self-claim with no evidence took the cluster: master is %s", got)
	}
	var host string
	if err := l.a.c.db.QueryRow("SELECT host_id FROM managed_resources WHERE id='cluster-nfs'").Scan(&host); err != nil || host != l.master.id {
		t.Fatalf("a self-claim with no evidence re-keyed the mirrors: %s (%v)", host, err)
	}
}

// On a replacement Controller, the first member to reconnect initially occupies the master row.
// Its membership identifies the real master, who can reconnect at the same generation.
func TestMemberFirstReconnectStillAdoptsTheRealMaster(t *testing.T) {
	const clusterID = "1b2c3d4e-5f60-4718-8293-a4b5c6d7e8f9"
	const memberID = "2b2c3d4e-5f60-4718-8293-a4b5c6d7e8f9"
	const masterID = "3b2c3d4e-5f60-4718-8293-a4b5c6d7e8f9"
	a := newClient(t)
	site := a.site()
	membership := &protocol.ClusterMembership{ClusterID: clusterID, MasterHostID: masterID, Generation: 7, Members: []protocol.ClusterMember{
		{HostID: masterID, Hostname: masterID, CertificateSHA256: labCertificateHash, Generation: 7, Status: "ready", ObservedAt: time.Now().UTC()},
		{HostID: memberID, Hostname: memberID, CertificateSHA256: labCertificateHash, Generation: 7, Status: "ready", ObservedAt: time.Now().UTC()},
	}}
	member := a.enrollWith(protocol.EnrollRequest{Token: a.token(site, ""), CSRPEM: csr(t), HostID: memberID, ClusterID: clusterID, ClusterName: "Rack 1"}, 200)
	inv := protocol.Inventory{Hostname: "core-member", AgentVersion: "0.3.5", NICs: labNICs("nex0"), Managed: &protocol.ManagedState{Membership: membership}}
	a.report(certificate(t, member.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &inv})

	// The cluster's own record names the master, so the master's enrollment is not held.
	master := a.enrollWith(protocol.EnrollRequest{Token: a.token(site, ""), CSRPEM: csr(t), HostID: masterID, ClusterID: clusterID, ClusterName: "Rack 1", Hostname: "core-master"}, 200)
	masterInv := protocol.Inventory{Hostname: "core-master", AgentVersion: "0.3.5", NICs: labNICs("nex0"), Managed: &protocol.ManagedState{Membership: membership}}
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &masterInv})
	var recorded string
	if err := a.c.db.QueryRow("SELECT master_host_id FROM clusters WHERE id=?", clusterID).Scan(&recorded); err != nil || recorded != masterID {
		t.Fatalf("the real master was not adopted after a member-first reconnect: %s (%v)", recorded, err)
	}
	// And the member that holds no mastery cannot take the row back by saying it does.
	rival := &protocol.ClusterMembership{ClusterID: clusterID, MasterHostID: memberID, Generation: 7, Members: membership.Members}
	rival.Members = append([]protocol.ClusterMember(nil), membership.Members...)
	inv.Managed.Membership = rival
	a.report(certificate(t, member.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 2, Inventory: &inv})
	if err := a.c.db.QueryRow("SELECT master_host_id FROM clusters WHERE id=?", clusterID).Scan(&recorded); err != nil || recorded != masterID {
		t.Fatalf("an equal-generation rival took the adopted cluster: %s (%v)", recorded, err)
	}
}

// goneMasterLab is a replacement Controller for a cluster of three hosts whose master never
// comes back: only the two members enroll.
type goneMasterLab struct {
	t    *testing.T
	a    *testClient
	site string
}

const (
	goneMasterCluster = "4b2c3d4e-5f60-4718-8293-a4b5c6d7e8f9"
	goneMasterID      = "5b2c3d4e-5f60-4718-8293-a4b5c6d7e8f9"
	goneMasterFirst   = "6b2c3d4e-5f60-4718-8293-a4b5c6d7e8f9"
	goneMasterSecond  = "7b2c3d4e-5f60-4718-8293-a4b5c6d7e8f9"
)

var goneMasterCapabilities = []string{}

func newGoneMasterLab(t *testing.T) *goneMasterLab {
	a := newClient(t)
	return &goneMasterLab{t: t, a: a, site: a.site()}
}

func (l *goneMasterLab) membership(master string, generation uint64, hosts ...string) *protocol.ClusterMembership {
	m := &protocol.ClusterMembership{ClusterID: goneMasterCluster, MasterHostID: master, Generation: generation}
	for _, id := range append([]string{goneMasterID, goneMasterFirst, goneMasterSecond}, hosts...) {
		m.Members = append(m.Members, protocol.ClusterMember{HostID: id, Hostname: id, CertificateSHA256: labCertificateHash, Generation: generation, Status: "ready", ObservedAt: time.Now().UTC()})
	}
	return m
}

func (l *goneMasterLab) recorded() string {
	var master string
	if err := l.a.c.db.QueryRow("SELECT master_host_id FROM clusters WHERE id=?", goneMasterCluster).Scan(&master); err != nil {
		l.t.Fatal(err)
	}
	return master
}

func (l *goneMasterLab) enroll(id, name string, want int) *x509.Certificate {
	enrolled := l.a.enrollWith(protocol.EnrollRequest{Token: l.a.token(l.site, ""), CSRPEM: csr(l.t), HostID: id, ClusterID: goneMasterCluster, ClusterName: "Rack 2", Hostname: name}, want)
	if want != 200 {
		return nil
	}
	return certificate(l.t, enrolled.CertificatePEM)
}

func (l *goneMasterLab) report(cert *x509.Certificate, name string, sequence uint64, managed protocol.ManagedState) {
	inv := protocol.Inventory{Hostname: name, AgentVersion: "0.4.2", NICs: labNICs("nex0"), Managed: &managed}
	l.a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Capabilities: goneMasterCapabilities, Inventory: &inv})
}

// TestReplacementControllerWithTheMasterGoneCanPromote: a replacement Controller, and the old
// master never comes back. The member that reconnects first must not stay recorded as master
// once its own report names another host, or no other member can enroll, the Hosts view
// shows the wrong master, and the member is refused promotion as "already the cluster master".
func TestReplacementControllerWithTheMasterGoneCanPromote(t *testing.T) {
	l := newGoneMasterLab(t)
	first := l.enroll(goneMasterFirst, "core-first", 200)
	l.report(first, "core-first", 1, protocol.ManagedState{Membership: l.membership(goneMasterID, 7)})
	if got := l.recorded(); got != goneMasterID {
		t.Fatalf("the first member stays recorded as master although it names %s: %s", goneMasterID, got)
	}
	second := l.enroll(goneMasterSecond, "core-second", 200)
	l.report(second, "core-second", 1, protocol.ManagedState{Membership: l.membership(goneMasterID, 7)})

	var view struct {
		MasterHostID  string `json:"master_host_id"`
		Authoritative bool   `json:"authoritative"`
		Members       []struct {
			HostID string `json:"host_id"`
		} `json:"members"`
	}
	read(t, l.a.call("GET", "/api/v1/clusters/"+goneMasterCluster+"/members", nil, nil, 200), &view)
	if view.MasterHostID != goneMasterID || view.Authoritative || len(view.Members) != 3 {
		t.Fatalf("the Hosts view does not show the cluster the members report: %+v", view)
	}
	tx, err := l.a.c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	status, refusal := l.a.c.clusterPromotionCandidate(tx, goneMasterCluster, goneMasterFirst, true)
	tx.Rollback()
	if refusal != nil {
		t.Fatalf("a member of a cluster whose master is gone cannot be promoted: %d %v", status, refusal)
	}

	// The promotion runs on Core; its result is the member reporting itself master one
	// generation on, which is followed although the old master never reported here.
	l.report(first, "core-first", 2, protocol.ManagedState{Membership: l.membership(goneMasterFirst, 8)})
	if got := l.recorded(); got != goneMasterFirst {
		t.Fatalf("the promoted member was not adopted as master: %s", got)
	}
	// A same-generation self-claim from the other member does not take it.
	l.report(second, "core-second", 2, protocol.ManagedState{Membership: l.membership(goneMasterSecond, 8)})
	if got := l.recorded(); got != goneMasterFirst {
		t.Fatalf("an equal-generation rival took the promoted cluster: %s", got)
	}
}

func TestReplacementControllerShowsOfflineMemberNameFromCore(t *testing.T) {
	l := newGoneMasterLab(t)
	first := l.enroll(goneMasterFirst, "core-first", 200)
	membership := l.membership(goneMasterID, 7)
	membership.Members[0].Hostname = "core-former-master"
	l.report(first, "core-first", 1, protocol.ManagedState{Membership: membership})

	var view clusterMembersView
	read(t, l.a.call("GET", "/api/v1/clusters/"+goneMasterCluster+"/members", nil, nil, 200), &view)
	former := memberRow(t, view, goneMasterID)
	if former.Name != "core-former-master" || former.Connection != "unknown" {
		t.Fatalf("a fresh Controller lost the Core-owned offline member identity: %+v", former)
	}
	var hosts []protocol.Host
	read(t, l.a.call("GET", "/api/v1/hosts", nil, nil, 200), &hosts)
	for _, host := range hosts {
		if host.ID == goneMasterID {
			t.Fatalf("membership must not invent an enrolled host or control identity: %+v", host)
		}
	}
}

// TestJoinPreviewForAMemberOfAGoneMastersCluster: a member re-enrolled with a replacement
// Controller is offered in another cluster's Add host to cluster dialog. Before its first report the
// Controller knows nothing of it and must not preview it as "master of its own single-host
// cluster" (the row enroll creates says so, but no host does); after it, the refusal must name
// the cluster the host's Core records, so the operator can find the promote and eject actions.
func TestJoinPreviewForAMemberOfAGoneMastersCluster(t *testing.T) {
	l := newGoneMasterLab(t)
	target := l.a.enroll(l.a.token(l.site, ""), csr(t))
	l.report(certificate(t, target.CertificatePEM), "core-target", 1, *hostDefaults(target.HostID))
	preview := func() joinCandidate {
		t.Helper()
		var out struct {
			Candidates []joinCandidate `json:"candidates"`
		}
		read(t, l.a.call("GET", "/api/v1/clusters/"+l.a.clusterOf(target.HostID)+"/join-candidates", nil, nil, 200), &out)
		if len(out.Candidates) != 1 || out.Candidates[0].HostID != goneMasterFirst || out.Candidates[0].Eligible {
			t.Fatalf("the orphaned member must be listed and refused: %+v", out.Candidates)
		}
		return out.Candidates[0]
	}
	first := l.enroll(goneMasterFirst, "core-first", 200)
	if got := preview(); len(got.Rows) != 1 || got.Rows[0].Check != "connection" || got.Rows[0].Result != "refuses_join" {
		t.Fatalf("a host that has not reported was previewed beyond its connection: %+v", got.Rows)
	}
	l.report(first, "core-first", 1, protocol.ManagedState{Membership: l.membership(goneMasterID, 7)})
	var membership *joinCandidateRow
	for _, row := range preview().Rows {
		if row.Check == "membership" {
			membership = &row
		}
	}
	if membership == nil || membership.Result != "refuses_join" || !strings.Contains(membership.Detail, `"Rack 2"`) || !strings.Contains(membership.Detail, goneMasterID) {
		t.Fatalf("the refusal does not name the cluster and master the host's Core records: %+v", membership)
	}
}

// TestJoinPreviewIgnoresEjectedRowsOfAMastersCluster: a master whose cluster only keeps ejected
// rows as history is eligible; one with a member that was never ejected is refused naming
// the cluster.
func TestJoinPreviewIgnoresEjectedRowsOfAMastersCluster(t *testing.T) {
	l := newGoneMasterLab(t)
	target := l.a.enroll(l.a.token(l.site, ""), csr(t))
	l.report(certificate(t, target.CertificatePEM), "core-target", 1, *hostDefaults(target.HostID))
	first := l.enroll(goneMasterFirst, "core-first", 200)
	generation := uint64(7)
	membershipRow := func() joinCandidateRow {
		t.Helper()
		var out struct {
			Candidates []joinCandidate `json:"candidates"`
		}
		read(t, l.a.call("GET", "/api/v1/clusters/"+l.a.clusterOf(target.HostID)+"/join-candidates", nil, nil, 200), &out)
		for _, candidate := range out.Candidates {
			if candidate.HostID != goneMasterFirst {
				// Ready members can appear before enrollment, but cannot join or execute.
				if candidate.Eligible || candidate.Connection != "unknown" {
					t.Fatalf("passive member became an eligible candidate: %+v", candidate)
				}
				continue
			}
			for _, row := range candidate.Rows {
				if row.Check == "membership" {
					return row
				}
			}
		}
		t.Fatalf("no membership row for the candidate: %+v", out.Candidates)
		return joinCandidateRow{}
	}
	report := func(otherStatus string) {
		generation++
		m := l.membership(goneMasterFirst, generation)
		for i := range m.Members {
			if m.Members[i].HostID != goneMasterFirst {
				m.Members[i].Status = otherStatus
			}
		}
		l.report(first, "core-first", generation, protocol.ManagedState{Membership: m})
	}
	report("ejected")
	if row := membershipRow(); row.Result != "compatible" {
		t.Fatalf("a master whose other rows are all ejected was refused: %+v", row)
	}
	report("ready")
	if row := membershipRow(); row.Result != "refuses_join" || !strings.Contains(row.Detail, `"Rack 2"`) {
		t.Fatalf("a master with live members was not refused naming its cluster: %+v", row)
	}
}

// TestAMemberCannotAdmitAHostThroughAGoneMastersRecord: while the recorded master has never
// enrolled, the members' reports are the evidence, and each is a payload that member fully
// controls. One member listing an extra host must not let that host enroll into the cluster.
func TestAMemberCannotAdmitAHostThroughAGoneMastersRecord(t *testing.T) {
	const intruder = "8b2c3d4e-5f60-4718-8293-a4b5c6d7e8f9"
	l := newGoneMasterLab(t)
	first := l.enroll(goneMasterFirst, "core-first", 200)
	l.report(first, "core-first", 1, protocol.ManagedState{Membership: l.membership(goneMasterID, 7)})
	second := l.enroll(goneMasterSecond, "core-second", 200)
	l.report(second, "core-second", 1, protocol.ManagedState{Membership: l.membership(goneMasterID, 50, intruder)})
	l.enroll(intruder, "core-intruder", http.StatusConflict)
}

// TestAReturningMasterTakesItsMirrorsBack: rows the first member held while it was wrongly
// recorded as master move to the real master when it enrolls, because only the recorded
// master's reports refresh and tombstone them.
func TestAReturningMasterTakesItsMirrorsBack(t *testing.T) {
	l := newGoneMasterLab(t)
	first := l.enroll(goneMasterFirst, "core-first", 200)
	l.report(first, "core-first", 1, protocol.ManagedState{Storage: []protocol.StorageRegistration{{
		ID: "cluster-nfs", ClusterID: goneMasterCluster, HostID: goneMasterFirst, Name: "Cluster NFS", Kind: protocol.StorageKindNFS, Generation: 1,
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/guests"}}}}})
	l.report(first, "core-first", 2, protocol.ManagedState{Membership: l.membership(goneMasterID, 7)})
	l.enroll(goneMasterID, "core-master", 200)
	var host string
	if err := l.a.c.db.QueryRow("SELECT host_id FROM managed_resources WHERE id='cluster-nfs'").Scan(&host); err != nil || host != goneMasterID {
		t.Fatalf("the cluster storage mirror stayed on the first member: %s (%v)", host, err)
	}
}

// TestAMemberCannotLeaveItsClusterWithoutTheMastersReport: re-initializing into a new single-host
// cluster is what Core does after an eject, so the old cluster's master is the evidence for it. A
// host that simply announces a new cluster while its master still reports it as a member must not
// be moved out of the cluster, or the Controller's view of the cluster follows the member instead of
// the master.
func TestAMemberCannotLeaveItsClusterWithoutTheMastersReport(t *testing.T) {
	l := newTransferLab(t)
	fresh := "cluster-after-eject"
	l.member.inv.Managed.Membership = selfMembership(l.member.id, fresh)
	if commands := l.send(&l.member, nil).Commands; len(commands) != 0 {
		t.Fatalf("an unaccepted cluster authorized commands: %+v", commands)
	}
	if got := l.a.clusterOf(l.member.id); got != l.master.cluster {
		t.Fatalf("a member left its cluster with no report from the master: %s", got)
	}
	var count int
	if err := l.a.c.db.QueryRow("SELECT count(*) FROM clusters WHERE id=?", fresh).Scan(&count); err != nil || count != 0 {
		t.Fatalf("the unconfirmed cluster was imported: count=%d err=%v", count, err)
	}
	// The master ejects it. Its next membership marks the member ejected, and only then does
	// the host's new cluster become adoptable.
	ejected := l.transferMembership(3, l.master.id)
	for i := range ejected.Members {
		if ejected.Members[i].HostID == l.member.id {
			ejected.Members[i].Status = "ejected"
		}
	}
	l.master.inv.Managed.Membership = ejected
	l.send(&l.master, nil)
	l.send(&l.member, nil)
	if got := l.a.clusterOf(l.member.id); got != fresh {
		t.Fatalf("the ejected host was not adopted into its new cluster: %s", got)
	}
}

// TestClusterJoinInvitationScrubbedAfterARestartInsideTheTTL: the scrub's only timer dies with
// the process, and a Controller restarted inside the invitation's lifetime finds the row still
// young and declines to scrub it. Without a periodic sweep the invitation and the cluster CA sit
// in managed_resources.command until someone happens to call a cluster route.
func TestClusterJoinInvitationScrubbedAfterARestartInsideTheTTL(t *testing.T) {
	l := newJoinLab(t)
	if w := l.addMember(l.joinRequest("inside-ttl"), labInvitation); w.Code != http.StatusAccepted {
		t.Fatalf("join: %d %s", w.Code, w.Body.String())
	}
	dir := l.a.c.cfg.DataDir
	if err := l.a.c.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := Open(Config{DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	l.a.c = restarted
	// The restart is inside the TTL, so the start-time scrub correctly leaves it alone.
	if stored := l.storedCommand(t); stored.Cluster.Invitation != labInvitationToken {
		t.Fatalf("the young invitation was scrubbed too early: %+v", stored.Cluster)
	}
	// Time passes and no cluster route is ever called again.
	expired := time.Now().Add(-clusterJoinInvitationTTL - time.Minute).UTC().Format(time.RFC3339Nano)
	if _, err = l.a.c.db.Exec("UPDATE operations SET created_at=? WHERE id IN (SELECT operation_id FROM managed_resources WHERE kind='cluster-join')", expired); err != nil {
		t.Fatal(err)
	}
	l.a.c.mu.Lock()
	l.a.c.joinScrubbed = time.Time{}
	l.a.c.mu.Unlock()
	l.a.c.healthTick(map[string]pendingHealth{})
	if stored := l.storedCommand(t); stored.Cluster.Invitation != "" || stored.Cluster.ClusterCAPEM != "" {
		t.Fatalf("a restarted Controller kept an expired invitation: %+v", stored.Cluster)
	}
}

// TestExpiredClusterJoinFailsInsteadOfBeingRedeliveredEmpty: once the invitation is scrubbed the
// command cannot do its job, so it must stop being a command. An uncollected join fails with
// the reason, and a join already collected by the host is never sent again stripped of the
// credential it needs.
func TestExpiredClusterJoinFailsInsteadOfBeingRedeliveredEmpty(t *testing.T) {
	l := newJoinLab(t)
	if w := l.addMember(l.joinRequest("expired"), labInvitation); w.Code != http.StatusAccepted {
		t.Fatalf("join: %d %s", w.Code, w.Body.String())
	}
	expired := time.Now().Add(-clusterJoinInvitationTTL - time.Minute).UTC().Format(time.RFC3339Nano)
	if _, err := l.a.c.db.Exec("UPDATE operations SET created_at=? WHERE id IN (SELECT operation_id FROM managed_resources WHERE kind='cluster-join')", expired); err != nil {
		t.Fatal(err)
	}
	l.a.c.scrubClusterJoinInvitations()
	var status, failure string
	if err := l.a.c.db.QueryRow("SELECT o.status,o.error FROM operations o JOIN managed_resources r ON r.operation_id=o.id WHERE r.kind='cluster-join'").Scan(&status, &failure); err != nil {
		t.Fatal(err)
	}
	if status != "failed" || failure != clusterJoinInvitationExpired {
		t.Fatalf("an uncollected expired join stayed deliverable: %s %q", status, failure)
	}
	if commands := l.send(&l.member, nil).Commands; len(commands) != 0 {
		t.Fatalf("an expired join was still delivered: %+v", commands)
	}
	// A dispatched response may have been lost. Until expiry the exact command is retried;
	// after expiry the secret is scrubbed but the uncertain operation is not declared failed.
	if w := l.addMember(l.joinRequest("collected"), labInvitation); w.Code != http.StatusAccepted {
		t.Fatalf("second join: %d %s", w.Code, w.Body.String())
	}
	if commands := l.send(&l.member, nil).Commands; len(commands) != 1 || commands[0].Cluster.Invitation != labInvitationToken {
		t.Fatalf("the join was not delivered with its invitation: %+v", commands)
	}
	l.a.c.scrubClusterJoinInvitations()
	retry := l.send(&l.member, nil).Commands
	if len(retry) != 1 || retry[0].Cluster == nil || retry[0].Cluster.Invitation != labInvitationToken {
		t.Fatalf("the dispatched invitation was not retried: %+v", retry)
	}
	if _, err := l.a.c.db.Exec("UPDATE operations SET created_at=? WHERE id=?", expired, retry[0].OperationID); err != nil {
		t.Fatal(err)
	}
	if commands := l.send(&l.member, nil).Commands; len(commands) != 0 {
		t.Fatalf("an expired join was redelivered: %+v", commands)
	}
	var second string
	if err := l.a.c.db.QueryRow("SELECT o.status FROM operations o JOIN managed_resources r ON r.operation_id=o.id WHERE r.kind='cluster-join' AND r.id<>'' ORDER BY o.rowid DESC LIMIT 1").Scan(&second); err != nil {
		t.Fatal(err)
	}
	if second != "dispatched" {
		t.Fatalf("a join in progress on the host was declared %s", second)
	}
}

func TestLostJoinResponseRedeliveredAfterControllerRestart(t *testing.T) {
	l := newJoinLab(t)
	if w := l.addMember(l.joinRequest("lost-before-restart"), labInvitation); w.Code != http.StatusAccepted {
		t.Fatalf("join: %d %s", w.Code, w.Body.String())
	}
	first := l.send(&l.member, nil).Commands
	if len(first) != 1 {
		t.Fatalf("first delivery: %+v", first)
	}
	dir := l.a.c.cfg.DataDir
	if err := l.a.c.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := Open(Config{DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	l.a.c = restarted
	retry := l.send(&l.member, nil).Commands
	if len(retry) != 1 || retry[0].OperationID != first[0].OperationID || retry[0].Cluster == nil || retry[0].Cluster.Invitation != labInvitationToken {
		t.Fatalf("lost response was not redelivered after restart: %+v", retry)
	}
}

// TestClusterJoinMaintenanceAndHostNetworkRoutesRequireASession is the boundary check the newer
// routes never got: no session, no mutation, whatever the body says.
func TestClusterJoinMaintenanceAndHostNetworkRoutesRequireASession(t *testing.T) {
	l := newJoinLab(t)
	anonymous := &testClient{t: t, c: l.a.c}
	anonymous.call("POST", "/api/v1/clusters/"+l.master.cluster+"/members", l.joinRequest("anon"), nil, http.StatusUnauthorized)
	anonymous.call("POST", "/api/v1/clusters/"+l.master.cluster+"/members/"+l.member.id+"/maintenance", map[string]any{"request_id": "anon-2", "maintenance": true}, nil, http.StatusUnauthorized)
	anonymous.call("POST", "/api/v1/hosts/"+l.master.id+"/network", map[string]any{"request_id": "anon-3"}, nil, http.StatusUnauthorized)
	anonymous.call("GET", "/api/v1/hosts/"+l.master.id+"/network", nil, nil, http.StatusUnauthorized)
	anonymous.call("GET", "/api/v1/clusters/"+l.master.cluster+"/join-candidates", nil, nil, http.StatusUnauthorized)
}

// TestADisclaimedMasteryStaysInsideTheCluster: the master a report names is a value its reporter
// fully controls, so a master disclaiming the row must not be able to hand it to a host of
// another cluster. That host never refreshes this cluster's mirrors, and the cluster's page would
// render the other cluster's membership.
func TestADisclaimedMasteryStaysInsideTheCluster(t *testing.T) {
	l := newTransferLab(t)
	l.clusterLabResources(l.member.id, nil, nil)
	l.send(&l.master, nil)
	enrolled := l.a.enroll(l.a.token(l.a.site(), ""), csr(t))
	outsider := joinHost{id: enrolled.HostID, cluster: l.a.clusterOf(enrolled.HostID)}

	claim := l.transferMembership(3, outsider.id, outsider)
	l.master.inv.Managed.Membership = claim
	l.send(&l.master, nil)

	if got := recordedMaster(t, l, l.master.cluster); got != l.master.id {
		t.Fatalf("a master handed its cluster row to a host of another cluster: master is %s", got)
	}
	var host string
	if err := l.a.c.db.QueryRow("SELECT host_id FROM managed_resources WHERE id='cluster-nfs'").Scan(&host); err != nil || host != l.master.id {
		t.Fatalf("the cluster's mirrors were re-keyed onto a host of another cluster: %s (%v)", host, err)
	}
}

// TestMasterJoinAfterEjectRemovesItsFormerCluster: every Controller eject leaves a finished
// cluster-transfer row under the master's cluster. Once the master joins another cluster that row is
// replay history, so it must not keep a cluster with no hosts whose master is now elsewhere.
func TestMasterJoinAfterEjectRemovesItsFormerCluster(t *testing.T) {
	l := newTransferLab(t)
	former := l.master.cluster
	var accepted transferAcceptance
	read(t, l.a.call("DELETE", l.ejectPath(), map[string]any{"request_id": "eject-then-join", "confirmation": "core"}, nil, 202), &accepted)
	if commands := l.send(&l.master, nil).Commands; len(commands) != 1 || commands[0].Kind != "cluster-transfer" {
		t.Fatalf("master did not receive the eject: %+v", commands)
	}
	l.send(&l.master, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: accepted.Operation.ID, Status: "succeeded"}}
	})
	ejected := l.transferMembership(3, l.master.id)
	for i := range ejected.Members {
		if ejected.Members[i].HostID == l.member.id {
			ejected.Members[i].Status = "ejected"
		}
	}
	l.master.inv.Managed.Membership = ejected
	l.send(&l.master, nil)
	l.member.inv.Managed.Membership = selfMembership(l.member.id, "cluster-after-eject")
	l.send(&l.member, nil)
	if got := l.a.clusterOf(l.member.id); got != "cluster-after-eject" {
		t.Fatalf("ejected host was not re-homed: %s", got)
	}

	var site string
	if err := l.a.c.db.QueryRow("SELECT site_id FROM clusters WHERE id=?", former).Scan(&site); err != nil {
		t.Fatal(err)
	}
	enrolled := l.a.enroll(l.a.token(site, ""), csr(t))
	destination := joinHost{id: enrolled.HostID, cert: certificate(t, enrolled.CertificatePEM), cluster: l.a.clusterOf(enrolled.HostID), caps: []string{}}
	destination.inv = protocol.Inventory{Hostname: "core", AgentVersion: "0.3.5", NICs: labNICs("nex0"), Managed: &protocol.ManagedState{}}
	joined := &protocol.ClusterMembership{ClusterID: destination.cluster, MasterHostID: destination.id, Generation: 2, Members: []protocol.ClusterMember{
		{HostID: destination.id, Hostname: destination.id, CertificateSHA256: labCertificateHash, Generation: 2, Status: "ready", ObservedAt: time.Now().UTC()},
		{HostID: l.master.id, Hostname: l.master.id, CertificateSHA256: labCertificateHash, Generation: 2, Status: "ready", ObservedAt: time.Now().UTC()},
	}}
	destination.inv.Managed.Membership = joined
	l.send(&destination, nil)
	l.master.inv.Managed.Membership = joined
	l.send(&l.master, nil)
	if got := l.a.clusterOf(l.master.id); got != destination.cluster {
		t.Fatalf("joining master was not adopted into the destination cluster: %s", got)
	}

	var clusters int
	if err := l.a.c.db.QueryRow("SELECT count(*) FROM clusters WHERE id=?", former).Scan(&clusters); err != nil || clusters != 0 {
		t.Fatalf("the master's former cluster survived its join: rows=%d err=%v", clusters, err)
	}
	var historyCluster string
	if err := l.a.c.db.QueryRow("SELECT cluster_id FROM managed_resources WHERE operation_id=?", accepted.Operation.ID).Scan(&historyCluster); err != nil || historyCluster != destination.cluster {
		t.Fatalf("eject history did not follow the host: cluster=%q err=%v", historyCluster, err)
	}
}
