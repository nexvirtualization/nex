// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"net/http"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const projectionEmptyMember = "4f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c"

func projectionMembership() protocol.ClusterMembership {
	return protocol.ClusterMembership{ClusterID: handoverCluster, MasterHostID: handoverMaster, Generation: 1, Members: []protocol.ClusterMember{
		{HostID: handoverMaster, Hostname: "master", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
		{HostID: handoverMember, Hostname: "offline-owner", CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"},
		{HostID: projectionEmptyMember, Hostname: "offline-empty", CertificateSHA256: strings.Repeat("c", 64), Generation: 1, Status: "ready"},
	}}
}

func TestMembershipProjectsOfflineMembersWithoutVMs(t *testing.T) {
	a := newClient(t)
	site := a.site()
	master := a.enrollWith(protocol.EnrollRequest{Token: a.token(site, ""), CSRPEM: csr(t), Hostname: "master", HostID: handoverMaster, ClusterID: handoverCluster, ClusterName: "Core cluster"}, http.StatusOK)
	membership := projectionMembership()
	spec := vmSpec(handoverCluster, handoverMember, "Offline guest", "disk", "net", "")
	spec.ID = "3f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c"
	spec.NICs[0].MAC = protocol.NICMAC(spec.ID, 0, spec.NICs[0])
	managed := &protocol.ManagedState{Membership: &membership, ClusterVMOwnersReported: true, ClusterVMOwners: []protocol.ClusterVMOwnership{{VMID: spec.ID, HostID: spec.HostID, ClusterID: spec.ClusterID, Revision: spec.Revision, Spec: &spec}}}
	report := func(seq uint64) protocol.ReportResponse {
		return a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: seq, Inventory: &protocol.Inventory{Managed: managed}})
	}
	first := report(1)
	hosts := a.hosts()
	if len(hosts) != 3 {
		t.Fatalf("master import projected %d hosts, want master and both offline members: %+v", len(hosts), hosts)
	}
	for _, member := range membership.Members {
		found := false
		for _, host := range hosts {
			if host.ID != member.HostID {
				continue
			}
			found = true
			if host.ClusterID != handoverCluster || host.Hostname != member.Hostname {
				t.Fatalf("lost Core host identity: %+v", host)
			}
			if host.ID != handoverMaster && (host.Connection != "unknown" || host.LastSeen != nil || host.Inventory != nil || len(host.Capabilities) != 0) {
				t.Fatalf("offline projection invented observations: %+v", host)
			}
		}
		if !found {
			t.Fatalf("missing member %s", member.HostID)
		}
	}
	var credentials int
	if err := a.c.db.QueryRow("SELECT count(*) FROM certificates WHERE host_id IN (?,?)", handoverMember, projectionEmptyMember).Scan(&credentials); err != nil || credentials != 0 {
		t.Fatalf("projection minted credentials: %d, %v", credentials, err)
	}
	tx, err := a.c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{handoverMember, projectionEmptyMember} {
		if err := a.c.placementHost(tx, handoverCluster, id); err == nil {
			t.Errorf("passive member %s acquired workload placement authority", id)
		}
	}
	tx.Rollback()
	var vms []managedAppliance
	read(t, a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
	if len(vms) != 1 || vms[0].HostID != handoverMember || vms[0].State != "unknown" {
		t.Fatalf("offline VM projection: %+v", vms)
	}
	if len(first.Commands) != 1 || first.Commands[0].ControllerHandover == nil || len(first.Commands[0].ControllerHandover.Members) != 2 {
		t.Fatalf("placeholders excluded from automatic handover: %+v", first.Commands)
	}
	again := report(2)
	if len(again.Commands) != 1 || again.Commands[0].OperationID != first.Commands[0].OperationID {
		t.Fatal("repeated report changed handover")
	}
	for _, target := range first.Commands[0].ControllerHandover.Members {
		request := protocol.EnrollRequest{Token: target.Token, CSRPEM: csr(t), HostID: target.HostID, ClusterID: handoverCluster, ClusterName: "Core cluster"}
		// A bound invitation cannot enroll another host or cross a cluster boundary.
		wrong := request
		wrong.HostID = handoverMaster
		a.enrollWith(wrong, http.StatusConflict)
		wrong = request
		wrong.ClusterID = projectionEmptyMember
		a.enrollWith(wrong, http.StatusConflict)
		enrolled := a.enrollWith(request, http.StatusOK)
		if enrolled.HostID != target.HostID || enrolled.ClusterID != handoverCluster {
			t.Fatalf("enrollment changed identity: %+v", enrolled)
		}
	}
	if hosts := a.hosts(); len(hosts) != 3 {
		t.Fatalf("enrollment duplicated hosts: %+v", hosts)
	}
	read(t, a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
	if len(vms) != 1 || vms[0].ID != spec.ID {
		t.Fatalf("enrollment duplicated VM: %+v", vms)
	}
}

func TestMembershipHostProjectionRequiresAcceptedMasterEvidence(t *testing.T) {
	for _, reason := range []string{"member-report", "foreign-cluster", "invalid", "older-generation", "pending", "ejected"} {
		t.Run(reason, func(t *testing.T) {
			l := newHandoverLab(t)
			membership := projectionMembership()
			switch reason {
			case "member-report":
				membership.MasterHostID = handoverMember
			case "foreign-cluster":
				membership.ClusterID = projectionEmptyMember
			case "invalid":
				membership.Members[2].CertificateSHA256 = "invalid"
			case "older-generation":
				newer := membership
				newer.Generation = 2
				newer.Members = append([]protocol.ClusterMember(nil), membership.Members[:1]...)
				newer.Members[0].Generation = 2
				l.a.report(certificate(t, l.masterCert.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &newer}}})
			case "pending":
				membership.Members[2].Status = "pending"
			case "ejected":
				membership.Members[2].Status = "ejected"
			}
			l.a.report(certificate(t, l.masterCert.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 2, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership}}})
			var count int
			if err := l.a.c.db.QueryRow("SELECT count(*) FROM hosts WHERE id=?", projectionEmptyMember).Scan(&count); err != nil || count != 0 {
				t.Fatalf("unaccepted member projected: %d, %v", count, err)
			}
		})
	}
}

func TestMembershipHostProjectionPreservesExistingIdentities(t *testing.T) {
	for _, kind := range []string{"enrolled", "revoked", "foreign-cluster"} {
		t.Run(kind, func(t *testing.T) {
			l := newHandoverLab(t)
			cluster := handoverCluster
			revoked := 0
			if kind == "foreign-cluster" {
				foreign := l.a.enroll(l.a.token(l.site, ""), csr(t))
				cluster = l.a.clusterOf(foreign.HostID)
			}
			if kind == "revoked" {
				revoked = 1
			}
			if _, err := l.a.c.db.Exec("INSERT INTO hosts(id,cluster_id,hostname,revoked,sequence) VALUES(?,?,?,?,7)", projectionEmptyMember, cluster, "held-identity", revoked); err != nil {
				t.Fatal(err)
			}
			if kind == "enrolled" {
				if _, err := l.a.c.db.Exec("INSERT INTO certificates VALUES(?,?,?,?,?)", "held-certificate", projectionEmptyMember, "held-csr", "held-pem", 1); err != nil {
					t.Fatal(err)
				}
			}
			membership := projectionMembership()
			l.a.report(certificate(t, l.masterCert.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership}}})
			var gotCluster, hostname string
			var gotRevoked, sequence, credentials int
			if err := l.a.c.db.QueryRow("SELECT cluster_id,hostname,revoked,sequence,(SELECT count(*) FROM certificates WHERE host_id=hosts.id) FROM hosts WHERE id=?", projectionEmptyMember).Scan(&gotCluster, &hostname, &gotRevoked, &sequence, &credentials); err != nil {
				t.Fatal(err)
			}
			wantCredentials := 0
			if kind == "enrolled" {
				wantCredentials = 1
			}
			if gotCluster != cluster || hostname != "held-identity" || gotRevoked != revoked || sequence != 7 || credentials != wantCredentials {
				t.Fatalf("existing identity overwritten: %s %s revoked=%d sequence=%d credentials=%d", gotCluster, hostname, gotRevoked, sequence, credentials)
			}
			l.a.enrollWith(protocol.EnrollRequest{Token: l.a.token(l.site, ""), CSRPEM: csr(t), HostID: projectionEmptyMember, ClusterID: handoverCluster, ClusterName: "Core cluster"}, http.StatusConflict)
		})
	}
}

func TestPlaceholderEnrollmentRequiresCurrentAcceptedMembership(t *testing.T) {
	for _, status := range []string{"pending", "ejected", "removed", "revoked"} {
		t.Run(status, func(t *testing.T) {
			l := newHandoverLab(t)
			membership := projectionMembership()
			report := func(sequence uint64, membership protocol.ClusterMembership) {
				l.a.report(certificate(t, l.masterCert.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership}}})
			}
			report(1, membership)
			if status == "revoked" {
				l.a.call("POST", "/api/v1/hosts/"+projectionEmptyMember+"/revoke", nil, nil, http.StatusOK)
			} else {
				next := projectionMembership()
				next.Generation = 2
				for i := range next.Members {
					next.Members[i].Generation = 2
				}
				if status == "removed" {
					next.Members = next.Members[:2]
				} else {
					next.Members[2].Status = status
				}
				report(2, next)
				// A later envelope containing stale ready evidence cannot restore admission.
				report(3, membership)
			}
			l.a.enrollWith(protocol.EnrollRequest{Token: l.a.token(l.site, ""), CSRPEM: csr(t), HostID: projectionEmptyMember, ClusterID: handoverCluster}, http.StatusConflict)
			var credentials int
			if err := l.a.c.db.QueryRow("SELECT count(*) FROM certificates WHERE host_id=?", projectionEmptyMember).Scan(&credentials); err != nil || credentials != 0 {
				t.Fatalf("refused enrollment issued credentials: %d, %v", credentials, err)
			}
		})
	}
}
