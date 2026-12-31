// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestEjectedOfflineHostLeavesActiveClusterProjections(t *testing.T) {
	for _, revoked := range []bool{false, true} {
		name := "disconnected"
		if revoked {
			name = "revoked"
		}
		t.Run(name, func(t *testing.T) {
			l := newTransferLab(t)
			l.adoptMemberVM()
			l.member.inv.Managed.Media = []protocol.Media{{ID: "member-media", StorageID: "member-iso", Name: "local.iso", SizeBytes: 1 << 20, SHA256: strings.Repeat("a", 64)}}
			l.send(&l.member, nil)
			l.clusterLabResources(l.member.id, nil, nil)
			l.send(&l.master, nil)
			var operations, audit int
			if err := l.a.c.db.QueryRow("SELECT count(*) FROM operations WHERE host_id=?", l.member.id).Scan(&operations); err != nil {
				t.Fatal(err)
			}
			if err := l.a.c.db.QueryRow("SELECT count(*) FROM audit").Scan(&audit); err != nil {
				t.Fatal(err)
			}
			if revoked {
				l.a.call(http.MethodPost, "/api/v1/hosts/"+l.member.id+"/revoke", nil, nil, http.StatusOK)
			}
			ejected := l.transferMembership(3, l.master.id)
			for i := range ejected.Members {
				if ejected.Members[i].HostID == l.member.id {
					ejected.Members[i].Status = "ejected"
				}
			}
			l.master.inv.Managed.Membership = ejected
			l.send(&l.master, nil)

			expectedHosts := 1
			assertDetached := func() {
				t.Helper()
				var hosts []protocol.Host
				read(t, l.a.call(http.MethodGet, "/api/v1/hosts", nil, nil, http.StatusOK), &hosts)
				for _, host := range hosts {
					if host.ID == l.member.id && host.ClusterID == l.master.cluster {
						t.Fatalf("ejected host retains an active old-cluster assignment: %+v", host)
					}
				}
				if len(hosts) != expectedHosts {
					t.Fatalf("active host count includes a removed identity: %+v", hosts)
				}
				base := "/api/v1/hosts/" + l.member.id
				for _, path := range []string{"/stats?range=10m", "/hardware", "/network", "/updates"} {
					l.a.call(http.MethodGet, base+path, nil, nil, http.StatusNotFound)
				}
				l.a.call(http.MethodPost, base+"/console", struct{}{}, nil, http.StatusNotFound)
				l.a.call(http.MethodPost, base+"/operations", map[string]string{"kind": "refresh-inventory", "request_id": "removed-host-refresh"}, nil, http.StatusNotFound)
				var networks []protocol.NetworkRegistration
				read(t, l.a.call(http.MethodGet, "/api/v1/networks", nil, nil, http.StatusOK), &networks)
				if len(networks) != 1 || networks[0].ID != "cluster-vlan" {
					t.Fatalf("old host-local network remained or valid cluster network disappeared: %+v", networks)
				}
				var storage []protocol.StorageRegistration
				read(t, l.a.call(http.MethodGet, "/api/v1/storage", nil, nil, http.StatusOK), &storage)
				if len(storage) != 1 || storage[0].ID != "cluster-nfs" {
					t.Fatalf("old host-local storage remained or valid cluster storage disappeared: %+v", storage)
				}
				var media []protocol.Media
				read(t, l.a.call(http.MethodGet, "/api/v1/media", nil, nil, http.StatusOK), &media)
				if len(media) != 1 || media[0].ID != protocol.MediaIDForFile("cluster-nfs", "debian.iso") {
					t.Fatalf("old host-local media remained or valid cluster media disappeared: %+v", media)
				}
				var vms []map[string]any
				read(t, l.a.call(http.MethodGet, "/api/v1/vms", nil, nil, http.StatusOK), &vms)
				if len(vms) != 0 {
					t.Fatalf("old host-local VM remains in active inventory: %+v", vms)
				}
				var current int
				if err := l.a.c.db.QueryRow("SELECT count(*) FROM operations WHERE host_id=?", l.member.id).Scan(&current); err != nil || current != operations {
					t.Fatalf("ejection deleted operation history: %d, want %d (%v)", current, operations, err)
				}
				if err := l.a.c.db.QueryRow("SELECT count(*) FROM audit").Scan(&current); err != nil || current < audit {
					t.Fatalf("ejection deleted audit history: %d, want at least %d (%v)", current, audit, err)
				}
			}
			assertDetached()
			vm := l.member.inv.Managed.VMs[0].ID
			l.a.call(http.MethodPost, "/api/v1/vms/"+vm+"/power", map[string]string{"request_id": "detached-power", "action": "start"}, nil, http.StatusNotFound)
			l.a.call(http.MethodPost, migratePath(vm), map[string]string{"request_id": "detached-migrate", "target_host_id": l.master.id}, nil, http.StatusNotFound)
			tx, err := l.a.c.db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := readyResource(tx, "member-net", "network-register", l.master.cluster, l.member.id); err == nil {
				t.Fatal("detached local network is still usable by direct resource ID")
			}
			tx.Rollback()
			// Replacement identities deliberately have the same hostname as the old host.
			var site string
			if err := l.a.c.db.QueryRow("SELECT site_id FROM clusters WHERE id=?", l.master.cluster).Scan(&site); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				enrolled := l.a.enroll(l.a.token(site, ""), csr(t))
				h := joinHost{id: enrolled.HostID, cert: certificate(t, enrolled.CertificatePEM), cluster: l.a.clusterOf(enrolled.HostID), caps: l.member.caps}
				next := *l.master.inv.Managed.Membership
				next.Members = append([]protocol.ClusterMember{}, next.Members...)
				next.Generation++
				next.Members = append(next.Members, protocol.ClusterMember{HostID: h.id, Hostname: "core", CertificateSHA256: labCertificateHash, Generation: next.Generation, Status: "ready"})
				l.master.inv.Managed.Membership = &next
				l.send(&l.master, nil)
				h.inv = protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Membership: &next}}
				l.send(&h, nil)
				expectedHosts++
			}
			assertDetached()
			// Even a later envelope cannot make an older master sample undo the eject.
			current := l.master.inv.Managed.Membership
			l.master.inv.Managed.Membership = l.transferMembership(2, l.master.id)
			l.send(&l.master, nil)
			assertDetached()
			l.master.inv.Managed.Membership = nil
			l.send(&l.master, nil)
			assertDetached()
			l.master.inv.Managed.Membership = current
			if !revoked {
				// A delayed report still claims the old ready membership and local resources.
				l.send(&l.member, nil)
				assertDetached()
				claim := *l.member.inv.Managed.Membership
				claim.MasterHostID, claim.Generation = l.member.id, current.Generation+1
				l.member.inv.Managed.Membership = &claim
				l.send(&l.member, nil)
				assertDetached()
			}
			cfg := l.a.c.cfg
			if err := l.a.c.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := Open(cfg)
			if err != nil {
				t.Fatal(err)
			}
			l.a.c = reopened
			assertDetached()
			if !revoked {
				// The same enrolled identity can return with Core's real standalone cluster.
				l.member.inv.Managed.Membership = selfMembership(l.member.id, "cluster-returned")
				l.send(&l.member, nil)
				var networks []protocol.NetworkRegistration
				read(t, l.a.call(http.MethodGet, "/api/v1/networks", nil, nil, http.StatusOK), &networks)
				found := false
				for _, network := range networks {
					if network.ID == "member-net" {
						found = network.HostID == l.member.id && network.ClusterID == "cluster-returned"
					}
				}
				if !found {
					t.Fatalf("retained local network was not re-adopted: %+v", networks)
				}
				var storage []protocol.StorageRegistration
				read(t, l.a.call(http.MethodGet, "/api/v1/storage", nil, nil, http.StatusOK), &storage)
				found = false
				for _, repository := range storage {
					if repository.ID == "member-iso" {
						found = repository.HostID == l.member.id && repository.ClusterID == "cluster-returned"
					}
				}
				if !found {
					t.Fatalf("retained local storage was not re-adopted: %+v", storage)
				}
			}
		})
	}
}

func TestEjectedHostStopsProducingHealthAlerts(t *testing.T) {
	l := newTransferLab(t)
	pending := map[string]pendingHealth{}
	l.a.c.healthTick(pending)
	if _, ok := pending[l.member.id+"/connection"]; !ok {
		t.Fatal("current cluster member has no connection observation")
	}
	next := l.transferMembership(3, l.master.id)
	for i := range next.Members {
		if next.Members[i].HostID == l.member.id {
			next.Members[i].Status = "ejected"
		}
	}
	l.master.inv.Managed.Membership = next
	l.send(&l.master, nil)
	l.a.c.healthTick(pending)
	for key := range pending {
		if strings.HasPrefix(key, l.member.id+"/") {
			t.Fatalf("removed host still generates health transitions: %s", key)
		}
	}
	if _, ok := pending[l.master.id+"/connection"]; !ok {
		t.Fatal("ejection suppressed the remaining host's health observations")
	}
}

func TestEjectedHostCannotAttachPreviouslyIssuedRelays(t *testing.T) {
	l := newTransferLab(t)
	l.send(&l.member, nil)
	var ticket struct {
		Ticket    string `json:"ticket"`
		WebSocket string `json:"websocket"`
	}
	read(t, l.a.call(http.MethodPost, "/api/v1/hosts/"+l.member.id+"/console", struct{}{}, nil, http.StatusCreated), &ticket)
	claimHostTerminal(l.a.c, ticket.Ticket)
	channel, _ := l.a.c.stats.open(l.member.id)
	defer l.a.c.stats.close(l.member.id, channel)
	response := l.send(&l.member, nil)
	if len(response.Consoles) != 1 || response.Consoles[0].Token != ticket.Ticket ||
		len(response.StatsChannels) != 1 || response.StatsChannels[0].Token != channel.token {
		t.Fatalf("pre-eject relay requests were not delivered: %+v", response)
	}
	membership := l.transferMembership(3, l.master.id)
	for i := range membership.Members {
		if membership.Members[i].HostID == l.member.id {
			membership.Members[i].Status = "ejected"
		}
	}
	l.master.inv.Managed.Membership = membership
	l.send(&l.master, nil)

	// No member heartbeat has arrived to retire these previously delivered tokens.
	request := httptest.NewRequest(http.MethodGet, "https://nex.test"+ticket.WebSocket, nil)
	request.Header.Set("Origin", "https://nex.test")
	request.AddCookie(l.a.cookie)
	recorder := httptest.NewRecorder()
	l.a.c.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("browser attached an ejected host console: %d", recorder.Code)
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/agent/console/"+ticket.Ticket, nil)
	request.SetPathValue("token", ticket.Ticket)
	recorder = httptest.NewRecorder()
	l.a.c.agentConsole(recorder, request, l.member.id)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("ejected host attached a pre-issued console: %d", recorder.Code)
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/agent/stats/"+channel.token, nil)
	request.SetPathValue("token", channel.token)
	request.Header.Set("Upgrade", "nex-stats")
	recorder = httptest.NewRecorder()
	l.a.c.agentStats(recorder, request, l.member.id)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("ejected host attached a pre-issued stats channel: %d", recorder.Code)
	}
}
