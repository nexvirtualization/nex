// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func restartEjectionEvidenceController(t *testing.T, a *testClient) {
	t.Helper()
	dir := a.c.cfg.DataDir
	if err := a.c.Close(); err != nil {
		t.Fatal(err)
	}
	c, err := Open(Config{DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	a.c = c
	w := a.call("POST", "/api/v1/session", map[string]string{"username": "root", "password": "a-long-test-password"}, nil, http.StatusOK)
	a.cookie = w.Result().Cookies()[0]
	var session map[string]string
	read(t, w, &session)
	a.csrf = session["csrf_token"]
}

func assertEjectionEvidenceViews(t *testing.T, l *joinLab, active ...string) {
	t.Helper()
	var hosts []protocol.Host
	read(t, l.a.call("GET", "/api/v1/hosts", nil, nil, http.StatusOK), &hosts)
	var actual []string
	for _, host := range hosts {
		if host.ClusterID == l.master.cluster {
			actual = append(actual, host.ID)
		}
	}
	slices.Sort(actual)
	want := append([]string(nil), active...)
	slices.Sort(want)
	if !slices.Equal(actual, want) {
		t.Fatalf("active hosts = %v, want %v", actual, want)
	}
	var members clusterMembersView
	read(t, l.a.call("GET", "/api/v1/clusters/"+l.master.cluster+"/members", nil, nil, http.StatusOK), &members)
	for _, member := range members.Members {
		if member.HostID == l.member.id {
			t.Fatalf("ejected identity returned as an operational member: %+v", member)
		}
	}
	for _, id := range active {
		if !slices.ContainsFunc(members.Members, func(member clusterMemberView) bool { return member.HostID == id }) {
			t.Fatalf("surviving member disappeared: %s from %+v", id, members.Members)
		}
	}
	var networks []protocol.NetworkRegistration
	read(t, l.a.call("GET", "/api/v1/networks", nil, nil, http.StatusOK), &networks)
	for _, network := range networks {
		if network.HostID == l.member.id && network.ClusterID == l.master.cluster {
			t.Fatalf("ejected host's network returned: %+v", network)
		}
	}
}

func evidenceEjection(l *joinLab, generation uint64, master string, extra ...joinHost) *protocol.ClusterMembership {
	membership := l.transferMembership(generation, master, extra...)
	for i := range membership.Members {
		if membership.Members[i].HostID == l.member.id {
			membership.Members[i].Status = "ejected"
		}
	}
	return membership
}

func TestEjectionEvidenceSurvivesOutgoingFirstMasterGaps(t *testing.T) {
	for _, destination := range []string{"old-inventory", "no-inventory", "unenrolled"} {
		t.Run(destination, func(t *testing.T) {
			l := newTransferLab(t)
			third := l.joinThird(t)
			fourth := l.joinThird(t)
			l.master.inv.Managed.Membership = l.transferMembership(4, l.master.id, third, fourth)
			l.send(&l.master, nil)
			l.member.inv.Managed.Networks = []protocol.NetworkRegistration{{ID: "evidence-local", ClusterID: l.master.cluster, HostID: l.member.id, Name: "Local bridge", Kind: "bridge", Source: "br0"}}
			l.send(&l.member, nil)
			l.master.inv.Managed.Membership = evidenceEjection(l, 5, l.master.id, third, fourth)
			l.send(&l.master, nil)
			assertEjectionEvidenceViews(t, l, l.master.id, third.id, fourth.id)

			target := third.id
			if destination == "no-inventory" {
				l.a.call("POST", "/api/v1/hosts/"+third.id+"/revoke", nil, nil, http.StatusOK)
				var site string
				if err := l.a.c.db.QueryRow("SELECT site_id FROM clusters WHERE id=?", l.master.cluster).Scan(&site); err != nil {
					t.Fatal(err)
				}
				replacement := l.a.enroll(l.a.token(site, third.id), csr(t))
				third.cert, third.seq = certificate(t, replacement.CertificatePEM), 0
			}
			if destination == "unenrolled" {
				target = "3c4d5e6f-7081-4293-a4b5-c6d7e8f90123"
			}
			handoff := evidenceEjection(l, 6, target, third, fourth)
			if destination == "unenrolled" {
				handoff.Members = append(handoff.Members, protocol.ClusterMember{HostID: target, Hostname: "core-destination", CertificateSHA256: labCertificateHash, Generation: 6, Status: "ready"})
			}
			l.master.inv.Managed.Membership = handoff
			l.send(&l.master, nil)
			active := []string{l.master.id, third.id, fourth.id}
			if destination == "unenrolled" {
				// Accepted ready membership projects the successor before it enrolls.
				active = append(active, target)
			}
			assertEjectionEvidenceViews(t, l, active...)
			restartEjectionEvidenceController(t, l.a)
			assertEjectionEvidenceViews(t, l, active...)
			// A delayed unrevoked report is accepted, but cannot restore old membership.
			l.send(&l.member, nil)
			assertEjectionEvidenceViews(t, l, active...)
		})
	}
}

func TestEjectionEvidenceSurvivesMasterReplacementAndOlderFirstSample(t *testing.T) {
	l := newTransferLab(t)
	third := l.joinThird(t)
	l.master.inv.Managed.Membership = evidenceEjection(l, 4, l.master.id, third)
	l.send(&l.master, nil)
	l.forget(&l.master)
	assertEjectionEvidenceViews(t, l, l.master.id, third.id)
	for _, member := range l.members(t).Members {
		if member.Status != "unknown" {
			t.Fatalf("stale master still supplied a current member observation: %+v", member)
		}
	}
	l.a.call("POST", "/api/v1/hosts/"+l.master.id+"/revoke", nil, nil, http.StatusOK)
	assertEjectionEvidenceViews(t, l, l.master.id, third.id)
	restartEjectionEvidenceController(t, l.a)
	assertEjectionEvidenceViews(t, l, l.master.id, third.id)
	var site string
	if err := l.a.c.db.QueryRow("SELECT site_id FROM clusters WHERE id=?", l.master.cluster).Scan(&site); err != nil {
		t.Fatal(err)
	}
	replacement := l.a.enroll(l.a.token(site, l.master.id), csr(t))
	l.master.cert, l.master.seq = certificate(t, replacement.CertificatePEM), 0
	assertEjectionEvidenceViews(t, l, l.master.id, third.id)
	restartEjectionEvidenceController(t, l.a)
	assertEjectionEvidenceViews(t, l, l.master.id, third.id)
	l.master.inv.Managed.Membership = l.transferMembership(3, l.master.id, third)
	l.send(&l.master, nil)
	assertEjectionEvidenceViews(t, l, l.master.id, third.id)
	if view := l.members(t); view.Authoritative {
		t.Fatalf("an older first sample made retained membership look freshly observed: %+v", view)
	}
}

func TestEjectionSuppressesPendingWorkButAcknowledgesActualResults(t *testing.T) {
	l := newTransferLab(t)
	third := l.joinThird(t)
	l.send(&l.member, nil)
	queueNetwork := func(request, name string) protocol.NetworkRegistration {
		var network protocol.NetworkRegistration
		read(t, l.a.call("POST", "/api/v1/networks", registrationRequest{RequestID: request, ClusterID: l.master.cluster, HostID: l.member.id, Name: name, Kind: "bridge", Source: "br0"}, nil, http.StatusCreated), &network)
		return network
	}
	var refresh protocol.Operation
	read(t, l.a.call("POST", "/api/v1/hosts/"+l.member.id+"/operations", map[string]string{"request_id": "evidence-refresh", "kind": "refresh-inventory"}, nil, http.StatusAccepted), &refresh)
	delivered := queueNetwork("evidence-delivered", "Delivered")
	if commands := l.send(&l.member, nil).Commands; !slices.ContainsFunc(commands, func(cmd protocol.Command) bool { return cmd.OperationID == delivered.OperationID }) {
		t.Fatalf("initial work was not dispatched: %+v", commands)
	}
	queued := queueNetwork("evidence-queued", "Queued")
	l.a.call("POST", "/api/v1/hosts/"+l.member.id+"/console", map[string]any{}, nil, http.StatusCreated)
	l.master.inv.Managed.Membership = evidenceEjection(l, 4, l.master.id, third)
	l.send(&l.master, nil)
	response := l.send(&l.member, nil)
	if len(response.Commands) != 0 || len(response.Consoles) != 0 || len(response.StatsChannels) != 0 {
		t.Fatalf("inactive host received pending work: %+v", response)
	}
	response = l.send(&l.member, func(report *protocol.ReportRequest) {
		report.Results = []protocol.Result{{OperationID: delivered.OperationID, Status: "succeeded"}}
	})
	if !slices.Contains(response.AcknowledgedResults, delivered.OperationID) {
		t.Fatalf("actual result was not acknowledged: %+v", response)
	}
	var operations []protocol.Operation
	read(t, l.a.call("GET", "/api/v1/operations", nil, nil, http.StatusOK), &operations)
	for id, status := range map[string]string{delivered.OperationID: "succeeded", queued.OperationID: "queued", refresh.ID: "dispatched"} {
		if !slices.ContainsFunc(operations, func(operation protocol.Operation) bool { return operation.ID == id && operation.Status == status }) {
			t.Fatalf("ejection fabricated or discarded operation %s (%s): %+v", id, status, operations)
		}
	}
	l.member.inv.Managed.Membership = selfMembership(l.member.id, "evidence-standalone")
	response = l.send(&l.member, nil)
	for _, command := range response.Commands {
		// Refresh is read-only and host-scoped; only old-cluster mutations stay withheld.
		if command.Kind != "refresh-inventory" {
			t.Fatalf("standalone return released old-cluster managed work: %+v", command)
		}
	}
	if len(response.Consoles) != 0 || len(response.StatsChannels) != 0 {
		t.Fatalf("standalone return revived an old live relay: %+v", response)
	}
	var hosts []protocol.Host
	read(t, l.a.call("GET", "/api/v1/hosts", nil, nil, http.StatusOK), &hosts)
	if !slices.ContainsFunc(hosts, func(host protocol.Host) bool {
		return host.ID == l.member.id && host.ClusterID == "evidence-standalone"
	}) {
		t.Fatalf("genuine standalone return was not adopted: %+v", hosts)
	}
	var survivor protocol.Operation
	read(t, l.a.call("POST", "/api/v1/hosts/"+third.id+"/operations", map[string]string{"request_id": "evidence-survivor", "kind": "refresh-inventory"}, nil, http.StatusAccepted), &survivor)
	if response := l.send(&third, nil); !slices.ContainsFunc(response.Commands, func(command protocol.Command) bool { return command.OperationID == survivor.ID }) {
		t.Fatalf("surviving host no longer receives work: %+v", response)
	}
}

func TestMemberSelfReportDoesNotBecomeEjectionEvidence(t *testing.T) {
	l := newTransferLab(t)
	third := l.joinThird(t)
	forged := l.transferMembership(99, l.master.id, third)
	for i := range forged.Members {
		if forged.Members[i].HostID == third.id {
			forged.Members[i].Status = "ejected"
		}
	}
	l.member.inv.Managed.Membership = forged
	l.send(&l.member, nil)
	var hosts []protocol.Host
	read(t, l.a.call("GET", "/api/v1/hosts", nil, nil, http.StatusOK), &hosts)
	if !slices.ContainsFunc(hosts, func(host protocol.Host) bool { return host.ID == third.id }) {
		t.Fatal("an arbitrary member report retired an active host")
	}
}

// Start a real browser request; observing its queued channel only synchronizes setup.
// Every removal assertion below is against the public report or tunnel endpoints.
func pendingEjectionStatsRequest(t *testing.T, a *testClient, host string) <-chan *httptest.ResponseRecorder {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	request := httptest.NewRequest("GET", "https://nex.test/api/v1/hosts/"+host+"/stats?range=10m", nil).WithContext(ctx)
	request.AddCookie(a.cookie)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		response := httptest.NewRecorder()
		a.c.Handler().ServeHTTP(response, request)
		done <- response
	}()
	t.Cleanup(cancel)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		a.c.stats.mu.Lock()
		pending := a.c.stats.channels[host] != nil
		a.c.stats.mu.Unlock()
		if pending {
			return done
		}
		select {
		case response := <-done:
			t.Fatalf("stats request did not wait for Core: %d %s", response.Code, response.Body.String())
		case <-time.After(time.Millisecond):
		}
	}
	t.Fatal("stats request did not reach the relay")
	return done
}

func TestStandaloneReturnInvalidatesPreEjectionLiveCredentials(t *testing.T) {
	for _, delivered := range []bool{false, true} {
		name := "pending"
		if delivered {
			name = "delivered"
		}
		t.Run(name, func(t *testing.T) {
			l := newTransferLab(t)
			l.send(&l.member, nil)
			var ticket struct {
				Ticket string `json:"ticket"`
			}
			read(t, l.a.call("POST", "/api/v1/hosts/"+l.member.id+"/console", map[string]any{}, nil, http.StatusCreated), &ticket)
			claimHostTerminal(l.a.c, ticket.Ticket)
			statsDone := pendingEjectionStatsRequest(t, l.a, l.member.id)
			var statsToken string
			if delivered {
				response := l.send(&l.member, nil)
				if len(response.Consoles) != 1 || len(response.StatsChannels) != 1 {
					t.Fatalf("initial relay credentials were not delivered: %+v", response)
				}
				statsToken = response.StatsChannels[0].Token
			}
			l.master.inv.Managed.Membership = evidenceEjection(l, 3, l.master.id)
			l.send(&l.master, nil)
			// No inactive heartbeat intervenes: the first returning report is genuinely standalone.
			l.member.inv.Managed.Membership = selfMembership(l.member.id, "evidence-direct-return")
			response := l.send(&l.member, nil)
			if len(response.Consoles) != 0 || len(response.StatsChannels) != 0 {
				t.Fatalf("standalone return released former-cluster relays: %+v", response)
			}
			l.a.call("POST", "/api/v1/agent/console/"+ticket.Ticket, nil, l.member.cert, http.StatusNotFound)
			if delivered {
				request := httptest.NewRequest("POST", "https://nex.test/api/v1/agent/stats/"+statsToken, nil)
				request.Header.Set("Upgrade", "nex-stats")
				request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{l.member.cert}}
				refused := httptest.NewRecorder()
				l.a.c.Handler().ServeHTTP(refused, request)
				if refused.Code != http.StatusNotFound {
					t.Fatalf("retired stats credential remained usable: %d %s", refused.Code, refused.Body.String())
				}
			}
			select {
			case finished := <-statsDone:
				if finished.Code != http.StatusServiceUnavailable {
					t.Fatalf("retired stats query returned %d: %s", finished.Code, finished.Body.String())
				}
			case <-time.After(5 * time.Second):
				t.Fatal("retired stats query did not finish")
			}
		})
	}
}

func TestQueuedJoinDoesNotFollowHostAcrossClusterEjection(t *testing.T) {
	l := newJoinLab(t)
	body := l.joinRequest("evidence-old-join")
	if response := l.addMember(body, labInvitation); response.Code != http.StatusAccepted {
		t.Fatalf("join was not queued: %d %s", response.Code, response.Body.String())
	}
	// The host joins through Core's local API before collecting this Controller's
	// invitation. Its old queued request must not follow it across cluster assignments.
	membership := l.transferMembership(2, l.master.id)
	l.master.inv.Managed.Membership, l.member.inv.Managed.Membership = membership, membership
	l.send(&l.master, nil)
	if response := l.send(&l.member, nil); len(response.Commands) != 0 {
		t.Fatalf("old source-cluster work followed the joined host: %+v", response)
	}
	l.master.inv.Managed.Membership = evidenceEjection(l, 3, l.master.id)
	l.send(&l.master, nil)
	l.member.inv.Managed.Membership = selfMembership(l.member.id, "evidence-after-old-join")
	if response := l.send(&l.member, nil); len(response.Commands) != 0 {
		t.Fatalf("standalone return released an old join invitation: %+v", response)
	}
	var replay struct {
		Operation protocol.Operation `json:"operation"`
	}
	read(t, l.a.call("POST", "/api/v1/clusters/"+l.master.cluster+"/members", body, nil, http.StatusOK), &replay)
	if replay.Operation.Status != "queued" {
		t.Fatalf("withholding an obsolete command fabricated a result: %+v", replay)
	}
}

func TestStandaloneRetainedVMIgnoresDetachedPendingWork(t *testing.T) {
	for _, delivered := range []bool{false, true} {
		name, oldStatus := "queued", "queued"
		if delivered {
			name, oldStatus = "dispatched", "dispatched"
		}
		t.Run(name, func(t *testing.T) {
			l := newTransferLab(t)
			guest := vmSpec(l.master.cluster, l.member.id, "retained-guest", "host-iso", "host-untagged", "")
			guest.ID = "6d7e8f90-1234-4567-89ab-cdef01234567"
			l.member.inv.Managed = hostDefaults(l.member.id)
			l.member.inv.Managed.Membership = l.transferMembership(2, l.master.id)
			l.member.inv.Managed.VMs = []protocol.VMCreateSpec{guest}
			l.member.inv.CPUCount, l.member.inv.MemoryBytes = 8, 16<<30
			reportMember := func(results ...protocol.Result) protocol.ReportResponse {
				now := time.Now().UTC()
				l.member.inv.ObservedAt = now
				l.member.inv.Checks = []protocol.Check{{Name: "libvirt", Status: "healthy", ObservedAt: now}}
				l.member.inv.VMs = []protocol.VM{{ID: guest.ID, Name: guest.Name, State: "shut off"}}
				return l.send(&l.member, func(report *protocol.ReportRequest) { report.Results = results })
			}
			reportMember()
			oldEdit := guest
			oldEdit.Description = "former-cluster edit"
			var oldUpdate, oldPower createdVM
			read(t, l.a.call("PUT", "/api/v1/vms/"+guest.ID, updateVMRequest{RequestID: "detached-edit", VMCreateSpec: oldEdit}, nil, http.StatusAccepted), &oldUpdate)
			read(t, l.a.call("POST", "/api/v1/vms/"+guest.ID+"/power", map[string]string{"request_id": "detached-power", "action": "start"}, nil, http.StatusAccepted), &oldPower)
			if delivered {
				if commands := reportMember().Commands; len(commands) != 2 {
					t.Fatalf("former-cluster commands were not initially dispatched: %+v", commands)
				}
			}
			l.master.inv.Managed.Membership = evidenceEjection(l, 3, l.master.id)
			l.send(&l.master, nil)
			if response := reportMember(); len(response.Commands) != 0 {
				t.Fatalf("ejected host received detached work: %+v", response)
			}
			guest.ClusterID = "retained-standalone"
			l.member.inv.Managed.Membership = selfMembership(l.member.id, guest.ClusterID)
			l.member.inv.Managed.VMs = []protocol.VMCreateSpec{guest}
			if response := reportMember(); len(response.Commands) != 0 {
				t.Fatalf("standalone retained VM received former-cluster commands: %+v", response)
			}
			var guests []managedAppliance
			read(t, l.a.call("GET", "/api/v1/vms", nil, nil, http.StatusOK), &guests)
			if len(guests) != 1 || guests[0].Spec == nil || guests[0].Spec.ClusterID != guest.ClusterID || guests[0].ID != guest.ID {
				t.Fatalf("Core's retained VM was not adopted into its standalone cluster: %+v", guests)
			}
			var refresh protocol.Operation
			read(t, l.a.call("POST", "/api/v1/hosts/"+l.member.id+"/operations", map[string]string{"request_id": "standalone-refresh", "kind": "refresh-inventory"}, nil, http.StatusAccepted), &refresh)
			if commands := reportMember().Commands; len(commands) != 1 || commands[0].OperationID != refresh.ID {
				t.Fatalf("detached work blocked or accompanied new refresh: %+v", commands)
			}
			reportMember(protocol.Result{OperationID: refresh.ID, Status: "succeeded"})

			var power createdVM
			read(t, l.a.call("POST", "/api/v1/vms/"+guest.ID+"/power", map[string]string{"request_id": "standalone-power", "action": "start"}, nil, http.StatusAccepted), &power)
			commands := reportMember().Commands
			if len(commands) != 1 || commands[0].OperationID != power.Operation.ID || commands[0].Power == nil || commands[0].Power.AfterOperationID != "" || commands[0].Power.ClusterID != guest.ClusterID {
				t.Fatalf("new standalone power inherited a detached predecessor: %+v", commands)
			}
			reportMember(protocol.Result{OperationID: power.Operation.ID, Status: "succeeded"})
			edited := guest
			edited.Description = "standalone edit"
			var update createdVM
			read(t, l.a.call("PUT", "/api/v1/vms/"+guest.ID, updateVMRequest{RequestID: "standalone-edit", VMCreateSpec: edited}, nil, http.StatusAccepted), &update)
			commands = reportMember().Commands
			if len(commands) != 1 || commands[0].OperationID != update.Operation.ID || commands[0].VM == nil || commands[0].VM.ClusterID != guest.ClusterID {
				t.Fatalf("new standalone edit was blocked or accompanied by detached work: %+v", commands)
			}
			var operations []protocol.Operation
			read(t, l.a.call("GET", "/api/v1/operations", nil, nil, http.StatusOK), &operations)
			for _, id := range []string{oldUpdate.Operation.ID, oldPower.Operation.ID} {
				if !slices.ContainsFunc(operations, func(operation protocol.Operation) bool { return operation.ID == id && operation.Status == oldStatus }) {
					t.Fatalf("operational cutover changed detached history %s: %+v", id, operations)
				}
			}
		})
	}
}
