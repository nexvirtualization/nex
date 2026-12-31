// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// joinHost tracks an enrolled Core's identity, cluster and reported inventory.
type joinHost struct {
	id, cluster string
	cert        *x509.Certificate
	seq         uint64
	caps        []string
	inv         protocol.Inventory
}

type joinLab struct {
	t              *testing.T
	a              *testClient
	master, member joinHost
}

const labCertificateHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func labNICs(names ...string) []protocol.NIC {
	out := []protocol.NIC{{Name: "br0", Kind: "bridge"}}
	for _, name := range names {
		out = append(out, protocol.NIC{Name: name, Kind: "physical", Master: "br0"})
	}
	return out
}

// selfMembership is what a Core that masters its own single-host cluster reports.
func selfMembership(host, cluster string) *protocol.ClusterMembership {
	return &protocol.ClusterMembership{ClusterID: cluster, MasterHostID: host, Generation: 1, Members: []protocol.ClusterMember{
		{HostID: host, Hostname: host, CertificateSHA256: labCertificateHash, Generation: 1, Status: "ready", ObservedAt: time.Now().UTC()},
	}}
}

func newJoinLab(t *testing.T) *joinLab {
	t.Helper()
	a := newClient(t)
	site := a.site()
	l := &joinLab{t: t, a: a}
	for _, h := range []*joinHost{&l.master, &l.member} {
		enrolled := a.enroll(a.token(site, ""), csr(t))
		h.id, h.cert = enrolled.HostID, certificate(t, enrolled.CertificatePEM)
		h.cluster = a.clusterOf(h.id)
		h.caps = []string{}
		h.inv = protocol.Inventory{Hostname: "core", AgentVersion: "0.3.5", CPUModels: []string{"Skylake-Server"}, NICs: labNICs("nex0"), Managed: &protocol.ManagedState{Membership: selfMembership(h.id, h.cluster)}}
	}
	l.send(&l.master, nil)
	l.send(&l.member, nil)
	return l
}

// send posts one report for a host, optionally adding envelope fields to it.
func (l *joinLab) send(h *joinHost, mutate func(*protocol.ReportRequest)) protocol.ReportResponse {
	l.t.Helper()
	h.seq++
	inv := h.inv
	request := protocol.ReportRequest{Version: protocol.Version, Sequence: h.seq, Capabilities: h.caps, Inventory: &inv}
	if mutate != nil {
		mutate(&request)
	}
	return l.a.report(h.cert, request)
}

// callRaw is call without its status assertion, so a request can run on another goroutine.
func callRaw(a *testClient, method, path string, body any) *httptest.ResponseRecorder {
	raw := ""
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			panic(err)
		}
		raw = string(b)
	}
	r := httptest.NewRequest(method, "https://nex.test"+path, strings.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", a.csrf)
	r.AddCookie(a.cookie)
	r.TLS = &tls.ConnectionState{}
	w := httptest.NewRecorder()
	a.c.Handler().ServeHTTP(w, r)
	return w
}

func labInvitation(request protocol.ClusterRequest) protocol.ClusterResult {
	return protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "succeeded", ObservedAt: time.Now().UTC(),
		Invitation: &protocol.ClusterJoinInvitation{MasterURL: request.MasterURL, ClusterCAPEM: "-----BEGIN CERTIFICATE-----\nlab\n-----END CERTIFICATE-----", Invitation: labInvitationToken, ExpiresAt: time.Now().Add(15 * time.Minute)}}
}

const labInvitationToken = "lab-single-use-invitation-token"

// broker runs one request while host h answers the brokered cluster request from its reports,
// as it would in the field: on the report after the one that carried the request.
func (l *joinLab) broker(client *testClient, h *joinHost, method, path string, body any, answer func(protocol.ClusterRequest) protocol.ClusterResult) *httptest.ResponseRecorder {
	l.t.Helper()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- callRaw(client, method, path, body) }()
	for deadline := time.Now().Add(time.Minute); answer != nil && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		select {
		case w := <-done:
			return w
		default:
		}
		if response := l.send(h, nil); len(response.ClusterRequests) > 0 {
			l.send(h, func(r *protocol.ReportRequest) {
				for _, request := range response.ClusterRequests {
					r.ClusterResults = append(r.ClusterResults, answer(request))
				}
			})
			break
		}
	}
	select {
	case w := <-done:
		return w
	case <-time.After(time.Minute):
		l.t.Fatal("brokered cluster request never returned")
	}
	return nil
}

func (l *joinLab) addMember(body any, answer func(protocol.ClusterRequest) protocol.ClusterResult) *httptest.ResponseRecorder {
	l.t.Helper()
	return l.broker(l.a, &l.master, "POST", "/api/v1/clusters/"+l.master.cluster+"/members", body, answer)
}

func (l *joinLab) joinRequest(requestID string) map[string]string {
	return map[string]string{"request_id": requestID, "host_id": l.member.id, "peer_origin": "https://192.0.2.12:9444", "master_url": "https://192.0.2.11:9444"}
}

func (l *joinLab) storedCommand(t *testing.T) protocol.Command {
	t.Helper()
	var raw string
	if err := l.a.c.db.QueryRow("SELECT command FROM managed_resources WHERE kind='cluster-join'").Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var cmd protocol.Command
	if err := json.Unmarshal([]byte(raw), &cmd); err != nil {
		t.Fatal(err)
	}
	return cmd
}

// adoptMemberVM gives the candidate the local defaults a Core self-registers and one managed
// VM, so the Controller mirrors a real managed journal for it.
func (l *joinLab) adoptMemberVM() {
	l.member.inv.Managed.Storage = []protocol.StorageRegistration{{ID: "member-iso", ClusterID: l.member.cluster, HostID: l.member.id, Name: "ISO", Path: "/var/lib/libvirt/images"}}
	l.member.inv.Managed.Networks = []protocol.NetworkRegistration{{ID: "member-net", ClusterID: l.member.cluster, HostID: l.member.id, Name: "untagged", Kind: "bridge", Source: "br0", Uplink: "nex0"}}
	guest := vmSpec(l.member.cluster, l.member.id, "guest", "member-iso", "member-net", "")
	guest.ID = "ec2a2cb6-2d16-4f47-9c39-7a5a3f2f3b91"
	l.member.inv.Managed.VMs = []protocol.VMCreateSpec{guest}
	l.send(&l.member, nil)
	var vms int
	if err := l.a.c.db.QueryRow("SELECT count(*) FROM managed_resources WHERE kind='vm-create' AND host_id=?", l.member.id).Scan(&vms); err != nil || vms != 1 {
		l.t.Fatalf("candidate VM was not mirrored: %d (%v)", vms, err)
	}
}

func (l *joinLab) adoptMemberRemoteStorage() {
	l.member.inv.Managed.Storage = []protocol.StorageRegistration{{ID: "member-nfs", ClusterID: l.member.cluster, HostID: l.member.id, Name: "Remote", Kind: protocol.StorageKindNFS, Generation: 1, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/guests"}}, Access: protocol.StorageAccess{Status: "healthy", Readable: true, Writable: true}}}
	l.send(&l.member, nil)
}

// The command is durable, but its brokered invitation must leave no readable copy.
func TestClusterJoinBrokerRoundTripDeliversInvitationAndKeepsItOutOfStorage(t *testing.T) {
	l := newJoinLab(t)
	w := l.addMember(l.joinRequest("join-1"), labInvitation)
	if w.Code != http.StatusAccepted {
		t.Fatalf("join: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), labInvitationToken) || strings.Contains(w.Body.String(), "BEGIN CERTIFICATE") {
		t.Fatalf("join response leaked the invitation: %s", w.Body.String())
	}
	var accepted struct {
		HostID     string             `json:"host_id"`
		PeerOrigin string             `json:"peer_origin"`
		Operation  protocol.Operation `json:"operation"`
	}
	read(t, w, &accepted)
	if accepted.HostID != l.member.id || accepted.PeerOrigin != "https://192.0.2.12:9444" || accepted.Operation.Kind != "cluster-join" || accepted.Operation.Status != "queued" {
		t.Fatalf("unexpected join response: %+v", accepted)
	}
	// The durable command is the only carrier of the invitation, and it reaches the
	// joining host, not the master.
	if commands := l.send(&l.master, nil).Commands; len(commands) != 0 {
		t.Fatalf("master was sent join commands: %+v", commands)
	}
	commands := l.send(&l.member, nil).Commands
	if len(commands) != 1 || commands[0].Cluster == nil || commands[0].Cluster.Action != "join" || commands[0].Cluster.Invitation != labInvitationToken || commands[0].Cluster.MemberHostID != l.member.id || commands[0].Cluster.MasterURL != "https://192.0.2.11:9444" || commands[0].Cluster.PeerOrigin != "https://192.0.2.12:9444" {
		t.Fatalf("joining host did not receive the join command: %+v", commands)
	}
	if err := commands[0].Cluster.Valid(); err != nil {
		t.Fatalf("delivered join command is invalid: %v", err)
	}
	// A written report response may be lost; keep the credential for exact redelivery.
	l.a.call("GET", "/api/v1/clusters/"+l.master.cluster+"/members", nil, nil, 200)
	if stored := l.storedCommand(t); stored.Cluster.Invitation != labInvitationToken {
		t.Fatalf("invitation was scrubbed before Core reported receipt: %+v", stored.Cluster)
	}
	l.send(&l.member, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: commands[0].OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()}}
	})
	l.a.c.scrubClusterJoinInvitations()
	if stored := l.storedCommand(t); stored.Cluster.Invitation != "" || stored.Cluster.ClusterCAPEM != "" {
		t.Fatalf("settled invitation is still stored: %+v", stored.Cluster)
	}
	var audits []struct {
		Actor, Action, ResourceID, Detail string
	}
	read(t, l.a.call("GET", "/api/v1/audit", nil, nil, 200), &audits)
	joins := 0
	for _, entry := range audits {
		if strings.Contains(entry.Detail, labInvitationToken) || strings.Contains(entry.ResourceID, labInvitationToken) {
			t.Fatalf("audit row leaked the invitation: %+v", entry)
		}
		if entry.Action == "cluster-join" {
			joins++
		}
	}
	if joins != 1 {
		t.Fatalf("expected one cluster-join audit row, got %d", joins)
	}
}

func TestClusterJoinRevalidatesAfterInvitation(t *testing.T) {
	for _, change := range []string{"destination site", "source site", "source cluster", "master", "joining host revoked"} {
		t.Run(change, func(t *testing.T) {
			l := newJoinLab(t)
			var branch protocol.Site
			read(t, l.a.call("POST", "/api/v1/sites", map[string]string{"name": "Branch"}, nil, 201), &branch)
			var replacement joinHost
			if change == "master" {
				site := queryString(t, l.a, "SELECT site_id FROM clusters WHERE id=?", l.master.cluster)
				enrolled := l.a.enroll(l.a.token(site, ""), csr(t))
				replacement.id, replacement.cert = enrolled.HostID, certificate(t, enrolled.CertificatePEM)
				replacement.cluster = l.a.clusterOf(replacement.id)
				replacement.caps = []string{}
				replacement.inv = protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Membership: selfMembership(replacement.id, replacement.cluster)}}
				l.send(&replacement, nil)
			}
			w := l.addMember(l.joinRequest("join-race"), func(request protocol.ClusterRequest) protocol.ClusterResult {
				switch change {
				case "destination site":
					l.a.call("POST", "/api/v1/clusters/"+l.master.cluster+"/site", map[string]string{"site_id": branch.ID}, nil, 200)
				case "source site":
					l.a.call("POST", "/api/v1/clusters/"+l.member.cluster+"/site", map[string]string{"site_id": branch.ID}, nil, 200)
				case "source cluster":
					site := queryString(t, l.a, "SELECT site_id FROM clusters WHERE id=?", l.member.cluster)
					source := testUUID()
					execSQL(t, l.a, "INSERT INTO clusters(id,site_id,name,master_host_id) VALUES(?,?,?,?)", source, site, "new source", l.member.id)
					l.member.inv.Managed.Membership = selfMembership(l.member.id, source)
					inventory, err := json.Marshal(l.member.inv)
					if err != nil {
						t.Fatal(err)
					}
					execSQL(t, l.a, "UPDATE hosts SET cluster_id=?,inventory=? WHERE id=?", source, string(inventory), l.member.id)
				case "master":
					execSQL(t, l.a, "UPDATE hosts SET cluster_id=? WHERE id=?", l.master.cluster, replacement.id)
					execSQL(t, l.a, "UPDATE clusters SET master_host_id=? WHERE id=?", replacement.id, l.master.cluster)
					l.master.inv.Managed.Membership = nil
				case "joining host revoked":
					l.a.call("POST", "/api/v1/hosts/"+l.member.id+"/revoke", nil, nil, 200)
				}
				return labInvitation(request)
			})
			if w.Code != http.StatusConflict {
				t.Fatalf("join after %s: %d %s", change, w.Code, w.Body.String())
			}
			if change == "master" && !strings.Contains(w.Body.String(), "master changed") {
				t.Fatalf("invitation master change was not detected: %s", w.Body.String())
			}
			var count int
			if err := l.a.c.db.QueryRow("SELECT count(*) FROM managed_resources WHERE kind='cluster-join'").Scan(&count); err != nil || count != 0 {
				t.Fatalf("join after %s left %d commands: %v", change, count, err)
			}
		})
	}
}

func TestClusterJoinRejectsDestinationRemovedAfterInvitation(t *testing.T) {
	l := newJoinLab(t)
	request := protocol.ClusterRequest{RequestID: "invite", ClusterID: l.master.cluster, HostID: l.master.id, MasterURL: "https://192.0.2.11:9444"}
	invitation := labInvitation(request).Invitation
	l.a.call("DELETE", "/api/v1/clusters/"+l.master.cluster, nil, nil, 200)
	w := httptest.NewRecorder()
	l.a.c.commandClusterJoin(w, "operator", "", clusterJoinPayload{ClusterID: l.master.cluster, clusterMemberAPIRequest: clusterMemberAPIRequest{
		RequestID: "join-removed", HostID: l.member.id, PeerOrigin: "https://192.0.2.12:9444", MasterURL: request.MasterURL,
	}}, l.master.id, request.MasterURL, l.member.cluster, *invitation)
	if w.Code != http.StatusNotFound {
		t.Fatalf("join after destination removal: %d %s", w.Code, w.Body.String())
	}
	var count int
	if err := l.a.c.db.QueryRow("SELECT count(*) FROM managed_resources WHERE kind='cluster-join'").Scan(&count); err != nil || count != 0 {
		t.Fatalf("removed destination left %d commands: %v", count, err)
	}
}

func TestClusterJoinAcceptsMasterOriginRecordedDuringInvitation(t *testing.T) {
	for _, tc := range []struct {
		name, recorded string
		want           int
	}{
		{"same origin", "https://192.0.2.11:9444", http.StatusAccepted},
		{"changed origin", "https://192.0.2.99:9444", http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newJoinLab(t)
			l.master.inv.Managed.Membership.Members[0].PeerOrigin = tc.recorded
			l.send(&l.master, nil)
			request := protocol.ClusterRequest{RequestID: "invite", ClusterID: l.master.cluster, HostID: l.master.id, MasterURL: "https://192.0.2.11:9444"}
			invitation := labInvitation(request).Invitation
			w := httptest.NewRecorder()
			l.a.c.commandClusterJoin(w, "operator", "", clusterJoinPayload{ClusterID: l.master.cluster, clusterMemberAPIRequest: clusterMemberAPIRequest{
				RequestID: "join-derived-origin", HostID: l.member.id, PeerOrigin: "https://192.0.2.12:9444",
			}}, l.master.id, "", l.member.cluster, *invitation)
			if w.Code != tc.want {
				t.Fatalf("recorded origin %s: %d %s", tc.recorded, w.Code, w.Body.String())
			}
		})
	}
}

func TestClusterJoinUsesMasterInvitationExpiry(t *testing.T) {
	for _, dispatched := range []bool{false, true} {
		t.Run(map[bool]string{false: "queued", true: "dispatched"}[dispatched], func(t *testing.T) {
			l := newJoinLab(t)
			w := l.addMember(l.joinRequest("short-invitation"), func(request protocol.ClusterRequest) protocol.ClusterResult {
				result := labInvitation(request)
				result.Invitation.ExpiresAt = time.Now().Add(3 * time.Minute)
				return result
			})
			if w.Code != http.StatusAccepted {
				t.Fatalf("join: %d %s", w.Code, w.Body.String())
			}
			var accepted struct {
				Operation protocol.Operation `json:"operation"`
			}
			read(t, w, &accepted)
			var raw string
			if err := l.a.c.db.QueryRow("SELECT command FROM managed_resources WHERE operation_id=?", accepted.Operation.ID).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var stored storedClusterJoinCommand
			if err := json.Unmarshal([]byte(raw), &stored); err != nil || stored.InvitationExpiresAt == nil {
				t.Fatalf("invitation expiration not stored: %v", err)
			}
			if dispatched {
				response := l.send(&l.member, nil)
				if len(response.Commands) != 1 {
					t.Fatalf("delivery before deadline: %+v", response.Commands)
				}
				wire, err := json.Marshal(response.Commands[0])
				if err != nil || strings.Contains(string(wire), "invitation_expires_at") {
					t.Fatalf("Controller metadata leaked to Core: %s (%v)", wire, err)
				}
			}
			expired := time.Now().Add(-clusterJoinInvitationSkew - time.Minute).UTC().Format(time.RFC3339Nano)
			execSQL(t, l.a, "UPDATE managed_resources SET command=json_set(command,'$.invitation_expires_at',?) WHERE operation_id=?", expired, accepted.Operation.ID)
			execSQL(t, l.a, "UPDATE operations SET updated_at=? WHERE id=?", expired, accepted.Operation.ID)
			response := l.send(&l.member, nil)
			if len(response.Commands) != 0 {
				t.Fatalf("expired invitation delivered: %+v", response.Commands)
			}
			status := queryString(t, l.a, "SELECT status FROM operations WHERE id=?", accepted.Operation.ID)
			if dispatched {
				if status != "dispatched" || len(response.ClusterRequests) != 1 || response.ClusterRequests[0].Action != "join-abandon" {
					t.Fatalf("expired dispatched join lost uncertainty: %s %+v", status, response.ClusterRequests)
				}
			} else if status != "failed" {
				t.Fatalf("expired queued join is %s", status)
			}
			if err := l.a.c.db.QueryRow("SELECT command FROM managed_resources WHERE operation_id=?", accepted.Operation.ID).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			stored = storedClusterJoinCommand{}
			if err := json.Unmarshal([]byte(raw), &stored); err != nil || stored.InvitationExpiresAt == nil || stored.Cluster.Invitation != "" {
				t.Fatalf("expiration or scrubbed command lost: %s (%v)", raw, err)
			}
		})
	}
}

func TestClusterJoinDeliveryDeadlineBoundsClockSkewAndLegacy(t *testing.T) {
	created := time.Now()
	masterExpiry := created.Add(-time.Minute)
	if got, want := clusterJoinDeliveryDeadline(created, &masterExpiry), created.Add(time.Minute); !got.Equal(want) {
		t.Fatalf("master expiry skew: %s, want %s", got, want)
	}
	masterExpiry = created.Add(time.Hour)
	if got, want := clusterJoinDeliveryDeadline(created, &masterExpiry), created.Add(clusterJoinInvitationTTL); !got.Equal(want) {
		t.Fatalf("long master expiry: %s, want %s", got, want)
	}
	if got, want := clusterJoinDeliveryDeadline(created, nil), created.Add(clusterJoinInvitationTTL); !got.Equal(want) {
		t.Fatalf("legacy expiry: %s, want %s", got, want)
	}
}

func TestClusterJoinRetryAndRefusalMatrix(t *testing.T) {
	l := newJoinLab(t)
	base := "/api/v1/clusters/" + l.master.cluster + "/members"
	// 400: malformed body and a peer origin that is not a bare https origin.
	l.a.call("POST", base, map[string]string{"request_id": "bad", "host_id": l.member.id, "peer_origin": "https://192.0.2.12:9444/join"}, nil, 400)
	l.a.call("POST", base, map[string]string{"request_id": "bad", "host_id": l.member.id, "peer_origin": "192.0.2.12:9444"}, nil, 400)
	l.a.call("POST", base, map[string]string{"request_id": "", "host_id": l.member.id, "peer_origin": "https://192.0.2.12:9444"}, nil, 400)
	// 404: unknown cluster and unknown host.
	l.a.call("POST", "/api/v1/clusters/no-such-cluster/members", l.joinRequest("missing-cluster"), nil, 404)
	missingHost := l.joinRequest("missing-host")
	missingHost["host_id"] = "no-such-host"
	l.a.call("POST", base, missingHost, nil, 404)
	// 409: the cluster's own master cannot join itself.
	self := l.joinRequest("self")
	self["host_id"] = l.master.id
	l.a.call("POST", base, self, nil, 409)
	// The successful join, then its exact and changed retries.
	if w := l.addMember(l.joinRequest("join-1"), labInvitation); w.Code != http.StatusAccepted {
		t.Fatalf("join: %d %s", w.Code, w.Body.String())
	}
	var replay struct {
		Operation protocol.Operation `json:"operation"`
	}
	read(t, l.a.call("POST", base, l.joinRequest("join-1"), nil, 200), &replay)
	if replay.Operation.Kind != "cluster-join" {
		t.Fatalf("exact retry did not replay the operation: %+v", replay)
	}
	changed := l.joinRequest("join-1")
	changed["peer_origin"] = "https://192.0.2.99:9444"
	l.a.call("POST", base, changed, nil, 409)
	var count int
	if err := l.a.c.db.QueryRow("SELECT count(*) FROM managed_resources WHERE kind='cluster-join'").Scan(&count); err != nil || count != 1 {
		t.Fatalf("retries created %d join records (%v)", count, err)
	}
}

func TestClusterJoinRefusesCrossSiteHost(t *testing.T) {
	l := newJoinLab(t)
	base := "/api/v1/clusters/" + l.master.cluster + "/members"
	otherSite := l.a.site()
	other := l.a.enroll(l.a.token(otherSite, ""), csr(t))
	otherHost := joinHost{id: other.HostID, cert: certificate(t, other.CertificatePEM), cluster: l.a.clusterOf(other.HostID), caps: []string{},
		inv: protocol.Inventory{Hostname: "other", AgentVersion: "0.3.5", CPUModels: []string{"Skylake-Server"}, NICs: labNICs("nex0"), Managed: &protocol.ManagedState{Membership: selfMembership(other.HostID, l.a.clusterOf(other.HostID))}}}
	l.send(&otherHost, nil)
	body := map[string]string{"request_id": "cross-site", "host_id": otherHost.id, "peer_origin": "https://192.0.2.13:9444", "master_url": "https://192.0.2.11:9444"}
	w := l.a.call("POST", base, body, nil, 409)
	if !strings.Contains(w.Body.String(), "same site") {
		t.Fatalf("cross-site refusal: %s", w.Body.String())
	}
}

func TestClusterJoinIgnoresFailedVMCreate(t *testing.T) {
	l := newJoinLab(t)
	l.adoptMemberVM()
	var opID string
	if err := l.a.c.db.QueryRow("SELECT operation_id FROM managed_resources WHERE kind='vm-create' AND host_id=?", l.member.id).Scan(&opID); err != nil {
		t.Fatal(err)
	}
	if _, err := l.a.c.db.Exec("UPDATE operations SET status='failed',error='disk allocation failed',updated_at=? WHERE id=?", stamp(), opID); err != nil {
		t.Fatal(err)
	}
	if _, err := l.a.c.db.Exec("UPDATE managed_resources SET id=? WHERE operation_id=? AND kind='vm-create'", "failed-vm-create:"+opID, opID); err != nil {
		t.Fatal(err)
	}
	if w := l.addMember(l.joinRequest("after-failed-vm"), labInvitation); w.Code != http.StatusAccepted {
		if strings.Contains(w.Body.String(), "managed VMs") {
			t.Fatalf("a failed vm-create must not block join: %s", w.Body.String())
		}
		t.Fatalf("join failed for another reason: %d %s", w.Code, w.Body.String())
	}
}

func TestClusterJoinRefusesStaleHostAndIneligibleCandidate(t *testing.T) {
	l := newJoinLab(t)
	base := "/api/v1/clusters/" + l.master.cluster + "/members"
	// Remote storage on the candidate, then a managed VM, are refused here too. Mirrored
	// rows are never withdrawn by a report that simply stops mentioning them, so these run
	// in the order an operator would hit them.
	l.adoptMemberRemoteStorage()
	w := l.a.call("POST", base, l.joinRequest("has-storage"), nil, 409)
	if !strings.Contains(w.Body.String(), "remote storage") {
		t.Fatalf("remote storage refusal: %s", w.Body.String())
	}
	l.adoptMemberVM()
	w = l.a.call("POST", base, l.joinRequest("has-vm"), nil, 409)
	if !strings.Contains(w.Body.String(), "managed VMs") {
		t.Fatalf("managed VM refusal: %s", w.Body.String())
	}
	// A host the Controller has not heard from within StaleAfter cannot be commanded.
	l.a.c.mu.Lock()
	delete(l.a.c.seen, l.member.id)
	l.a.c.mu.Unlock()
	w = l.a.call("POST", base, l.joinRequest("stale-member"), nil, 409)
	if !strings.Contains(w.Body.String(), "joining host must be online") {
		t.Fatalf("stale host refusal: %s", w.Body.String())
	}
}

func TestClusterJoinInvitationSkewGrace(t *testing.T) {
	now := time.Now()
	if !clusterJoinInvitationCollectable(now.Add(5 * time.Minute)) {
		t.Fatal("future expiry should be collectable")
	}
	if !clusterJoinInvitationCollectable(now.Add(-time.Minute)) {
		t.Fatal("expiry one minute ago should still be collectable within skew")
	}
	if clusterJoinInvitationCollectable(time.Time{}) {
		t.Fatal("zero expiry should be rejected")
	}
	if clusterJoinInvitationCollectable(now.Add(-time.Hour)) {
		t.Fatal("expiry one hour ago should be rejected")
	}
	request := protocol.ClusterRequest{Action: "invite", MasterURL: "https://192.0.2.10:9444"}
	result := labInvitation(request)
	result.Invitation.ExpiresAt = now.Add(-time.Minute)
	if !clusterResultValid("invite", result) {
		t.Fatalf("broker should accept invitation within skew: %+v", result.Invitation)
	}
	result.Invitation.ExpiresAt = now.Add(-time.Hour)
	if clusterResultValid("invite", result) {
		t.Fatalf("broker should reject clearly expired invitation: %+v", result.Invitation)
	}
}

func TestClusterJoinBrokerDeadlineAndResultValidation(t *testing.T) {
	previous := clusterJoinWait
	clusterJoinWait = 300 * time.Millisecond
	t.Cleanup(func() { clusterJoinWait = previous })
	l := newJoinLab(t)
	// A result addressed to another cluster, another host or another request is not an answer.
	for name, corrupt := range map[string]func(protocol.ClusterResult) protocol.ClusterResult{
		"wrong cluster": func(v protocol.ClusterResult) protocol.ClusterResult { v.ClusterID = "other-cluster"; return v },
		"wrong host":    func(v protocol.ClusterResult) protocol.ClusterResult { v.HostID = "other-host"; return v },
		"wrong request": func(v protocol.ClusterResult) protocol.ClusterResult { v.RequestID = "other-request"; return v },
		"no invitation": func(v protocol.ClusterResult) protocol.ClusterResult { v.Invitation = nil; return v },
		"expired": func(v protocol.ClusterResult) protocol.ClusterResult {
			v.Invitation.ExpiresAt = time.Now().Add(-time.Hour)
			return v
		},
	} {
		w := l.addMember(l.joinRequest("deadline-"+strings.ReplaceAll(name, " ", "-")), func(request protocol.ClusterRequest) protocol.ClusterResult {
			return corrupt(labInvitation(request))
		})
		if w.Code != http.StatusGatewayTimeout {
			t.Fatalf("%s: got %d %s", name, w.Code, w.Body.String())
		}
		var result protocol.ClusterResult
		read(t, w, &result)
		if result.Status != "failed" || result.Error == "" || result.Invitation != nil {
			t.Fatalf("%s: deadline body %+v", name, result)
		}
	}
	// A master that reports an honest failure is reported as a conflict, not a timeout.
	w := l.addMember(l.joinRequest("core-refusal"), func(request protocol.ClusterRequest) protocol.ClusterResult {
		return protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "failed", Error: "host is already a cluster member", ObservedAt: time.Now().UTC()}
	})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "already a cluster member") {
		t.Fatalf("Core refusal: %d %s", w.Code, w.Body.String())
	}
	var records int
	if err := l.a.c.db.QueryRow("SELECT count(*) FROM managed_resources WHERE kind='cluster-join'").Scan(&records); err != nil || records != 0 {
		t.Fatalf("a refused join left %d records (%v)", records, err)
	}
}

// clusterLabResources registers one cluster-shared repository, one cluster VLAN on an uplink the
// member does not have, and one ISO on that repository, all reported by the master.
func (l *joinLab) clusterLabResources(memberID string, access []protocol.ClusterStorageAccess, networkAccess []protocol.ClusterNetworkAccess) {
	l.master.inv.Managed.Storage = []protocol.StorageRegistration{{
		ID: "cluster-nfs", ClusterID: l.master.cluster, HostID: l.master.id, Name: "Cluster NFS", Kind: protocol.StorageKindNFS, Generation: 1,
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/guests"}}, MemberAccess: access}}
	l.master.inv.Managed.Networks = []protocol.NetworkRegistration{{
		ID: "cluster-vlan", ClusterID: l.master.cluster, HostID: l.master.id, Name: "Guests", Kind: "vlan", Uplink: "lab0", VLAN: 100,
		Source: protocol.GuestBridge("lab0", 100), Generation: 1, MemberAccess: networkAccess}}
	l.master.inv.Managed.Media = []protocol.Media{{
		ID: protocol.MediaIDForFile("cluster-nfs", "debian.iso"), ClusterID: l.master.cluster, HostID: l.master.id, StorageID: "cluster-nfs", Name: "debian.iso", File: "debian.iso", SizeBytes: 1 << 20}}
}

func TestClusterMembersProjectionCountsAccessAndRefusesToGuessWhenMasterIsStale(t *testing.T) {
	l := newJoinLab(t)
	// The master owns the cluster and reports the member as ready.
	membership := selfMembership(l.master.id, l.master.cluster)
	membership.Generation = 2
	membership.Members[0].Generation = 2
	membership.Members = append(membership.Members, protocol.ClusterMember{HostID: l.member.id, Hostname: l.member.id, CertificateSHA256: labCertificateHash, Generation: 2, Status: "ready", ObservedAt: time.Now().UTC(), PeerOrigin: "https://192.0.2.12:9444"})
	l.master.inv.Managed.Membership = membership
	// storage healthy, network failed.
	l.clusterLabResources(l.member.id,
		[]protocol.ClusterStorageAccess{{RepositoryID: "cluster-nfs", HostID: l.member.id, Generation: 1, Identity: "nfs-fsid", Readable: true, Writable: true, QEMUWritable: true, Locking: true, ObservedAt: time.Now().UTC()}},
		[]protocol.ClusterNetworkAccess{{NetworkID: "cluster-vlan", HostID: l.member.id, Generation: 1, ObservedAt: time.Now().UTC(), Error: "uplink lab0 does not exist on this host"}})
	l.send(&l.master, nil)
	// The member reports its own convergence checks and an interrupted join.
	l.member.inv.Checks = []protocol.Check{
		{Name: "cluster-storage-reconciliation", Status: "healthy", ObservedAt: time.Now().UTC()},
		{Name: "cluster-network-reconciliation", Status: "failed", ObservedAt: time.Now().UTC(), Error: "uplink lab0 is missing"},
	}
	l.member.inv.Managed.Join = &protocol.ClusterJoinStatus{OperationID: "op-1", Stage: "rehomed", Status: "needs_attention", ObservedAt: time.Now().UTC()}
	l.send(&l.member, nil)

	var view clusterMembersView
	read(t, l.a.call("GET", "/api/v1/clusters/"+l.master.cluster+"/members", nil, nil, 200), &view)
	if !view.Authoritative || view.MasterConnection != "fresh" || view.Generation != 2 || len(view.Members) != 2 {
		t.Fatalf("fresh master projection: %+v", view)
	}
	var member clusterMemberView
	for _, entry := range view.Members {
		if entry.HostID == l.member.id {
			member = entry
		} else if entry.Role != "master" {
			t.Fatalf("master role missing: %+v", entry)
		}
	}
	if member.Role != "member" || member.Status != "ready" || member.Connection != "fresh" || member.PeerOrigin != "https://192.0.2.12:9444" {
		t.Fatalf("member row: %+v", member)
	}
	if member.Access != (clusterMemberAccessCounts{Healthy: 1, Failed: 1}) {
		t.Fatalf("member access counts: %+v", member.Access)
	}
	if member.Join == nil || member.Join.Stage != "rehomed" || member.Join.Status != "needs_attention" {
		t.Fatalf("member join status: %+v", member.Join)
	}
	// Two convergence checks, the authority-replica check, the restricted,
	// promotion and authority-transfer checks and the VM CPU check, unreported here and so honestly unknown.
	if len(member.Checks) != 7 || member.Checks[6].Name != "cluster-vm-cpu" || member.Checks[6].Status != "unknown" || member.Checks[0].Status != "healthy" || member.Checks[1].Status != "failed" || member.Checks[1].Detail != "uplink lab0 is missing" || member.Checks[2].Name != "cluster-authority-replica" || member.Checks[2].Status != "unknown" || member.Checks[3].Name != "cluster-restricted" || member.Checks[3].Status != "unknown" || member.Checks[4].Name != "cluster-promotion" || member.Checks[4].Status != "unknown" || member.Checks[5].Name != "cluster-authority-transfer" || member.Checks[5].Status != "unknown" {
		t.Fatalf("member checks: %+v", member.Checks)
	}
	// The member has no uplink row yet, so its only cluster VLAN failure is the master's access
	// row; the projection adds no second one of its own.
	uplink := 0
	for _, failure := range member.Failures {
		if failure.Kind == "network" && failure.ID == "cluster-vlan" {
			uplink++
		}
	}
	if uplink != 1 {
		t.Fatalf("expected exactly one cluster VLAN failure for this member: %+v", member.Failures)
	}
	// A stale observation counts as stale, not healthy.
	l.clusterLabResources(l.member.id,
		[]protocol.ClusterStorageAccess{{RepositoryID: "cluster-nfs", HostID: l.member.id, Generation: 1, Identity: "nfs-fsid", Readable: true, Writable: true, QEMUWritable: true, Locking: true, ObservedAt: time.Now().Add(-l.a.c.cfg.StaleAfter - time.Minute)}},
		nil)
	l.send(&l.master, nil)
	read(t, l.a.call("GET", "/api/v1/clusters/"+l.master.cluster+"/members", nil, nil, 200), &view)
	for _, entry := range view.Members {
		if entry.HostID == l.member.id && entry.Access != (clusterMemberAccessCounts{Stale: 1, Pending: 1}) {
			t.Fatalf("stale access counts: %+v", entry.Access)
		}
	}
	// A master that has gone quiet proves nothing about its members.
	l.a.c.mu.Lock()
	delete(l.a.c.seen, l.master.id)
	l.a.c.mu.Unlock()
	read(t, l.a.call("GET", "/api/v1/clusters/"+l.master.cluster+"/members", nil, nil, 200), &view)
	if view.Authoritative || view.MasterConnection != "stale" {
		t.Fatalf("stale master projection: %+v", view)
	}
	for _, entry := range view.Members {
		if entry.Status != "unknown" || entry.Access != (clusterMemberAccessCounts{}) || entry.Watchdog != nil {
			t.Fatalf("stale master reported member state as current: %+v", entry)
		}
		// The member's own health checks are its own report and stay; what the master
		// observed about it does not.
		if entry.HostID == l.member.id && (len(entry.Checks) != 7 || entry.Checks[0].Status != "healthy") {
			t.Fatalf("a quiet master erased the member's own checks: %+v", entry.Checks)
		}
	}
	l.a.call("GET", "/api/v1/clusters/no-such-cluster/members", nil, nil, 404)
}

func TestMemberAccessDistinguishesPendingFromObservedFailures(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		name     string
		observed time.Time
		message  string
		want     clusterMemberAccessCounts
	}{
		{name: "awaiting reconciliation", message: "awaiting member reconciliation", want: clusterMemberAccessCounts{Pending: 1}},
		{name: "observed failure", observed: now, message: "storage access denied", want: clusterMemberAccessCounts{Failed: 1}},
		{name: "failure without timestamp", message: "storage access denied", want: clusterMemberAccessCounts{Failed: 1}},
		{name: "observed waiting error", observed: now, message: "awaiting member reconciliation", want: clusterMemberAccessCounts{Failed: 1}},
		{name: "fresh success", observed: now, want: clusterMemberAccessCounts{Healthy: 1}},
		{name: "stale success", observed: now.Add(-3 * time.Minute), want: clusterMemberAccessCounts{Stale: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resource := newClusterResource("storage", "cluster-nfs", "Cluster NFS")
			resource.observe("member", tc.observed, tc.message)
			got, failures := memberAccess([]clusterResource{resource}, "member", 2*time.Minute)
			if got != tc.want || len(failures) != tc.want.Failed {
				t.Fatalf("access = %+v, failures = %+v; want %+v", got, failures, tc.want)
			}
			if tc.want.Failed != 0 && failures[0].Error != tc.message {
				t.Fatalf("failure reason lost: %+v", failures)
			}
		})
	}
	resource := newClusterResource("media", "cluster-iso", "guest.iso")
	counts, failures := memberAccess([]clusterResource{resource}, "member", time.Minute)
	if counts != (clusterMemberAccessCounts{Pending: 1}) || len(failures) != 0 {
		t.Fatalf("unreported ISO = %+v, %+v", counts, failures)
	}
}

func TestClusterJoinCandidatesPreviewsUplinkAndRefusals(t *testing.T) {
	l := newJoinLab(t)
	l.clusterLabResources(l.member.id, nil, nil)
	l.master.inv.CPUBaseline = &protocol.CPUBaseline{Model: "Skylake-Server", Features: []protocol.CPUFeature{{Name: "ssbd", Policy: "require"}}, Machine: "q35", Generation: 1, MemberCount: 1, ObservedAt: time.Now().UTC()}
	l.send(&l.master, nil)
	l.send(&l.member, nil)
	candidates := func() []joinCandidate {
		t.Helper()
		var out struct {
			Candidates []joinCandidate `json:"candidates"`
		}
		read(t, l.a.call("GET", "/api/v1/clusters/"+l.master.cluster+"/join-candidates", nil, nil, 200), &out)
		return out.Candidates
	}
	found := candidates()
	if len(found) != 1 || found[0].HostID != l.member.id || !found[0].Eligible {
		t.Fatalf("candidate preview: %+v", found)
	}
	// A host that reports no peer origin offers no address and Core's default port; a host
	// that reports one offers that address and port, so the operator types nothing.
	if found[0].PeerAddress != "" || found[0].PeerPort != protocol.DefaultClusterPeerPort {
		t.Fatalf("peer address without a report: %+v", found[0])
	}
	l.member.inv.Managed.PeerOrigin = "https://192.0.2.12:9500/"
	l.send(&l.member, nil)
	if found = candidates(); found[0].PeerAddress != "192.0.2.12" || found[0].PeerPort != 9500 {
		t.Fatalf("reported peer origin not offered: %+v", found[0])
	}
	rows := map[string]joinCandidateRow{}
	for _, row := range found[0].Rows {
		rows[row.Check] = row
	}
	// The candidate has no lab0 and reports no link-up NIC: the cluster VLAN will not converge
	// there until an operator maps an uplink after join.
	if rows["uplink"].Result != "will_not_converge" || rows["uplink"].Subject != "VLAN 100" || rows["uplink"].Detail != "no connected network port for this VLAN; choose one after the host joins" {
		t.Fatalf("uplink row: %+v", rows["uplink"])
	}
	uplinkRow := func() joinCandidateRow {
		t.Helper()
		for _, row := range candidates()[0].Rows {
			if row.Check == "uplink" {
				return row
			}
		}
		t.Fatal("uplink row missing")
		return joinCandidateRow{}
	}
	// A new observation time makes the Controller take the host's NIC list again.
	l.member.inv.NICs[1].State, l.member.inv.ObservedAt = "up", time.Now().UTC()
	l.send(&l.member, nil)
	if row := uplinkRow(); row.Result != "compatible" || row.Detail != "uplink is detected after the host joins" {
		t.Fatalf("link-up candidate uplink row: %+v", row)
	}
	l.member.inv.NICs, l.member.inv.ObservedAt = append(l.member.inv.NICs, protocol.NIC{Name: "lab0", Kind: "physical"}), time.Now().UTC().Add(time.Second)
	l.send(&l.member, nil)
	if row := uplinkRow(); row.Result != "compatible" || row.Detail != "lab0 present" {
		t.Fatalf("same-named candidate uplink row: %+v", row)
	}
	if rows["connection"].Result != "compatible" || rows["membership"].Result != "compatible" || rows["cpu"].Result != "compatible" || rows["version"].Result != "compatible" {
		t.Fatalf("candidate rows: %+v", rows)
	}
	// Remote storage refuses the join outright.
	l.adoptMemberRemoteStorage()
	found = candidates()
	if len(found) != 1 || found[0].Eligible {
		t.Fatalf("a candidate with remote storage must not be eligible: %+v", found)
	}
	storage := false
	for _, row := range found[0].Rows {
		storage = storage || (row.Check == "storage" && row.Result == "refuses_join")
	}
	if !storage {
		t.Fatalf("remote storage row missing: %+v", found[0].Rows)
	}
	// So does a managed VM.
	l.adoptMemberVM()
	found = candidates()
	if len(found) != 1 || found[0].Eligible {
		t.Fatalf("a candidate with managed VMs must not be eligible: %+v", found)
	}
	vms := false
	for _, row := range found[0].Rows {
		vms = vms || (row.Check == "vms" && row.Result == "refuses_join")
	}
	if !vms {
		t.Fatalf("managed VM row missing: %+v", found[0].Rows)
	}
	l.a.call("GET", "/api/v1/clusters/no-such-cluster/join-candidates", nil, nil, 404)
}

// Each host is checked against its own uplink: the master against the registration's, a
// mapped member against its row, and an unmapped member not at all.
func TestUplinkFailuresCheckEachHostsOwnUplink(t *testing.T) {
	n := &protocol.NetworkRegistration{ID: "cluster-vlan", Name: "Guests", Kind: "vlan", Uplink: "nex2", VLAN: 4,
		HostUplinks: []protocol.HostUplink{{HostID: "mapped", Uplink: "lab0", Method: "manual"}}}
	resources := []clusterResource{{kind: "network", id: n.ID, name: n.Name, network: n}}
	host := func(id string) hostRow { return hostRow{id: id, inventory: protocol.Inventory{NICs: labNICs("nex0")}} }
	if got := uplinkFailures(resources, host("unmapped"), "master", nil); len(got) != 0 {
		t.Fatalf("unmapped member: %+v", got)
	}
	if got := uplinkFailures(resources, host("mapped"), "master", nil); len(got) != 1 || got[0].Error != "uplink lab0 has not been observed on this host" {
		t.Fatalf("mapped member: %+v", got)
	}
	if got := uplinkFailures(resources, host("master"), "master", nil); len(got) != 1 || got[0].Error != "uplink nex2 has not been observed on this host" {
		t.Fatalf("master: %+v", got)
	}
}

// A standalone host's auto-registered untagged network must follow the host into the cluster it
// joins, exactly like its local storage: the API projection a UI filters by cluster has to name
// the joined cluster, not the deleted auto-cluster.
func TestJoinedMemberNetworkProjectionFollowsJoinedCluster(t *testing.T) {
	a := newClient(t)
	site := a.site()
	master := a.enroll(a.token(site, ""), csr(t))
	member := a.enroll(a.token(site, ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	former := a.clusterOf(member.HostID)
	memberCert := certificate(t, member.CertificatePEM)
	caps := []string{}
	a.report(memberCert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: caps, Inventory: &protocol.Inventory{Managed: hostDefaults(member.HostID)}})

	membership := protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 1, Members: []protocol.ClusterMember{
		{HostID: master.HostID, Hostname: master.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
		{HostID: member.HostID, Hostname: member.HostID, CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"},
	}}
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: caps, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership}}})
	joined := hostDefaults(member.HostID)
	joined.Membership = &membership
	a.report(memberCert, protocol.ReportRequest{Version: protocol.Version, Sequence: 2, Capabilities: caps, Inventory: &protocol.Inventory{Managed: joined}})

	var storage []protocol.StorageRegistration
	read(t, a.call(http.MethodGet, "/api/v1/storage", nil, nil, http.StatusOK), &storage)
	if len(storage) != 1 || storage[0].ClusterID != cluster {
		t.Fatalf("storage was not rehomed: %+v", storage)
	}
	var networks []protocol.NetworkRegistration
	read(t, a.call(http.MethodGet, "/api/v1/networks", nil, nil, http.StatusOK), &networks)
	if len(networks) != 1 || networks[0].ID != "host-untagged" || networks[0].HostID != member.HostID {
		t.Fatalf("member network missing: %+v", networks)
	}
	if networks[0].ClusterID != cluster {
		t.Fatalf("member network still projected under former cluster %q (joined cluster %q): %+v", former, cluster, networks[0])
	}
}

// An ejected host becomes the master of a new single-host cluster. Its old ejected
// membership row is history, so it must not prevent a subsequent join.
func TestEjectedHostCanRejoinItsFormerCluster(t *testing.T) {
	l := newJoinLab(t)
	ejected := selfMembership(l.master.id, l.master.cluster)
	ejected.Generation, ejected.Members[0].Generation = 2, 2
	ejected.Members = append(ejected.Members, protocol.ClusterMember{HostID: l.member.id, Hostname: l.member.id, CertificateSHA256: labCertificateHash, Generation: 2, Status: "ejected", ObservedAt: time.Now().UTC()})
	l.master.inv.Managed.Membership = ejected
	l.send(&l.master, nil)

	l.member.inv.Managed.Membership = selfMembership(l.member.id, "cluster-after-eject")
	l.send(&l.member, nil)
	if got := l.a.clusterOf(l.member.id); got != "cluster-after-eject" {
		t.Fatalf("ejected host was not adopted into its new cluster: %s", got)
	}
	if w := l.addMember(l.joinRequest("rejoin-ejected"), labInvitation); w.Code != http.StatusAccepted {
		t.Fatalf("rejoin: %d %s", w.Code, w.Body.String())
	}
}

func TestEjectedHostRetainsItsLocalVMWhenAdoptedIntoANewCluster(t *testing.T) {
	l := newTransferLab(t)
	l.adoptMemberVM()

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

	var raw string
	if err := l.a.c.db.QueryRow("SELECT command FROM managed_resources WHERE id=? AND kind='vm-create'", l.member.inv.Managed.VMs[0].ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var cmd protocol.Command
	if err := json.Unmarshal([]byte(raw), &cmd); err != nil {
		t.Fatal(err)
	}
	if cmd.VM == nil || cmd.VM.ID != l.member.inv.Managed.VMs[0].ID || cmd.VM.HostID != l.member.id || cmd.VM.ClusterID != "cluster-after-eject" {
		t.Fatalf("local VM was not preserved under the ejected host's new cluster: %+v", cmd.VM)
	}
}

// quietMasterMembers brings a cluster to "the master reported a member and a failing cluster VLAN,
// then went quiet", and returns the projection a client gets in that state.
func quietMasterMembers(t *testing.T, l *joinLab) clusterMembersView {
	t.Helper()
	membership := selfMembership(l.master.id, l.master.cluster)
	membership.Generation = 2
	membership.Members = append(membership.Members, protocol.ClusterMember{HostID: l.member.id, Hostname: l.member.id, CertificateSHA256: labCertificateHash, Generation: 2, Status: "ready", ObservedAt: time.Now().UTC(), PeerOrigin: "https://192.0.2.12:9444"})
	l.master.inv.Managed.Membership = membership
	l.clusterLabResources(l.member.id, nil,
		[]protocol.ClusterNetworkAccess{{NetworkID: "cluster-vlan", HostID: l.member.id, Generation: 1, ObservedAt: time.Now().UTC(), Error: "uplink lab0 does not exist on this host"}})
	l.send(&l.master, nil)
	l.send(&l.member, nil)
	l.a.c.mu.Lock()
	delete(l.a.c.seen, l.master.id)
	l.a.c.mu.Unlock()
	var view clusterMembersView
	read(t, l.a.call("GET", "/api/v1/clusters/"+l.master.cluster+"/members", nil, nil, 200), &view)
	if view.Authoritative || len(view.Members) != 2 {
		t.Fatalf("expected a non-authoritative two-member projection: %+v", view)
	}
	return view
}

func memberRow(t *testing.T, view clusterMembersView, host string) clusterMemberView {
	t.Helper()
	for _, entry := range view.Members {
		if entry.HostID == host {
			return entry
		}
	}
	t.Fatalf("no row for %s: %+v", host, view.Members)
	return clusterMemberView{}
}

// TestClusterMembersKeepsPeerOriginWhenMasterIsNotFresh: peer_origin is the master's durable
// membership record, like the host name and the role, not an observation of it. Blanking it
// loses the master_url prefill exactly when an operator needs it.
func TestClusterMembersKeepsPeerOriginWhenMasterIsNotFresh(t *testing.T) {
	l := newJoinLab(t)
	view := quietMasterMembers(t, l)
	member := memberRow(t, view, l.member.id)
	if member.PeerOrigin != "https://192.0.2.12:9444" || member.Role != "member" || member.Name != l.member.inv.Hostname {
		t.Fatalf("a quiet master must not erase the membership record: %+v", member)
	}
	if member.Status != "unknown" || member.Access != (clusterMemberAccessCounts{}) || member.Maintenance != nil || member.Watchdog != nil {
		t.Fatalf("observational fields must still be unknown: %+v", member)
	}
	// The member's own health checks are its own report, not the master's observation,
	// so they survive a quiet master. This member reports none, so all of them are unknown.
	for _, check := range member.Checks {
		if check.Status != "unknown" {
			t.Fatalf("unreported check must be unknown: %+v", check)
		}
	}
	if memberRow(t, view, l.master.id).Role != "master" {
		t.Fatalf("master role lost: %+v", view.Members)
	}
}

// TestClusterMembersReportsNoFailuresWhenMasterIsNotFresh: failure rows are observations of the
// master's mirror, so they cannot be shown as current while the master is not fresh.
func TestClusterMembersReportsNoFailuresWhenMasterIsNotFresh(t *testing.T) {
	l := newJoinLab(t)
	view := quietMasterMembers(t, l)
	for _, entry := range view.Members {
		if len(entry.Failures) != 0 {
			t.Fatalf("a quiet master reported failure rows as current: %+v", entry.Failures)
		}
	}
	// The same rows are reported while the master is fresh, so the test proves withholding,
	// not an empty fixture.
	l.send(&l.master, nil)
	read(t, l.a.call("GET", "/api/v1/clusters/"+l.master.cluster+"/members", nil, nil, 200), &view)
	if !view.Authoritative || len(memberRow(t, view, l.member.id).Failures) == 0 {
		t.Fatalf("a fresh master must still report the failing cluster VLAN: %+v", view.Members)
	}
}

// TestClusterJoinTerseCoreRefusalIsReadable: a failed ClusterResult with no error text must not
// become 409 {"error":""}.
func TestClusterJoinTerseCoreRefusalIsReadable(t *testing.T) {
	previous := clusterJoinWait
	clusterJoinWait = 2 * time.Second
	t.Cleanup(func() { clusterJoinWait = previous })
	l := newJoinLab(t)
	w := l.addMember(l.joinRequest("terse-refusal"), func(request protocol.ClusterRequest) protocol.ClusterResult {
		return protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "failed", ObservedAt: time.Now().UTC()}
	})
	var body struct {
		Error string `json:"error"`
	}
	read(t, w, &body)
	if w.Code != http.StatusConflict || body.Error == "" {
		t.Fatalf("terse Core refusal: %d %q", w.Code, body.Error)
	}
}

// TestClusterJoinAbandonedRequestIsNotSuccessAndReleasesBroker: a client that hangs up mid-wait
// must not be answered 200, and its broker entry must be released so the same request_id can
// be retried.
func TestClusterJoinAbandonedRequestIsNotSuccessAndReleasesBroker(t *testing.T) {
	l := newJoinLab(t)
	raw, err := json.Marshal(l.joinRequest("abandoned"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := httptest.NewRequest("POST", "https://nex.test/api/v1/clusters/"+l.master.cluster+"/members", strings.NewReader(string(raw))).WithContext(ctx)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", l.a.csrf)
	r.AddCookie(l.a.cookie)
	r.TLS = &tls.ConnectionState{}
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { defer close(done); l.a.c.Handler().ServeHTTP(w, r) }()
	// Disconnect while the request is waiting on the broker.
	b := l.a.c.joinBroker()
	for deadline := time.Now().Add(20 * time.Second); ; {
		b.mu.Lock()
		parked := len(b.pending)
		b.mu.Unlock()
		if parked > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the join request never reached the broker")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if w.Code/100 == 2 {
		t.Fatalf("an abandoned join was answered with success: %d %s", w.Code, w.Body.String())
	}
	if retry := l.addMember(l.joinRequest("abandoned"), labInvitation); retry.Code != http.StatusAccepted {
		t.Fatalf("retry of an abandoned request_id: %d %s", retry.Code, retry.Body.String())
	}
}

// TestClusterJoinInvitationScrubbedOnControllerStart: the scrub is scheduled with a timer that
// dies with the process, so a restarted Controller that is never asked about clusters again
// would otherwise keep an expired invitation in managed_resources.command.
func TestClusterJoinInvitationScrubbedOnControllerStart(t *testing.T) {
	l := newJoinLab(t)
	if w := l.addMember(l.joinRequest("restart"), labInvitation); w.Code != http.StatusAccepted {
		t.Fatalf("join: %d %s", w.Code, w.Body.String())
	}
	if stored := l.storedCommand(t); stored.Cluster.Invitation != labInvitationToken {
		t.Fatalf("expected the queued command to still carry the invitation: %+v", stored.Cluster)
	}
	expired := time.Now().Add(-clusterJoinInvitationTTL - time.Minute).UTC().Format(time.RFC3339Nano)
	if _, err := l.a.c.db.Exec("UPDATE operations SET created_at=? WHERE id IN (SELECT operation_id FROM managed_resources WHERE kind='cluster-join')", expired); err != nil {
		t.Fatal(err)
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
	// No request is made: the start itself must have scrubbed it.
	if stored := l.storedCommand(t); stored.Cluster.Invitation != "" || stored.Cluster.ClusterCAPEM != "" {
		t.Fatalf("restart left an expired invitation stored: %+v", stored.Cluster)
	}
}

// TestClusterJoinWithoutMasterURLLetsTheMasterChoose: the operator is never asked for the master's
// address. With none recorded or supplied the Controller relays an empty master_url and hands the
// joining host whatever address the master put in its invitation.
func TestClusterJoinWithoutMasterURLLetsTheMasterChoose(t *testing.T) {
	l := newJoinLab(t)
	request := l.joinRequest("derived")
	delete(request, "master_url")
	w := l.addMember(request, func(r protocol.ClusterRequest) protocol.ClusterResult {
		if r.MasterURL != "" {
			t.Errorf("master_url relayed = %q, want empty", r.MasterURL)
		}
		r.MasterURL = "https://192.0.2.11:9444"
		return labInvitation(r)
	})
	if w.Code != http.StatusAccepted {
		t.Fatalf("join without master_url refused: %d %s", w.Code, w.Body.String())
	}
	commands := l.send(&l.member, nil).Commands
	if len(commands) != 1 || commands[0].Cluster == nil || commands[0].Cluster.MasterURL != "https://192.0.2.11:9444" {
		t.Fatalf("joining host was not given the master's own address: %+v", commands)
	}
}

// TestClusterJoinOriginAcceptsTrailingSlashLikeTheHostLocalAPI: internal/localcore/handoff.go's
// validHTTPSOrigin accepts a single trailing "/", so the Controller must too; it normalises
// it away, which also makes the two spellings one request for an exact retry.
func TestClusterJoinOriginAcceptsTrailingSlashLikeTheHostLocalAPI(t *testing.T) {
	l := newJoinLab(t)
	base := "/api/v1/clusters/" + l.master.cluster + "/members"
	request := l.joinRequest("slash")
	request["peer_origin"] = "https://192.0.2.12:9444/"
	request["master_url"] = "https://192.0.2.11:9444/"
	w := l.addMember(request, labInvitation)
	if w.Code != http.StatusAccepted {
		t.Fatalf("trailing-slash origin refused: %d %s", w.Code, w.Body.String())
	}
	commands := l.send(&l.member, nil).Commands
	if len(commands) != 1 || commands[0].Cluster == nil || commands[0].Cluster.PeerOrigin != "https://192.0.2.12:9444" || commands[0].Cluster.MasterURL != "https://192.0.2.11:9444" {
		t.Fatalf("origins were not normalised before forwarding: %+v", commands)
	}
	// Same request_id, same cluster, the other spelling: one request, so this replays.
	var replay struct {
		Operation protocol.Operation `json:"operation"`
	}
	read(t, l.a.call("POST", base, l.joinRequest("slash"), nil, 200), &replay)
	if replay.Operation.Kind != "cluster-join" {
		t.Fatalf("the unslashed spelling was not treated as the same request: %+v", replay)
	}
	// A real path is still not an origin.
	path := l.joinRequest("slash-path")
	path["peer_origin"] = "https://192.0.2.12:9444/join"
	l.a.call("POST", base, path, nil, 400)
}
