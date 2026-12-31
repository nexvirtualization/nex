// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const (
	crossSiteControlToken  = "control-token-cccccccccccccccccccccccccccccccccccccc"
	crossSiteReceiverToken = "receiver-token-rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr"
)

// crossSiteLab is the migrate lab's cluster (a master and a member holding the VM) plus a second
// cluster under the same Controller: one host, its own master.
type crossSiteLab struct {
	*joinLab
	dest joinHost
	op   string // the operation of the last accepted move
}

func newCrossSiteLab(t *testing.T) *crossSiteLab {
	t.Helper()
	l := &crossSiteLab{joinLab: newMigrateLab(t)}
	l.send(&l.master, nil)
	enrolled := l.a.enroll(l.a.token(l.a.site(), ""), csr(t))
	l.dest.id, l.dest.cert = enrolled.HostID, certificate(t, enrolled.CertificatePEM)
	l.dest.cluster = l.a.clusterOf(l.dest.id)
	l.dest.caps = []string{}
	l.dest.inv = protocol.Inventory{Hostname: "core", AgentVersion: "0.3.5", NICs: labNICs("nex0"), Managed: &protocol.ManagedState{Membership: selfMembership(l.dest.id, l.dest.cluster)}}
	l.send(&l.dest, nil)
	return l
}

func (l *crossSiteLab) path(suffix string) string {
	return "/api/v1/vms/" + migrateVMID + "/cross-site/" + suffix
}

func (l *crossSiteLab) sourceAnswer(request protocol.ClusterRequest) *protocol.CrossSiteSourceAnswer {
	spec := vmSpec(request.ClusterID, l.member.id, "web", "nfs-1", "lan", "")
	spec.ID = migrateVMID
	return &protocol.CrossSiteSourceAnswer{
		ClusterID: request.ClusterID, HostID: request.HostID, VM: spec,
		Disks:      []protocol.CrossSiteSourceDisk{{Name: "system", SizeGiB: 10, StorageID: "nfs-1", Bytes: 10 << 30}},
		NICs:       []protocol.CrossSiteSourceNIC{{NetworkID: "lan", MAC: "52:54:00:00:00:01", Model: "virtio"}},
		Files:      []protocol.CrossSiteFile{{Index: 0, Kind: "disk", Format: "qcow2", Bytes: 10 << 30}},
		TotalBytes: 10 << 30, SpecSHA256: strings.Repeat("ab", 32),
	}
}

// answer is what the two masters say for each brokered action; order records the actions asked.
func (l *crossSiteLab) answer(order *[]string, blockers ...string) func(protocol.ClusterRequest) protocol.ClusterResult {
	return func(request protocol.ClusterRequest) protocol.ClusterResult {
		*order = append(*order, request.Action)
		result := protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "succeeded", ObservedAt: time.Now().UTC()}
		switch request.Action {
		case protocol.CrossSiteActionSourcePreflight:
			source := l.sourceAnswer(request)
			source.Blockers = blockers
			result.CrossSite = &protocol.CrossSiteAnswer{Source: source}
		case protocol.CrossSiteActionDestinationPreflight:
			result.CrossSite = &protocol.CrossSiteAnswer{Destination: &protocol.CrossSitePlan{
				ClusterID: request.ClusterID, HostID: request.CrossSite.DestinationHostID, TotalBytes: 10 << 30,
				Disks:      []protocol.CrossSitePlanDisk{{Name: "system", SourceStorageID: "nfs-1", StorageID: "dst-store", Bytes: 10 << 30, Candidates: []protocol.CrossSiteChoice{{ID: "dst-store", Name: "Fast"}, {ID: "dst-other", Name: "Bulk"}}}},
				NICs:       []protocol.CrossSitePlanNIC{{SourceNetworkID: "lan", NetworkID: "dst-net", MAC: "52:54:00:00:00:01", MACKept: true}},
				StorageMap: map[string]string{"nfs-1": "dst-store"}, NetworkMap: map[string]string{"lan": "dst-net"},
				Notices: []string{"Core notice"},
			}}
		case protocol.CrossSiteActionAccept:
			result.CrossSite = &protocol.CrossSiteAnswer{Accept: &protocol.CrossSiteAccept{
				TransferID: "transfer-1", DestinationClusterID: request.ClusterID, DestinationHostID: request.CrossSite.DestinationHostID,
				Control:    protocol.CrossSiteEndpoint{Origin: "https://192.0.2.50:9444", PinSHA256: strings.Repeat("cd", 32), Token: crossSiteControlToken},
				Receiver:   protocol.CrossSiteEndpoint{Origin: "https://192.0.2.51:9444", PinSHA256: strings.Repeat("ef", 32), Token: crossSiteReceiverToken},
				Files:      []protocol.CrossSiteFileTarget{{Index: 0, Target: "/mnt/dst/system.qcow2", Format: "qcow2", Size: 10 << 30}},
				StorageMap: request.CrossSite.StorageMap, NetworkMap: request.CrossSite.NetworkMap,
				SpecSHA256: request.CrossSite.Source.SpecSHA256, ExpiresAt: time.Now().Add(10 * time.Minute),
			}}
		}
		return result
	}
}

// post runs one POST while both masters answer the brokered requests from their reports, as
// Core does: on the report after the one that carried the request.
func (l *crossSiteLab) post(path string, body any, answer func(protocol.ClusterRequest) protocol.ClusterResult) *httptest.ResponseRecorder {
	l.t.Helper()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- callRaw(l.a, "POST", path, body) }()
	deadline := time.Now().Add(time.Minute)
	hosts := []*joinHost{&l.master, &l.dest}
	for time.Now().Before(deadline) {
		select {
		case w := <-done:
			return w
		default:
		}
		for _, h := range hosts {
			response := l.send(h, nil)
			if len(response.ClusterRequests) > 0 && answer != nil {
				l.send(h, func(r *protocol.ReportRequest) {
					for _, request := range response.ClusterRequests {
						r.ClusterResults = append(r.ClusterResults, answer(request))
					}
				})
				if h == &l.master {
					hosts = []*joinHost{&l.dest}
				}
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	l.t.Fatal("cross-site request never returned")
	return nil
}

func (l *crossSiteLab) preflight(answer func(protocol.ClusterRequest) protocol.ClusterResult) *httptest.ResponseRecorder {
	return l.post(l.path("preflight"), map[string]any{"destination_host_id": l.dest.id}, answer)
}

func (l *crossSiteLab) migrateBody(id string) map[string]any {
	return map[string]any{"request_id": id, "destination_host_id": l.dest.id, "storage_map": map[string]string{"nfs-1": "dst-store"}, "network_map": map[string]string{"lan": "dst-net"}}
}

type crossSiteAccepted struct {
	VMID              string             `json:"vm_id"`
	DestinationHostID string             `json:"destination_host_id"`
	Operation         protocol.Operation `json:"operation"`
}

func (l *crossSiteLab) migrate(t *testing.T, id string, want int) (crossSiteAccepted, *httptest.ResponseRecorder) {
	t.Helper()
	var order []string
	w := l.post(l.path("migrate"), l.migrateBody(id), l.answer(&order))
	if w.Code != want {
		t.Fatalf("migrate %s = %d %s, want %d", id, w.Code, w.Body.String(), want)
	}
	var accepted crossSiteAccepted
	if want < 300 {
		read(t, w, &accepted)
	}
	l.op = accepted.Operation.ID
	return accepted, w
}

func (l *crossSiteLab) storedMoveCommand(t *testing.T) string {
	t.Helper()
	var raw string
	if err := l.a.c.db.QueryRow("SELECT command FROM managed_resources WHERE kind=?", protocol.CrossSiteKindMigrate).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	return raw
}

func (l *crossSiteLab) rows(t *testing.T, query string) int {
	t.Helper()
	var n int
	if err := l.a.c.db.QueryRow(query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The preflight is two brokered round trips, source then destination, and returns both answers
// unchanged. It stores nothing, so repeating it is always safe.
func TestCrossSitePreflightBrokersBothMastersAndStoresNothing(t *testing.T) {
	l := newCrossSiteLab(t)
	(&testClient{t: t, c: l.a.c}).call("POST", l.path("preflight"), map[string]any{"destination_host_id": l.dest.id}, nil, http.StatusUnauthorized)
	(&testClient{t: t, c: l.a.c, cookie: l.a.cookie, csrf: "not-the-token"}).call("POST", l.path("preflight"), map[string]any{"destination_host_id": l.dest.id}, nil, http.StatusForbidden)
	l.a.call("POST", l.path("preflight"), map[string]any{}, nil, http.StatusBadRequest)
	var order []string
	var requests []protocol.ClusterRequest
	answer := l.answer(&order)
	w := l.preflight(func(request protocol.ClusterRequest) protocol.ClusterResult {
		requests = append(requests, request)
		return answer(request)
	})
	if w.Code != http.StatusOK {
		t.Fatalf("preflight = %d %s", w.Code, w.Body.String())
	}
	if len(order) != 2 || order[0] != protocol.CrossSiteActionSourcePreflight || order[1] != protocol.CrossSiteActionDestinationPreflight {
		t.Fatalf("broker order = %v", order)
	}
	if requests[0].HostID != l.master.id || requests[0].ClusterID != l.master.cluster || requests[0].CrossSite.VMID != migrateVMID {
		t.Fatalf("source preflight went to the wrong master: %+v", requests[0])
	}
	if requests[1].HostID != l.dest.id || requests[1].ClusterID != l.dest.cluster || requests[1].CrossSite.DestinationHostID != l.dest.id || requests[1].CrossSite.Source == nil || requests[1].CrossSite.Source.VM.ID != migrateVMID {
		t.Fatalf("destination preflight did not carry the source answer: %+v", requests[1])
	}
	var got struct {
		Source      protocol.CrossSiteSourceAnswer `json:"source"`
		Destination protocol.CrossSitePlan         `json:"destination"`
	}
	read(t, w, &got)
	if got.Source.TotalBytes != 10<<30 || got.Destination.HostID != l.dest.id || len(got.Destination.Disks[0].Candidates) != 2 || got.Destination.Notices[0] != "Core notice" {
		t.Fatalf("answers were not returned unchanged: %+v", got)
	}
	if n := l.rows(t, "SELECT count(*) FROM managed_resources WHERE kind LIKE 'cluster-migrate-site%'") + l.rows(t, "SELECT count(*) FROM operations WHERE kind LIKE 'cluster-migrate-site%'"); n != 0 {
		t.Fatalf("a preflight stored %d rows", n)
	}
}

func TestCrossSitePreflightRefusals(t *testing.T) {
	l := newCrossSiteLab(t)
	refuse := func(name string, body map[string]any, want int, contains string) {
		t.Helper()
		w := l.a.call("POST", l.path("preflight"), body, nil, want)
		if !strings.Contains(w.Body.String(), contains) {
			t.Fatalf("%s: %s", name, w.Body.String())
		}
	}
	refuse("same cluster", map[string]any{"destination_host_id": l.member.id}, http.StatusConflict, "own cluster")
	refuse("unknown host", map[string]any{"destination_host_id": "no-such-host"}, http.StatusNotFound, "destination host not found")
	if w := l.a.call("POST", "/api/v1/vms/0f3f7a86-1d0e-4e3c-a1a4-7c5d3f1e2b91/cross-site/preflight", map[string]any{"destination_host_id": l.dest.id}, nil, http.StatusNotFound); !strings.Contains(w.Body.String(), "VM not found") {
		t.Fatal(w.Body.String())
	}
	refuse("bad map", map[string]any{"destination_host_id": l.dest.id, "storage_map": map[string]string{"": "x"}}, http.StatusBadRequest, "well-formed")
	if _, err := l.a.c.db.Exec("INSERT INTO appliances VALUES(?,?,?,?,?)", migrateVMID, l.master.cluster, l.member.id, "controller", "adopt-controller"); err != nil {
		t.Fatal(err)
	}
	refuse("appliance", map[string]any{"destination_host_id": l.dest.id}, http.StatusConflict, "Controller appliance")
	if _, err := l.a.c.db.Exec("DELETE FROM appliances"); err != nil {
		t.Fatal(err)
	}

	// A stale destination or master is refused before anything is asked of Core.
	l.forget(&l.dest)
	refuse("stale destination", map[string]any{"destination_host_id": l.dest.id}, http.StatusConflict, "online and reporting")
	l.send(&l.dest, nil)
	l.forget(&l.master)
	refuse("stale source master", map[string]any{"destination_host_id": l.dest.id}, http.StatusConflict, "cluster master must be online")
}

func TestCrossSitePreflightReportsMasterFailureAsBadGateway(t *testing.T) {
	l := newCrossSiteLab(t)
	w := l.preflight(func(request protocol.ClusterRequest) protocol.ClusterResult {
		return protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "failed", Error: "the VM is not defined on its host", ObservedAt: time.Now().UTC()}
	})
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "the VM is not defined on its host") {
		t.Fatalf("failure = %d %s", w.Code, w.Body.String())
	}
	// An answer about another VM is not relayed.
	w = l.preflight(func(request protocol.ClusterRequest) protocol.ClusterResult {
		result := l.answer(&[]string{})(request)
		result.CrossSite.Source.VM.ID = "0f3f7a86-1d0e-4e3c-a1a4-7c5d3f1e2b91"
		return result
	})
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "another VM") {
		t.Fatalf("foreign answer = %d %s", w.Code, w.Body.String())
	}
}

func TestClusterResultValidCrossSite(t *testing.T) {
	l := newCrossSiteLab(t)
	request := protocol.ClusterRequest{RequestID: "r", ClusterID: l.master.cluster, HostID: l.master.id, Action: protocol.CrossSiteActionSourcePreflight, CrossSite: &protocol.CrossSiteRequest{VMID: migrateVMID}}
	good := l.answer(&[]string{})(request)
	if !clusterResultValid(request.Action, good) {
		t.Fatal("a valid source answer was refused")
	}
	if clusterResultValid(protocol.CrossSiteActionAccept, good) {
		t.Fatal("a source answer was accepted for an acceptance")
	}
	withInvitation := good
	withInvitation.Invitation = &protocol.ClusterJoinInvitation{}
	if clusterResultValid(request.Action, withInvitation) {
		t.Fatal("an answer carrying an invitation was accepted")
	}
	failed := protocol.ClusterResult{Status: "failed", Error: "no", ObservedAt: time.Now(), CrossSite: good.CrossSite}
	if clusterResultValid(request.Action, failed) {
		t.Fatal("a failed result carried an answer")
	}
	failed.CrossSite = nil
	if !clusterResultValid(request.Action, failed) {
		t.Fatal("a plain failure was refused")
	}
}

// The migrate route asks the source master again, reserves the destination, and journals one
// durable command for the source master. The destination's credential reaches only that command.
func TestCrossSiteMigrateKeepsTheCredentialOutOfStorageAndResponses(t *testing.T) {
	l := newCrossSiteLab(t)
	l.a.call("POST", l.path("migrate"), map[string]any{"request_id": "site-1"}, nil, http.StatusBadRequest)
	var order []string
	var requests []protocol.ClusterRequest
	answer := l.answer(&order)
	w := l.post(l.path("migrate"), l.migrateBody("site-1"), func(request protocol.ClusterRequest) protocol.ClusterResult {
		requests = append(requests, request)
		return answer(request)
	})
	if w.Code != http.StatusAccepted {
		t.Fatalf("migrate = %d %s", w.Code, w.Body.String())
	}
	if len(order) != 2 || order[0] != protocol.CrossSiteActionSourcePreflight || order[1] != protocol.CrossSiteActionAccept {
		t.Fatalf("broker order = %v", order)
	}
	if request := requests[1]; request.HostID != l.dest.id || request.CrossSite.Source == nil || request.CrossSite.StorageMap["nfs-1"] != "dst-store" || request.CrossSite.NetworkMap["lan"] != "dst-net" {
		t.Fatalf("the reservation did not carry the source answer and the chosen mappings: %+v", request)
	}
	for _, secret := range []string{crossSiteControlToken, crossSiteReceiverToken} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatalf("the response carries a credential: %s", w.Body.String())
		}
	}
	var accepted crossSiteAccepted
	read(t, w, &accepted)
	if accepted.VMID != migrateVMID || accepted.DestinationHostID != l.dest.id || accepted.Operation.Kind != protocol.CrossSiteKindMigrate || accepted.Operation.HostID != l.master.id || accepted.Operation.Status != "queued" {
		t.Fatalf("unexpected acceptance: %+v", accepted)
	}
	var payload string
	if err := l.a.c.db.QueryRow("SELECT payload FROM managed_resources WHERE kind=?", protocol.CrossSiteKindMigrate).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(payload, "token") || strings.Contains(payload, crossSiteControlToken) {
		t.Fatalf("the replay payload holds a credential: %s", payload)
	}

	// The command goes to the source master only, with the credential, and is valid Core input.
	if commands := l.send(&l.member, nil).Commands; len(commands) != 0 {
		t.Fatalf("the VM's host was sent the move: %+v", commands)
	}
	if commands := l.send(&l.dest, nil).Commands; len(commands) != 0 {
		t.Fatalf("the destination master was sent the move: %+v", commands)
	}
	commands := l.send(&l.master, nil).Commands
	if len(commands) != 1 || commands[0].Kind != protocol.CrossSiteKindMigrate || commands[0].OperationID != accepted.Operation.ID || commands[0].Cluster == nil {
		t.Fatalf("the source master did not receive the move: %+v", commands)
	}
	cluster := commands[0].Cluster
	if cluster.Action != protocol.CrossSiteActionMigrate || cluster.CrossSite == nil || cluster.CrossSite.Accept == nil || cluster.CrossSite.Accept.Control.Token != crossSiteControlToken || cluster.CrossSite.Accept.Receiver.Token != crossSiteReceiverToken || cluster.Membership.MasterHostID != l.master.id {
		t.Fatalf("unexpected command: %+v", cluster)
	}
	if err := cluster.Valid(); err != nil {
		t.Fatalf("the delivered command is invalid: %v", err)
	}

	// An exact retry replays the operation without asking either master again; another payload
	// under the same request_id is refused.
	order = nil
	var replay crossSiteAccepted
	read(t, l.a.call("POST", l.path("migrate"), l.migrateBody("site-1"), nil, http.StatusOK), &replay)
	if replay.Operation.ID != accepted.Operation.ID || len(order) != 0 {
		t.Fatalf("retry did not replay: %+v", replay)
	}
	other := l.migrateBody("site-1")
	other["storage_map"] = map[string]string{"nfs-1": "dst-other"}
	l.a.call("POST", l.path("migrate"), other, nil, http.StatusConflict)
	if response := l.send(&l.master, nil); len(response.ClusterRequests) != 0 {
		t.Fatalf("a replay asked the master again: %+v", response.ClusterRequests)
	}

	// Neither the audit trail nor the operation list holds the credential, and the audit names the VM.
	audits := l.a.call("GET", "/api/v1/audit", nil, nil, http.StatusOK).Body.String()
	operations := l.a.call("GET", "/api/v1/operations", nil, nil, http.StatusOK).Body.String()
	for _, secret := range []string{crossSiteControlToken, crossSiteReceiverToken} {
		if strings.Contains(audits, secret) || strings.Contains(operations, secret) {
			t.Fatal("a credential reached the audit trail or the operation list")
		}
	}
	var entries []protocol.Audit
	if err := json.Unmarshal([]byte(audits), &entries); err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, entry := range entries {
		if entry.Action == protocol.CrossSiteKindMigrate && entry.ResourceID == migrateVMID {
			found++
		}
	}
	if found != 1 {
		t.Fatalf("audit entries for the move = %d", found)
	}
}

func TestCrossSiteMigrateRefusesBlockersBeforeReservingAnything(t *testing.T) {
	l := newCrossSiteLab(t)
	var order []string
	w := l.post(l.path("migrate"), l.migrateBody("site-blocked"), l.answer(&order, "VM web has a pending backup", "a disk is on local storage"))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "VM web has a pending backup; a disk is on local storage") {
		t.Fatalf("blocked move = %d %s", w.Code, w.Body.String())
	}
	if len(order) != 1 || order[0] != protocol.CrossSiteActionSourcePreflight {
		t.Fatalf("the destination was asked to reserve a blocked move: %v", order)
	}
	if n := l.rows(t, "SELECT count(*) FROM operations WHERE kind LIKE 'cluster-migrate-site%'"); n != 0 {
		t.Fatalf("a blocked move queued %d operations", n)
	}
	// A refusal from the reservation is Core's and is not queued either.
	w = l.post(l.path("migrate"), l.migrateBody("site-refused"), func(request protocol.ClusterRequest) protocol.ClusterResult {
		result := l.answer(&[]string{})(request)
		if request.Action == protocol.CrossSiteActionAccept {
			return protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "failed", Error: "the destination has no room", ObservedAt: time.Now().UTC()}
		}
		return result
	})
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "the destination has no room") {
		t.Fatalf("refused reservation = %d %s", w.Code, w.Body.String())
	}
	if n := l.rows(t, "SELECT count(*) FROM operations WHERE kind LIKE 'cluster-migrate-site%'"); n != 0 {
		t.Fatalf("a refused reservation queued %d operations", n)
	}
}

// The stored command keeps the credential only until the source master reports an outcome or
// the delivery window ends; the Controller then never redelivers it.
func TestCrossSiteTokensAreScrubbedAfterOutcomeOrExpiry(t *testing.T) {
	l := newCrossSiteLab(t)
	accepted, _ := l.migrate(t, "site-1", http.StatusAccepted)
	if !strings.Contains(l.storedMoveCommand(t), crossSiteControlToken) {
		t.Fatal("the credential was not kept for delivery")
	}
	// Undelivered: it stays for redelivery.
	l.a.c.scrubCrossSiteTokens()
	if !strings.Contains(l.storedMoveCommand(t), crossSiteReceiverToken) {
		t.Fatal("an undelivered credential was scrubbed")
	}
	l.send(&l.master, nil)
	l.a.c.scrubCrossSiteTokens()
	if !strings.Contains(l.storedMoveCommand(t), crossSiteControlToken) {
		t.Fatal("a dispatched credential was scrubbed before Core reported")
	}
	if commands := l.send(&l.master, nil).Commands; len(commands) != 1 {
		t.Fatalf("the dispatched move was not redelivered: %+v", commands)
	}
	l.send(&l.master, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: accepted.Operation.ID, Status: "running", Error: "copying the disks"}}
	})
	l.a.c.scrubCrossSiteTokens()
	stored := l.storedMoveCommand(t)
	if strings.Contains(stored, crossSiteControlToken) || strings.Contains(stored, crossSiteReceiverToken) {
		t.Fatalf("a running move still stores the credential: %s", stored)
	}
	if !strings.Contains(stored, "transfer-1") || !strings.Contains(stored, "dst-store") {
		t.Fatalf("scrubbing removed more than the credential: %s", stored)
	}
	if commands := l.send(&l.master, nil).Commands; len(commands) != 0 {
		t.Fatalf("a scrubbed command was delivered: %+v", commands)
	}
	if response := l.a.call("POST", l.path("migrate"), l.migrateBody("site-1"), nil, http.StatusOK); strings.Contains(response.Body.String(), "token") {
		t.Fatalf("a replay exposes a credential: %s", response.Body.String())
	}
	if status := l.rows(t, "SELECT count(*) FROM operations WHERE status='running' AND kind='cluster-migrate-site'"); status != 1 {
		t.Fatal("the running result was not recorded")
	}
}

func TestCrossSiteExpiredCredentialFailsAnUndeliveredMove(t *testing.T) {
	l := newCrossSiteLab(t)
	accepted, _ := l.migrate(t, "site-1", http.StatusAccepted)
	if status := l.rows(t, "SELECT count(*) FROM operations WHERE status='queued' AND kind='cluster-migrate-site'"); status != 1 {
		t.Fatal("the fixture delivered the move before expiry")
	}
	if _, err := l.a.c.db.Exec("UPDATE operations SET created_at=? WHERE id=?", time.Now().Add(-2*clusterJoinInvitationTTL).UTC().Format(time.RFC3339Nano), accepted.Operation.ID); err != nil {
		t.Fatal(err)
	}
	l.a.c.scrubClusterJoinInvitations()
	var status, failure string
	if err := l.a.c.db.QueryRow("SELECT status,error FROM operations WHERE id=?", accepted.Operation.ID).Scan(&status, &failure); err != nil {
		t.Fatal(err)
	}
	if status != "failed" || failure != crossSiteCredentialExpired {
		t.Fatalf("expired move = %s %q", status, failure)
	}
	if strings.Contains(l.storedMoveCommand(t), crossSiteControlToken) {
		t.Fatal("an expired credential is still stored")
	}
	if commands := l.send(&l.master, nil).Commands; len(commands) != 0 {
		t.Fatalf("an expired move was delivered: %+v", commands)
	}
}

// Core's later outcome settles an uncertain move, like the same-cluster move.
func TestCrossSiteUncertainMoveTakesCoreOutcome(t *testing.T) {
	l := newCrossSiteLab(t)
	accepted, _ := l.migrate(t, "site-1", http.StatusAccepted)
	l.send(&l.master, nil)
	report := func(status, text string) {
		l.send(&l.master, func(r *protocol.ReportRequest) {
			r.Results = []protocol.Result{{OperationID: accepted.Operation.ID, Status: status, Error: text}}
		})
	}
	report("needs_attention", "the destination did not confirm the cutover")
	report("succeeded", "")
	vm := listedVM(t, l.a, migrateVMID)
	if vm.CrossSiteRequest == nil || vm.CrossSiteRequest.Status != "succeeded" || vm.CrossSiteRequest.Kind != protocol.CrossSiteKindMigrate {
		t.Fatalf("the VM does not show Core's outcome: %+v", vm.CrossSiteRequest)
	}
}

func (l *crossSiteLab) report(record protocol.ClusterVMCrossSite) {
	l.master.inv.Managed.ClusterVMCrossSite = []protocol.ClusterVMCrossSite{record}
	l.master.inv.Managed.ClusterVMOwnersReported = true
	l.send(&l.master, nil)
}

func (l *crossSiteLab) outgoing(committed bool) protocol.ClusterVMCrossSite {
	record := protocol.ClusterVMCrossSite{VMID: migrateVMID, TransferID: "transfer-1", OperationID: func() string {
		if l.op != "" {
			return l.op
		}
		return "move-1"
	}(), Direction: "outgoing", SourceClusterID: l.master.cluster, SourceHostID: l.member.id, DestinationClusterID: l.dest.cluster, DestinationHostID: l.dest.id, Stage: protocol.CrossSiteStageCopying, Cancellable: true}
	if committed {
		record.Stage, record.Committed, record.Cancellable, record.SourceCopy = protocol.CrossSiteStageCommitted, true, false, "kept"
	}
	return record
}

func (l *crossSiteLab) destinationOwns() {
	l.dest.inv.Managed.ClusterVMOwners = []protocol.ClusterVMOwnership{{ClusterID: l.dest.cluster, VMID: migrateVMID, HostID: l.dest.id, Revision: 1}}
	l.dest.inv.Managed.ClusterVMOwnersReported = true
	l.send(&l.dest, nil)
}

// Cancel and Remove source copy are durable commands to the source master, found from what the
// master reports, and replay by request_id.
func TestCrossSiteCancelAndCleanupAreRelayedToTheSourceMaster(t *testing.T) {
	l := newCrossSiteLab(t)
	body := map[string]string{"request_id": "cancel-1", "source_cluster_id": l.master.cluster, "operation_id": "move-1"}
	l.a.call("POST", l.path("cancel"), map[string]string{}, nil, http.StatusBadRequest)
	if w := l.a.call("POST", l.path("cancel"), body, nil, http.StatusConflict); !strings.Contains(w.Body.String(), "selected cross-site move") {
		t.Fatal(w.Body.String())
	}
	l.report(l.outgoing(false))
	for _, tc := range []struct{ route, kind, action, request string }{
		{"cancel", protocol.CrossSiteKindCancel, protocol.CrossSiteActionCancel, "cancel-1"},
		{"remove-source-copy", protocol.CrossSiteKindCleanup, protocol.CrossSiteActionCleanup, "cleanup-1"},
	} {
		var accepted crossSiteAccepted
		read(t, l.a.call("POST", l.path(tc.route), map[string]string{"request_id": tc.request, "source_cluster_id": l.master.cluster, "operation_id": "move-1"}, nil, http.StatusAccepted), &accepted)
		if accepted.VMID != migrateVMID || accepted.Operation.Kind != tc.kind || accepted.Operation.HostID != l.master.id || accepted.DestinationHostID != "" {
			t.Fatalf("%s: unexpected acceptance %+v", tc.route, accepted)
		}
		read(t, l.a.call("POST", l.path(tc.route), map[string]string{"request_id": tc.request, "source_cluster_id": l.master.cluster, "operation_id": "move-1"}, nil, http.StatusOK), &accepted)
		commands := l.send(&l.master, nil).Commands
		if len(commands) != 1 || commands[0].Kind != tc.kind || commands[0].Cluster == nil || commands[0].Cluster.Action != tc.action || commands[0].Cluster.CrossSite == nil || commands[0].Cluster.CrossSite.VMID != migrateVMID || commands[0].Cluster.CrossSite.Accept != nil {
			t.Fatalf("%s: the source master received %+v", tc.route, commands)
		}
		if err := commands[0].Cluster.Valid(); err != nil {
			t.Fatalf("%s: %v", tc.route, err)
		}
		l.send(&l.master, func(r *protocol.ReportRequest) {
			r.Results = []protocol.Result{{OperationID: accepted.Operation.ID, Status: "succeeded"}}
		})
	}
	l.a.call("POST", l.path("cancel"), body, nil, http.StatusOK)
	// A source master that is not reporting cannot take the request.
	l.forget(&l.master)
	if w := l.a.call("POST", l.path("cancel"), map[string]string{"request_id": "cancel-2", "source_cluster_id": l.master.cluster, "operation_id": "move-1"}, nil, http.StatusConflict); !strings.Contains(w.Body.String(), "must be online") {
		t.Fatal(w.Body.String())
	}
}

// Cancel and Remove source copy still work after the VM was rehomed to the destination cluster.
func TestCrossSiteCleanupWorksAfterRehome(t *testing.T) {
	l := newCrossSiteLab(t)
	l.migrate(t, "site-1", http.StatusAccepted)
	l.report(l.outgoing(true))
	l.destinationOwns()
	if vm := listedVM(t, l.a, migrateVMID); vm.ClusterID != l.dest.cluster {
		t.Fatalf("fixture did not rehome: %+v", vm)
	}
	var accepted crossSiteAccepted
	read(t, l.a.call("POST", l.path("remove-source-copy"), map[string]string{"request_id": "cleanup-1", "source_cluster_id": l.master.cluster, "operation_id": l.op}, nil, http.StatusAccepted), &accepted)
	if accepted.Operation.HostID != l.master.id {
		t.Fatalf("the cleanup went to %s, not the source master", accepted.Operation.HostID)
	}
}

// The mirror follows the move only when both masters agree: the destination reports the VM owned
// in its cluster and the source reports the move committed. Cluster, host and command change
// together, and the storage and network IDs become the destination's.
func TestCrossSiteRehomeNeedsBothMasters(t *testing.T) {
	l := newCrossSiteLab(t)
	l.migrate(t, "site-1", http.StatusAccepted)
	stays := func(why string) {
		t.Helper()
		vm := listedVM(t, l.a, migrateVMID)
		if vm.ClusterID != l.master.cluster || vm.HostID != l.member.id {
			t.Fatalf("%s: the VM moved: %+v", why, vm)
		}
	}
	l.destinationOwns()
	stays("the destination alone")
	l.report(l.outgoing(false))
	stays("a source that has not committed")
	l.dest.inv.Managed.ClusterVMOwners = nil
	l.send(&l.dest, nil)
	l.report(l.outgoing(true))
	stays("a source that committed while the destination reports nothing")
	l.dest.inv.Managed.ClusterVMOwners = []protocol.ClusterVMOwnership{{ClusterID: l.master.cluster, VMID: migrateVMID, HostID: l.dest.id, Revision: 1}}
	l.send(&l.dest, nil)
	stays("an owner record of another cluster")

	l.destinationOwns()
	vm := listedVM(t, l.a, migrateVMID)
	if vm.ClusterID != l.dest.cluster || vm.HostID != l.dest.id || vm.Spec == nil || vm.Spec.ClusterID != l.dest.cluster || vm.Spec.HostID != l.dest.id {
		t.Fatalf("both masters agreed but the VM did not move: %+v", vm)
	}
	if vm.Spec.Disks[0].StorageID != "dst-store" || vm.Spec.NICs[0].NetworkID != "dst-net" {
		t.Fatalf("the mirror keeps the source cluster's storage and network: %+v", vm.Spec)
	}
	var cluster, host, raw string
	if err := l.a.c.db.QueryRow("SELECT cluster_id,host_id,command FROM managed_resources WHERE id=? AND kind='vm-create'", migrateVMID).Scan(&cluster, &host, &raw); err != nil {
		t.Fatal(err)
	}
	var cmd protocol.Command
	if err := json.Unmarshal([]byte(raw), &cmd); err != nil || cluster != cmd.VM.ClusterID || host != cmd.VM.HostID || cluster != l.dest.cluster {
		t.Fatalf("columns and command disagree: %s %s %+v (%v)", cluster, host, cmd.VM, err)
	}

	// Repeating the reports changes nothing, and the source master's record keeps showing the
	// source copy on the VM in its new cluster.
	l.destinationOwns()
	l.report(l.outgoing(true))
	vm = listedVM(t, l.a, migrateVMID)
	if vm.ClusterID != l.dest.cluster || vm.CrossSite == nil || !vm.CrossSite.Committed || vm.CrossSite.SourceCopy != "kept" {
		t.Fatalf("the rehomed VM lost the source copy status: %+v", vm)
	}
}

// The source master's progress reaches the VM without the Controller computing anything.
func TestCrossSiteProgressIsShownOnTheVM(t *testing.T) {
	l := newCrossSiteLab(t)
	record := l.outgoing(false)
	record.Bytes, record.TotalBytes, record.BytesPerSecond = 5<<30, 10<<30, 100<<20
	l.report(record)
	vm := listedVM(t, l.a, migrateVMID)
	if vm.CrossSite == nil || vm.CrossSite.Stage != protocol.CrossSiteStageCopying || vm.CrossSite.Bytes != 5<<30 || !vm.CrossSite.Cancellable {
		t.Fatalf("progress was not shown unchanged: %+v", vm.CrossSite)
	}
	l.master.inv.Managed.ClusterVMCrossSite = nil
	l.send(&l.master, nil)
	if vm := listedVM(t, l.a, migrateVMID); vm.CrossSite != nil {
		t.Fatalf("a record Core stopped reporting is still shown: %+v", vm.CrossSite)
	}
}

// Every retained source is independently selectable after A -> B -> C.
func TestCrossSiteMultiHopRoutesSelectedSourceAndRejectsStaleMove(t *testing.T) {
	l := newCrossSiteLab(t)
	l.migrate(t, "site-hop-1", http.StatusAccepted)
	l.report(l.outgoing(true))
	l.destinationOwns()
	second := l.outgoing(true)
	second.OperationID, second.TransferID = "move-hop-2", "transfer-hop-2"
	second.SourceClusterID, second.SourceHostID = l.dest.cluster, l.dest.id
	second.DestinationClusterID, second.DestinationHostID = "cluster-c", "host-c"
	l.dest.inv.Managed.ClusterVMCrossSite = []protocol.ClusterVMCrossSite{second}
	l.send(&l.dest, nil)
	var listed []managedAppliance
	read(t, l.a.call("GET", "/api/v1/vms", nil, nil, http.StatusOK), &listed)
	var found *managedAppliance
	for i := range listed {
		if listed[i].ID == migrateVMID {
			found = &listed[i]
		}
	}
	if found == nil || len(found.CrossSiteMoves) != 2 {
		t.Fatalf("retained sources = %+v", found)
	}
	for i, source := range []struct{ cluster, operation, master string }{{l.master.cluster, l.op, l.master.id}, {l.dest.cluster, second.OperationID, l.dest.id}} {
		body := map[string]string{"request_id": fmt.Sprintf("cleanup-hop-%d", i), "source_cluster_id": source.cluster, "operation_id": source.operation}
		var accepted crossSiteAccepted
		read(t, l.a.call("POST", l.path("remove-source-copy"), body, nil, http.StatusAccepted), &accepted)
		if accepted.Operation.HostID != source.master {
			t.Fatalf("selected source %s routed to %s", source.master, accepted.Operation.HostID)
		}
		var raw string
		if err := l.a.c.db.QueryRow("SELECT command FROM managed_resources WHERE operation_id=?", accepted.Operation.ID).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var command protocol.Command
		if err := json.Unmarshal([]byte(raw), &command); err != nil {
			t.Fatal(err)
		}
		if command.Cluster.CrossSite.OperationID != source.operation {
			t.Fatalf("selected move lost: %+v", command)
		}
	}
	l.a.call("POST", l.path("remove-source-copy"), map[string]string{"request_id": "cleanup-stale", "source_cluster_id": l.dest.cluster, "operation_id": "old-move"}, nil, http.StatusConflict)
	l.a.call("POST", l.path("cancel"), map[string]string{"request_id": "cancel-ambiguous"}, nil, http.StatusBadRequest)
}

// The destination of a move is named only by the source master's record, so cancel and source copy
// removal also need their permission at the destination cluster.
func TestCrossSiteCommandsNeedTheDestinationToo(t *testing.T) {
	l := newCrossSiteLab(t)
	l.report(l.outgoing(false))
	permissions := withRequirements("vm.migrate", "vm.delete")
	source := accessEntry{Scope: accessScope{ClusterID: l.master.cluster}, Permissions: permissions}
	sourceOnly := scopedAccessClient(t, l.a, "source-only", false, source)
	both := scopedAccessClient(t, l.a, "both-clusters", false, source, accessEntry{Scope: accessScope{ClusterID: l.dest.cluster}, Permissions: permissions})
	for _, route := range []string{"cancel", "remove-source-copy"} {
		sourceOnly.call("POST", l.path(route), map[string]string{"request_id": "source-only-" + route, "source_cluster_id": l.master.cluster, "operation_id": "move-1"}, nil, http.StatusForbidden)
	}
	both.call("POST", l.path("cancel"), map[string]string{"request_id": "both-cancel", "source_cluster_id": l.master.cluster, "operation_id": "move-1"}, nil, http.StatusAccepted)
}
