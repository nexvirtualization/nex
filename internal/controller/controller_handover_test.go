// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const (
	handoverMaster  = "6f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c"
	handoverCluster = "0a9b8c7d-6e5f-4a3b-9c2d-1e0f9a8b7c6d"
	handoverMember  = "1f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c"
)

// handoverLab is a fresh Controller that has enrolled only a cluster master. The master reports a
// ready member the Controller has never seen.
type handoverLab struct {
	t          *testing.T
	a          *testClient
	site       string
	masterCert protocol.EnrollResponse
	seq        uint64
}

func newHandoverLab(t *testing.T) *handoverLab {
	t.Helper()
	a := newClient(t)
	l := &handoverLab{t: t, a: a, site: a.site()}
	l.masterCert = a.enrollWith(protocol.EnrollRequest{Token: a.token(l.site, ""), CSRPEM: csr(t), HostID: handoverMaster, ClusterID: handoverCluster, ClusterName: "Core cluster"}, http.StatusOK)
	return l
}

func (l *handoverLab) reportMaster(results ...protocol.Result) protocol.ReportResponse {
	l.seq++
	membership := protocol.ClusterMembership{ClusterID: handoverCluster, MasterHostID: handoverMaster, Generation: 2, Members: []protocol.ClusterMember{
		{HostID: handoverMaster, Hostname: "master", CertificateSHA256: strings.Repeat("a", 64), Generation: 2, Status: "ready"},
		{HostID: handoverMember, Hostname: "member", CertificateSHA256: strings.Repeat("b", 64), Generation: 2, Status: "ready", PeerOrigin: "https://192.0.2.12:9444"},
	}}
	// The master first reported alone and the member joined later through Core, so no
	// automatic import was queued and Connect members is the operator's to press.
	// Automatic import has its own tests.
	if l.seq == 1 {
		alone := protocol.ClusterMembership{ClusterID: handoverCluster, MasterHostID: handoverMaster, Generation: 1, Members: []protocol.ClusterMember{
			{HostID: handoverMaster, Hostname: "master", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
		}}
		l.a.report(certificate(l.t, l.masterCert.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &alone}}})
		l.seq++
	}
	return l.a.report(certificate(l.t, l.masterCert.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership}}, Results: results})
}

func (l *handoverLab) members(t *testing.T) map[string]clusterMemberView {
	t.Helper()
	var view clusterMembersView
	read(t, l.a.call("GET", "/api/v1/clusters/"+handoverCluster+"/members", nil, nil, 200), &view)
	out := map[string]clusterMemberView{}
	for _, m := range view.Members {
		out[m.HostID] = m
	}
	return out
}

// workBesidesImport drops the member import a master's first report of unknown members queues.
func workBesidesImport(commands []protocol.Command) []protocol.Command {
	return slices.DeleteFunc(commands, func(c protocol.Command) bool { return c.Kind == protocol.ControllerHandoverCommandKind })
}

func (l *handoverLab) storedHandover(t *testing.T) (command string) {
	t.Helper()
	l.a.c.db.QueryRow("SELECT command FROM managed_resources WHERE kind=? ORDER BY rowid DESC LIMIT 1", protocol.ControllerHandoverCommandKind).Scan(&command)
	return command
}

func TestControllerHandoverBringsAMemberAcrossWithoutEnrollingItByHand(t *testing.T) {
	l := newHandoverLab(t)
	path := "/api/v1/clusters/" + handoverCluster + "/controller-handover"
	// The master has not reported its membership yet: nothing to hand over.
	l.a.call("POST", path, map[string]string{"request_id": "handover-1"}, nil, http.StatusConflict)
	l.reportMaster()
	if got := l.members(t)[handoverMember].ControllerLink; got != "" {
		t.Fatalf("link before any handover: %q", got)
	}
	// The master knows this offline member, so maintenance goes to the master even
	// before the member enrolls. The placeholder grants no direct host access.
	l.a.call("POST", "/api/v1/clusters/"+handoverCluster+"/members/"+handoverMember+"/maintenance", map[string]any{"request_id": "m-1", "enabled": true}, nil, http.StatusAccepted)
	maintenance := l.reportMaster().Commands
	if len(maintenance) != 1 || maintenance[0].Kind != "cluster-maintenance" || maintenance[0].Cluster.MemberHostID != handoverMember {
		t.Fatalf("maintenance was not sent to the master for the offline member: %+v", maintenance)
	}
	l.reportMaster(protocol.Result{OperationID: maintenance[0].OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()})

	var accepted struct {
		HostIDs   []string           `json:"host_ids"`
		Operation protocol.Operation `json:"operation"`
	}
	rec := l.a.call("POST", path, map[string]string{"request_id": "handover-1"}, nil, http.StatusAccepted)
	read(t, rec, &accepted)
	if len(accepted.HostIDs) != 1 || accepted.HostIDs[0] != handoverMember || accepted.Operation.HostID != handoverMaster || accepted.Operation.Kind != protocol.ControllerHandoverCommandKind {
		t.Fatalf("unexpected acceptance: %+v", accepted)
	}
	// An exact retry is the same operation, and mints nothing more.
	var tokens int
	l.a.c.db.QueryRow("SELECT count(*) FROM tokens WHERE host_id=?", handoverMember).Scan(&tokens)
	var again struct{ Operation protocol.Operation }
	read(t, l.a.call("POST", path, map[string]string{"request_id": "handover-1"}, nil, http.StatusOK), &again)
	var after int
	l.a.c.db.QueryRow("SELECT count(*) FROM tokens WHERE host_id=?", handoverMember).Scan(&after)
	if again.Operation.ID != accepted.Operation.ID || tokens != 1 || after != 1 {
		t.Fatalf("retry was not idempotent: %+v tokens %d -> %d", again, tokens, after)
	}
	if strings.Contains(rec.Body.String(), `"token"`) {
		t.Fatalf("the response leaked a token: %s", rec.Body.String())
	}

	// Only the master receives it, carrying a token bound to the member.
	commands := l.reportMaster().Commands
	if len(commands) != 1 || commands[0].Kind != protocol.ControllerHandoverCommandKind || commands[0].ControllerHandover == nil {
		t.Fatalf("master did not receive the handover: %+v", commands)
	}
	request := commands[0].ControllerHandover
	if request.MasterHostID != handoverMaster || request.ClusterID != handoverCluster || len(request.Members) != 1 || request.Members[0].HostID != handoverMember || request.Members[0].Token == "" || !request.Members[0].ExpiresAt.After(time.Now()) {
		t.Fatalf("unexpected handover: %+v", request)
	}
	token := request.Members[0].Token
	if got := l.members(t)[handoverMember].ControllerLink; got != "converging" {
		t.Fatalf("link while the master hands over: %q", got)
	}

	// Discarding that report response must leave the same command retryable until Core
	// reports a durable outcome, even if the token sweep runs between reports.
	l.a.c.scrubClusterJoinInvitations()
	if !strings.Contains(l.storedHandover(t), token) {
		t.Fatal("an unacknowledged command lost its token")
	}
	if again := l.reportMaster().Commands; len(again) != 1 || again[0].OperationID != commands[0].OperationID || again[0].ControllerHandover.Members[0].Token != token {
		t.Fatalf("a lost response did not redeliver the same handover: %+v", again)
	}

	// The token enrolls that member only: not another host, not into a cluster the master does not report.
	l.a.enrollWith(protocol.EnrollRequest{Token: token, CSRPEM: csr(t), HostID: "2f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c", ClusterID: handoverCluster, ClusterName: "Core cluster"}, http.StatusConflict)
	l.a.enrollWith(protocol.EnrollRequest{Token: token, CSRPEM: csr(t), HostID: handoverMember, ClusterID: "3f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c", ClusterName: "Core cluster"}, http.StatusConflict)
	// A master that could not reach the member reports it for manual reconnection.
	l.reportMaster(protocol.Result{OperationID: accepted.Operation.ID, Status: "needs_attention", Error: controllerHandoverManualPrefix + handoverMember, ObservedAt: time.Now().UTC()})
	if got := l.members(t)[handoverMember].ControllerLink; got != "manual" {
		t.Fatalf("link for a member the master could not hand over: %q", got)
	}
	// The Controller keeps no token at rest once the master has reported an outcome.
	l.a.c.scrubClusterJoinInvitations()
	if strings.Contains(l.storedHandover(t), token) {
		t.Fatal("the stored command still holds the token")
	}

	if again := l.reportMaster().Commands; len(again) != 0 {
		t.Fatalf("an acknowledged handover was redelivered: %+v", again)
	}

	// The member comes across with its own identity and no operator enrollment.
	key := csr(t)
	member := l.a.enrollWith(protocol.EnrollRequest{Token: token, CSRPEM: key, Hostname: "member", HostID: handoverMember, ClusterID: handoverCluster, ClusterName: "Core cluster"}, http.StatusOK)
	if member.HostID != handoverMember || member.ClusterID != handoverCluster || len(l.a.clusters()) != 1 {
		t.Fatalf("member did not keep its identity: %+v", member)
	}
	l.a.enrollWith(protocol.EnrollRequest{Token: token, CSRPEM: csr(t), Hostname: "member", HostID: handoverMember, ClusterID: handoverCluster, ClusterName: "Core cluster"}, http.StatusConflict)
	// After it reports, new cluster operations still go through the master.
	l.a.report(certificate(t, member.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{}}})
	if got := l.members(t)[handoverMember].ControllerLink; got != "connected" {
		t.Fatalf("link after the member reported: %q", got)
	}
	l.a.call("POST", "/api/v1/clusters/"+handoverCluster+"/members/"+handoverMember+"/maintenance", map[string]any{"request_id": "m-2", "enabled": true}, nil, http.StatusAccepted)
	// Members already here are not handed over again.
	l.a.call("POST", path, map[string]string{"request_id": "handover-2"}, nil, http.StatusOK)
}

func TestControllerLinkStates(t *testing.T) {
	named := []string{"a", "b"}
	fresh := &controllerHandoverOperation{Status: "succeeded", CreatedAt: time.Now(), Named: named}
	stale := &controllerHandoverOperation{Status: "succeeded", CreatedAt: time.Now().Add(-2 * controllerHandoverTTL), Named: named}
	manual := &controllerHandoverOperation{Status: "needs_attention", Error: controllerHandoverManualPrefix + "a,b", CreatedAt: time.Now(), Named: named}
	for name, c := range map[string]struct {
		connected bool
		op        *controllerHandoverOperation
		want      string
	}{
		"connected wins":        {true, manual, "connected"},
		"none asked":            {false, nil, ""},
		"none asked, connected": {true, nil, ""},
		"never named":           {true, &controllerHandoverOperation{Status: "failed", CreatedAt: time.Now(), Named: []string{"b"}}, ""},
		"never named, offline":  {false, &controllerHandoverOperation{Status: "failed", CreatedAt: time.Now(), Named: []string{"b"}}, ""},
		"delivered":             {false, fresh, "converging"},
		"token window over":     {false, stale, "manual"},
		"named for manual":      {false, manual, "manual"},
		"other member is named": {false, &controllerHandoverOperation{Status: "needs_attention", Error: controllerHandoverManualPrefix + "ab", CreatedAt: time.Now(), Named: named}, "converging"},
		"master refused":        {false, &controllerHandoverOperation{Status: "failed", CreatedAt: time.Now(), Named: named}, "manual"},
	} {
		host := "a"
		if name == "other member is named" {
			host = "b"
		}
		if got := controllerLink(c.connected, host, c.op); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestControllerHandoverDoesNotReadmitARevokedMember(t *testing.T) {
	l := newHandoverLab(t)
	l.reportMaster()
	path := "/api/v1/clusters/" + handoverCluster + "/controller-handover"
	var accepted struct{ Operation protocol.Operation }
	read(t, l.a.call("POST", path, map[string]string{"request_id": "handover-1"}, nil, http.StatusAccepted), &accepted)
	token := l.reportMaster().Commands[0].ControllerHandover.Members[0].Token
	member := l.a.enrollWith(protocol.EnrollRequest{Token: token, CSRPEM: csr(t), Hostname: "member", HostID: handoverMember, ClusterID: handoverCluster, ClusterName: "Core cluster"}, http.StatusOK)
	l.a.call("POST", "/api/v1/hosts/"+member.HostID+"/revoke", nil, nil, http.StatusOK)
	l.a.call("POST", path, map[string]string{"request_id": "handover-2"}, nil, http.StatusOK)
	if got := l.members(t)[handoverMember].ControllerLink; got != "" {
		t.Fatalf("a revoked member reads %q, want no handover state", got)
	}
	// The master was never named by a handover, whatever its connection.
	if got := l.members(t)[handoverMaster].ControllerLink; got != "" {
		t.Fatalf("a member the handover never named shows %q", got)
	}
	var tokens int
	l.a.c.db.QueryRow("SELECT count(*) FROM tokens WHERE host_id=? AND csr IS NULL", handoverMember).Scan(&tokens)
	if tokens != 0 {
		t.Fatalf("a revoked member was minted %d handover token(s)", tokens)
	}
}

func TestControllerHandoverNewClickInvalidatesEarlierTokens(t *testing.T) {
	l := newHandoverLab(t)
	l.reportMaster()
	path := "/api/v1/clusters/" + handoverCluster + "/controller-handover"
	l.a.call("POST", path, map[string]string{"request_id": "handover-1"}, nil, http.StatusAccepted)
	first := l.reportMaster().Commands[0].ControllerHandover.Members[0].Token
	l.a.call("POST", path, map[string]string{"request_id": "handover-2"}, nil, http.StatusAccepted)
	var live int
	l.a.c.db.QueryRow("SELECT count(*) FROM tokens WHERE host_id=? AND csr IS NULL", handoverMember).Scan(&live)
	l.a.enrollWith(protocol.EnrollRequest{Token: first, CSRPEM: csr(t), Hostname: "member", HostID: handoverMember, ClusterID: handoverCluster, ClusterName: "Core cluster"}, http.StatusUnauthorized)
	if live != 1 {
		t.Fatalf("%d live handover tokens for one member, want 1", live)
	}
}

func TestControllerHandoverUnacknowledgedFailsAfterTokenLifetime(t *testing.T) {
	for _, dispatched := range []bool{false, true} {
		t.Run(map[bool]string{false: "queued", true: "dispatched"}[dispatched], func(t *testing.T) {
			l := newHandoverLab(t)
			l.reportMaster()
			var accepted struct{ Operation protocol.Operation }
			read(t, l.a.call("POST", "/api/v1/clusters/"+handoverCluster+"/controller-handover", map[string]string{"request_id": "handover-1"}, nil, http.StatusAccepted), &accepted)
			if dispatched {
				l.reportMaster() // the response may have been lost
			}
			old := time.Now().Add(-2 * controllerHandoverTTL).UTC().Format(time.RFC3339Nano)
			l.a.c.db.Exec("UPDATE operations SET created_at=? WHERE id=?", old, accepted.Operation.ID)
			l.a.c.scrubClusterJoinInvitations()
			var status string
			l.a.c.db.QueryRow("SELECT status FROM operations WHERE id=?", accepted.Operation.ID).Scan(&status)
			if status != "failed" || !strings.Contains(l.storedHandover(t), `"token":""`) {
				t.Fatalf("unacknowledged handover: status %q, command %s", status, l.storedHandover(t))
			}
		})
	}
}

// Scrubbing a token from its row must not leave the plaintext in stale SQLite pages: the
// database file, or copies of them in the write-ahead log.
func TestControllerHandoverScrubLeavesNoTokenOnDisk(t *testing.T) {
	l := newHandoverLab(t)
	l.reportMaster()
	var accepted struct{ Operation protocol.Operation }
	read(t, l.a.call("POST", "/api/v1/clusters/"+handoverCluster+"/controller-handover", map[string]string{"request_id": "handover-1"}, nil, http.StatusAccepted), &accepted)
	token := l.reportMaster().Commands[0].ControllerHandover.Members[0].Token
	l.reportMaster(protocol.Result{OperationID: accepted.Operation.ID, Status: "needs_attention", Error: controllerHandoverManualPrefix + handoverMember, ObservedAt: time.Now().UTC()})
	l.a.c.scrubClusterJoinInvitations()
	for _, name := range []string{"controller.db", "controller.db-wal"} {
		data, err := os.ReadFile(filepath.Join(l.a.c.cfg.DataDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), token) {
			t.Fatalf("%s still holds the scrubbed token", name)
		}
	}
}

func TestMasterImportAutomaticallyConnectsMembers(t *testing.T) {
	l := newHandoverLab(t)
	membership := protocol.ClusterMembership{ClusterID: handoverCluster, MasterHostID: handoverMaster, Generation: 1, Members: []protocol.ClusterMember{
		{HostID: handoverMaster, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
		{HostID: handoverMember, Hostname: "member", CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"},
	}}
	report := func(seq uint64) protocol.ReportResponse {
		return l.a.report(certificate(t, l.masterCert.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: seq, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership}}})
	}
	first := report(1)
	if len(first.Commands) != 1 || first.Commands[0].ControllerHandover == nil {
		t.Fatalf("master import did not initiate handover: %+v", first.Commands)
	}
	cmd := first.Commands[0]
	if len(cmd.ControllerHandover.Members) != 1 || cmd.ControllerHandover.Members[0].HostID != handoverMember {
		t.Fatalf("wrong import targets: %+v", cmd.ControllerHandover)
	}
	again := report(2)
	if len(again.Commands) != 1 || again.Commands[0].OperationID != cmd.OperationID || again.Commands[0].ControllerHandover.Members[0].Token != cmd.ControllerHandover.Members[0].Token {
		t.Fatal("lost report reply changed the import command or token")
	}
	member := l.a.enrollWith(protocol.EnrollRequest{Token: cmd.ControllerHandover.Members[0].Token, CSRPEM: csr(t), HostID: handoverMember, ClusterID: handoverCluster, ClusterName: "Core cluster"}, http.StatusOK)
	if member.HostID != handoverMember {
		t.Fatalf("member identity changed: %+v", member)
	}
	var count int
	if err := l.a.c.db.QueryRow("SELECT count(*) FROM operations WHERE kind=?", protocol.ControllerHandoverCommandKind).Scan(&count); err != nil || count != 1 {
		t.Fatalf("import operation count=%d: %v", count, err)
	}
}

func TestMasterImportRenewsExpiredOfflineMemberCredentials(t *testing.T) {
	for _, scenario := range []string{"returning", "unacknowledged", "revoked", "stale-membership"} {
		t.Run(scenario, func(t *testing.T) {
			l := newHandoverLab(t)
			membership := protocol.ClusterMembership{ClusterID: handoverCluster, MasterHostID: handoverMaster, Generation: 1, Members: []protocol.ClusterMember{
				{HostID: handoverMaster, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
				{HostID: handoverMember, CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"},
			}}
			report := func(seq uint64, results ...protocol.Result) protocol.ReportResponse {
				return l.a.report(certificate(t, l.masterCert.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: seq, Results: results, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership}}})
			}
			first := report(1).Commands[0]
			if scenario == "unacknowledged" {
				report(2)
			} else {
				report(2, protocol.Result{OperationID: first.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()})
			}
			old := time.Now().Add(-controllerHandoverTTL - time.Minute)
			if _, err := l.a.c.db.Exec("UPDATE operations SET created_at=? WHERE id=?", old.Format(time.RFC3339Nano), first.OperationID); err != nil {
				t.Fatal(err)
			}
			if _, err := l.a.c.db.Exec("UPDATE tokens SET expires=? WHERE host_id=?", old.Unix(), handoverMember); err != nil {
				t.Fatal(err)
			}
			if scenario == "revoked" {
				if _, err := l.a.c.db.Exec("UPDATE hosts SET revoked=1 WHERE id=?", handoverMember); err != nil {
					t.Fatal(err)
				}
			}
			seq := uint64(3)
			if scenario == "unacknowledged" {
				l.a.c.scrubControllerHandoverTokens()
			}
			if scenario == "stale-membership" {
				stale := membership
				membership.Generation++
				membership.Members = append([]protocol.ClusterMember(nil), membership.Members[:1]...)
				membership.Members[0].Generation = membership.Generation
				if err := membership.Valid(); err != nil {
					t.Fatal(err)
				}
				if cmds := report(seq).Commands; len(cmds) != 0 {
					t.Fatal("removed member received renewed credentials")
				}
				membership = stale
				seq++
			}
			renewed := report(seq).Commands
			if scenario == "revoked" || scenario == "stale-membership" {
				if len(renewed) != 0 {
					t.Fatal("ineligible member received new credentials")
				}
				return
			}
			if len(renewed) != 1 || renewed[0].ControllerHandover == nil || renewed[0].OperationID == first.OperationID {
				t.Fatalf("expired offline member was not renewed: %+v", renewed)
			}
			member := renewed[0].ControllerHandover.Members[0]
			if member.Token == first.ControllerHandover.Members[0].Token || !member.ExpiresAt.After(time.Now()) {
				t.Fatal("expired token reused")
			}
			again := report(seq + 1).Commands
			if len(again) != 1 || again[0].OperationID != renewed[0].OperationID || again[0].ControllerHandover.Members[0].Token != member.Token {
				t.Fatal("renewal lost-reply retry changed credentials")
			}
			enrolled := l.a.enrollWith(protocol.EnrollRequest{Token: member.Token, CSRPEM: csr(t), HostID: handoverMember, ClusterID: handoverCluster, ClusterName: "Core cluster"}, http.StatusOK)
			if enrolled.HostID != handoverMember {
				t.Fatal("renewal changed member identity")
			}
			var count int
			if err := l.a.c.db.QueryRow("SELECT count(*) FROM operations WHERE kind=?", protocol.ControllerHandoverCommandKind).Scan(&count); err != nil || count != 2 {
				t.Fatalf("unexpected renewal count %d: %v", count, err)
			}
		})
	}
}

func TestMasterOwnerDefinitionRefreshesOfflineVMAndNewOwner(t *testing.T) {
	l := newHandoverLab(t)
	const nextOwner = "4f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c"
	membership := protocol.ClusterMembership{ClusterID: handoverCluster, MasterHostID: handoverMaster, Generation: 1, Members: []protocol.ClusterMember{
		{HostID: handoverMaster, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
		{HostID: handoverMember, CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"},
		{HostID: nextOwner, CertificateSHA256: strings.Repeat("c", 64), Generation: 1, Status: "ready"},
	}}
	spec := vmSpec(handoverCluster, handoverMember, "Offline guest", "disk", "net", "")
	spec.ID = "3f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c"
	spec.NICs[0].MAC = protocol.NICMAC(spec.ID, 0, spec.NICs[0])
	for seq := uint64(1); seq <= 3; seq++ {
		spec.Revision = int(seq)
		if seq == 2 {
			spec.Name = "Renamed guest"
			spec.Tags = []string{"updated"}
			spec.Description = "new authoritative description"
			spec.Memory.SizeMiB += 256
		}
		if seq == 3 {
			spec.HostID = nextOwner
		}
		managed := &protocol.ManagedState{Membership: &membership, ClusterVMOwnersReported: true, ClusterVMOwners: []protocol.ClusterVMOwnership{{VMID: spec.ID, HostID: spec.HostID, ClusterID: spec.ClusterID, Revision: spec.Revision, Spec: &spec}}}
		response := l.a.report(certificate(t, l.masterCert.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: seq, Inventory: &protocol.Inventory{Managed: managed}})
		if len(workBesidesImport(response.Commands)) != 0 {
			t.Fatal("definition refresh dispatched work")
		}
		var vms []managedAppliance
		read(t, l.a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
		if len(vms) != 1 || vms[0].HostID != spec.HostID || !reflect.DeepEqual(vms[0].Spec, &spec) || vms[0].State != "unknown" {
			t.Fatalf("report %d did not follow authoritative offline definition: %+v", seq, vms)
		}
	}
	var count int
	if err := l.a.c.db.QueryRow("SELECT count(*) FROM hosts WHERE id=?", nextOwner).Scan(&count); err != nil || count != 1 {
		t.Fatalf("new offline owner missing: %d, %v", count, err)
	}
}

func TestMasterOwnerDefinitionPreservesDispatchedCreateUntilSettlement(t *testing.T) {
	l := newManagedLab(t)
	requested := l.spec("autostart guest")
	requested.StartAfterCreate = true
	var created createdVM
	read(t, l.create("owner-autostart", requested, 202), &created)
	commands := l.report().Commands
	if len(commands) != 1 || commands[0].VM == nil || !commands[0].VM.StartAfterCreate || !commands[0].NormalizeNICs {
		t.Fatalf("unexpected create dispatch: %+v", commands)
	}
	original := commands[0]
	applied := *original.VM
	applied.NICs = append([]protocol.VMNIC(nil), applied.NICs...)
	applied.NICs[0].ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	applied.NICs[0].MAC = "52:54:00:aa:bb:cc"
	applied.StartAfterCreate = false
	managed := &protocol.ManagedState{
		Membership: selfMembership(l.host.HostID, l.cluster), ClusterVMOwnersReported: true,
		ClusterVMOwners: []protocol.ClusterVMOwnership{{VMID: applied.ID, HostID: applied.HostID, ClusterID: applied.ClusterID, Revision: applied.Revision, Spec: &applied}},
	}
	report := func(results ...protocol.Result) protocol.ReportResponse {
		t.Helper()
		l.seq++
		return l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: &protocol.Inventory{Managed: managed}, Results: results})
	}
	// The master's definition can arrive before the creating host's durable result.
	// Lost report replies must keep delivering the exact input Core already journalled.
	for range 2 {
		again := report().Commands
		if len(again) != 1 || !reflect.DeepEqual(again[0], original) {
			t.Fatalf("owner report changed an outstanding command: got %+v, want %+v", again, original)
		}
	}
	if response := report(protocol.Result{OperationID: original.OperationID, Status: "succeeded"}); len(response.Commands) != 0 {
		t.Fatalf("settled create dispatched again: %+v", response.Commands)
	}
	vm := listedVM(t, l.a, applied.ID)
	if vm.Status != "succeeded" || !reflect.DeepEqual(vm.Spec, &applied) {
		t.Fatalf("settled create did not adopt Core's normalized definition: %+v", vm)
	}
	var replay createdVM
	read(t, l.create("owner-autostart", requested, 200), &replay)
	if replay.Operation.ID != original.OperationID || replay.Operation.Status != "succeeded" {
		t.Fatalf("settled refresh broke request replay: %+v", replay)
	}
}

func TestMasterOwnerRehomePreservesOutstandingCreate(t *testing.T) {
	for _, status := range []string{"queued", "dispatched", "running", "needs_attention"} {
		for _, complete := range []bool{false, true} {
			t.Run(status+map[bool]string{false: "/legacy-owner", true: "/complete-owner"}[complete], func(t *testing.T) {
				l := newMigrateLab(t)
				if _, err := l.a.c.db.Exec("UPDATE operations SET status=? WHERE id=(SELECT operation_id FROM managed_resources WHERE id=?)", status, migrateVMID); err != nil {
					t.Fatal(err)
				}
				before := listedVM(t, l.a, migrateVMID)
				moved := *before.Spec
				moved.HostID = l.master.id
				owner := protocol.ClusterVMOwnership{VMID: moved.ID, HostID: moved.HostID, ClusterID: moved.ClusterID, Revision: moved.Revision}
				if complete {
					owner.Spec = &moved
				}
				l.send(&l.master, func(r *protocol.ReportRequest) {
					managed := *r.Inventory.Managed
					managed.ClusterVMOwnersReported = true
					managed.ClusterVMOwners = []protocol.ClusterVMOwnership{owner}
					r.Inventory.Managed = &managed
				})
				after := listedVM(t, l.a, migrateVMID)
				if after.HostID != before.HostID || !reflect.DeepEqual(after.Spec, before.Spec) {
					t.Fatalf("%s create was rehomed before settlement: before %+v, after %+v", status, before, after)
				}
			})
		}
	}
}

func TestMasterOwnerDefinitionIgnoresFailedCreateNameHistory(t *testing.T) {
	for _, recovery := range []string{"successful retry", "offline owner", "historical same identity"} {
		t.Run(recovery, func(t *testing.T) {
			l := newManagedLab(t)
			requested := l.spec("retry guest")
			var failed createdVM
			read(t, l.create("owner-failed", requested, 202), &failed)
			if commands := l.report().Commands; len(commands) != 1 {
				t.Fatalf("failed create dispatch: %+v", commands)
			}
			l.report(protocol.Result{OperationID: failed.Operation.ID, Status: "failed", Error: "insufficient storage"})
			membership := selfMembership(l.host.HostID, l.cluster)
			applied := l.spec(requested.Name)
			if recovery == "successful retry" {
				var retried createdVM
				read(t, l.create("owner-retry", requested, 202), &retried)
				commands := l.report().Commands
				if len(commands) != 1 || commands[0].OperationID != retried.Operation.ID {
					t.Fatalf("same-name retry dispatch: %+v", commands)
				}
				applied = *commands[0].VM
				l.report(protocol.Result{OperationID: retried.Operation.ID, Status: "succeeded"})
			} else {
				const offline = "2f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c"
				applied.ID = "3f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c"
				applied.HostID = offline
				membership.Members = append(membership.Members, protocol.ClusterMember{HostID: offline, Hostname: "offline-core", CertificateSHA256: labCertificateHash, Generation: 1, Status: "ready"})
				if recovery == "historical same identity" {
					applied.ID = failed.VMID
					if _, err := l.a.c.db.Exec("UPDATE managed_resources SET id=? WHERE operation_id=?", failed.VMID, failed.Operation.ID); err != nil {
						t.Fatal(err)
					}
				}
			}
			applied.NICs[0].ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
			applied.NICs[0].MAC = "52:54:00:aa:bb:cc"
			applied.Revision = 1
			applied.Description = "Authoritative definition after failed creation"
			managed := &protocol.ManagedState{Membership: membership, ClusterVMOwnersReported: true, ClusterVMOwners: []protocol.ClusterVMOwnership{{VMID: applied.ID, HostID: applied.HostID, ClusterID: applied.ClusterID, Revision: applied.Revision, Spec: &applied}}}
			for range 2 {
				l.seq++
				response := l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: &protocol.Inventory{Managed: managed}})
				if work := workBesidesImport(response.Commands); len(work) != 0 {
					t.Fatalf("adoption dispatched work: %+v", work)
				}
			}
			var vms []managedAppliance
			read(t, l.a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
			if len(vms) != 1 || vms[0].HostID != applied.HostID || vms[0].Status != "succeeded" || !reflect.DeepEqual(vms[0].Spec, &applied) {
				t.Fatalf("failed create history blocked Core definition: %+v", vms)
			}
			var replay createdVM
			read(t, l.create("owner-failed", requested, 200), &replay)
			if replay.VMID != failed.VMID || replay.Operation.ID != failed.Operation.ID || replay.Operation.Status != "failed" || replay.Operation.Error != "insufficient storage" {
				t.Fatalf("adoption changed failed request history: %+v", replay)
			}
		})
	}
}

func TestMasterOwnerDefinitionRecoversOfflineVM(t *testing.T) {
	for _, handover := range []bool{false, true} {
		t.Run(map[bool]string{false: "regular enrollment", true: "automatic handover"}[handover], func(t *testing.T) {
			a := newClient(t)
			site := a.site()
			master := a.enroll(a.token(site, ""), csr(t))
			cluster := a.clusterOf(master.HostID)
			const member = "2f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c"
			membership := protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 1, Members: []protocol.ClusterMember{
				{HostID: master.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
				{HostID: member, Hostname: "offline-core", CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"},
			}}
			spec := vmSpec(cluster, member, "Offline guest", "unreported-storage", "unreported-network", "unreported-iso")
			spec.ID = "3f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c"
			spec.NICs[0].MAC = protocol.NICMAC(spec.ID, 0, spec.NICs[0])
			spec.Description, spec.Tags, spec.Revision = "Master's durable definition", []string{"database"}, 4
			var owner protocol.ClusterVMOwnership
			raw, _ := json.Marshal(map[string]any{"vm_id": spec.ID, "host_id": member, "cluster_id": cluster, "revision": spec.Revision, "spec": spec})
			if err := json.Unmarshal(raw, &owner); err != nil {
				t.Fatal(err)
			}
			managed := &protocol.ManagedState{Membership: &membership, ClusterVMOwnersReported: true, ClusterVMOwners: []protocol.ClusterVMOwnership{owner}}
			for seq := uint64(1); seq <= 2; seq++ {
				a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: seq, Inventory: &protocol.Inventory{Managed: managed}})
			}
			var vms []managedAppliance
			read(t, a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
			if len(vms) != 1 || vms[0].HostID != member || vms[0].State != "unknown" || !reflect.DeepEqual(vms[0].Spec, &spec) {
				t.Fatalf("offline authoritative definition not recovered: %+v", vms)
			}
			// The placeholder grants no credential or runtime observation. Ordinary enrollment
			// adopts that exact identity rather than creating a second host or VM.
			var credentials int
			if err := a.c.db.QueryRow("SELECT count(*) FROM certificates WHERE host_id=?", member).Scan(&credentials); err != nil || credentials != 0 {
				t.Fatalf("placeholder credentials = %d, %v", credentials, err)
			}
			token := a.token(site, "")
			if handover {
				var command string
				if err := a.c.db.QueryRow("SELECT command FROM managed_resources WHERE kind=?", protocol.ControllerHandoverCommandKind).Scan(&command); err != nil {
					t.Fatal(err)
				}
				var cmd protocol.Command
				if err := json.Unmarshal([]byte(command), &cmd); err != nil || cmd.ControllerHandover == nil || len(cmd.ControllerHandover.Members) != 1 {
					t.Fatalf("handover command: %s, %v", command, err)
				}
				token = cmd.ControllerHandover.Members[0].Token
			}
			enrolled := a.enrollWith(protocol.EnrollRequest{Token: token, CSRPEM: csr(t), Hostname: "offline-core", HostID: member, ClusterID: cluster}, 200)
			if enrolled.HostID != member {
				t.Fatalf("changed owner identity: %+v", enrolled)
			}
			a.report(certificate(t, enrolled.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership, VMs: []protocol.VMCreateSpec{spec}}}})
			var hosts int
			if err := a.c.db.QueryRow("SELECT count(*) FROM hosts WHERE id=?", member).Scan(&hosts); err != nil || hosts != 1 {
				t.Fatalf("member enrollment duplicated host: %d, %v", hosts, err)
			}
			read(t, a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
			if len(vms) != 1 || vms[0].HostID != member {
				t.Fatalf("enrollment duplicated VM: %+v", vms)
			}
		})
	}
}

func TestMasterOwnerDefinitionRefusesUntrustedRecovery(t *testing.T) {
	for _, test := range []string{"not-reported", "member-reporter", "foreign-cluster", "foreign-owner", "missing-member", "ejected-member", "mismatched-id", "mismatched-host", "mismatched-revision", "invalid-spec", "deleted", "legacy-no-spec"} {
		t.Run(test, func(t *testing.T) {
			l := newHandoverLab(t)
			membership := protocol.ClusterMembership{ClusterID: handoverCluster, MasterHostID: handoverMaster, Generation: 1, Members: []protocol.ClusterMember{
				{HostID: handoverMaster, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
				{HostID: handoverMember, CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"},
			}}
			spec := vmSpec(handoverCluster, handoverMember, "Offline guest", "missing-disk", "missing-net", "")
			spec.ID = "3f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c"
			owner := protocol.ClusterVMOwnership{VMID: spec.ID, HostID: spec.HostID, ClusterID: spec.ClusterID, Spec: &spec}
			managed := &protocol.ManagedState{Membership: &membership, ClusterVMOwnersReported: true}
			switch test {
			case "not-reported":
				managed.ClusterVMOwnersReported = false
			case "member-reporter":
				membership.MasterHostID = handoverMember
			case "foreign-cluster":
				owner.ClusterID = "another-cluster"
			case "foreign-owner":
				other := l.a.enroll(l.a.token(l.site, ""), csr(t))
				membership.Members[1].HostID = other.HostID
				owner.HostID, spec.HostID = other.HostID, other.HostID
			case "missing-member":
				membership.Members = membership.Members[:1]
			case "ejected-member":
				membership.Members[1].Status = "ejected"
			case "mismatched-id":
				spec.ID = "another-vm"
			case "mismatched-host":
				spec.HostID = handoverMaster
			case "mismatched-revision":
				spec.Revision = 1
			case "invalid-spec":
				spec.Memory.SizeMiB = -1
			case "deleted":
				owner.Deleted = true
			case "legacy-no-spec":
				owner.Spec = nil
			}
			managed.ClusterVMOwners = []protocol.ClusterVMOwnership{owner}
			l.a.report(certificate(t, l.masterCert.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Managed: managed}})
			var count int
			if err := l.a.c.db.QueryRow("SELECT count(*) FROM managed_resources WHERE kind='vm-create'").Scan(&count); err != nil || count != 0 {
				t.Fatalf("untrusted VM adopted: %d, %v", count, err)
			}
			// A valid master membership projects ready hosts independently of VM recovery.
			wantHosts := 1
			switch test {
			case "member-reporter", "foreign-owner", "missing-member", "ejected-member":
				wantHosts = 0
			}
			if err := l.a.c.db.QueryRow("SELECT count(*) FROM hosts WHERE id=?", handoverMember).Scan(&count); err != nil || count != wantHosts {
				t.Fatalf("membership host count: %d, want %d, %v", count, wantHosts, err)
			}
		})
	}
}

func TestCorePlaceholderEnrollmentRequiresFreshMasterEvidence(t *testing.T) {
	for _, bound := range []bool{false, true} {
		for _, reason := range []string{"no-master-report", "stale-master", "revoked-placeholder", "credentialed-host", "foreign-site", "wrong-cluster", "wrong-bound-host"} {
			// A new replacement token intentionally authorizes a revoked host.
			if bound && reason == "revoked-placeholder" {
				continue
			}
			t.Run(map[bool]string{false: "regular", true: "bound"}[bound]+"/"+reason, func(t *testing.T) {
				l := newHandoverLab(t)
				if _, err := l.a.c.db.Exec("INSERT INTO hosts(id,cluster_id,hostname) VALUES(?,?,?)", handoverMember, handoverCluster, "offline-core"); err != nil {
					t.Fatal(err)
				}
				if reason != "no-master-report" {
					l.reportMaster()
				}
				site := l.site
				cluster, host := handoverCluster, handoverMember
				switch reason {
				case "stale-master":
					l.a.c.mu.Lock()
					l.a.c.membershipSeen[handoverMaster] = time.Now().Add(-time.Hour)
					l.a.c.mu.Unlock()
				case "revoked-placeholder":
					if _, err := l.a.c.db.Exec("UPDATE hosts SET revoked=1 WHERE id=?", handoverMember); err != nil {
						t.Fatal(err)
					}
				case "credentialed-host":
					// A previous credential, even expired, makes this a real enrolled identity.
					if _, err := l.a.c.db.Exec("INSERT INTO certificates VALUES(?,?,?,?,?)", "old-member-cert", handoverMember, "old-csr", "old-certificate", 1); err != nil {
						t.Fatal(err)
					}
				case "foreign-site":
					site = l.a.site()
				case "wrong-cluster":
					cluster = "3f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c"
				case "wrong-bound-host":
					host = "4f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c"
				}
				token := l.a.token(site, "")
				if bound {
					token = random()
					if _, err := l.a.c.db.Exec("INSERT INTO tokens(hash,site_id,host_id,expires) VALUES(?,?,?,?)", digest(token), site, handoverMember, time.Now().Add(time.Hour).Unix()); err != nil {
						t.Fatal(err)
					}
				}
				l.a.enrollWith(protocol.EnrollRequest{Token: token, CSRPEM: csr(t), HostID: host, ClusterID: cluster, Hostname: "offline-core"}, 409)
				var count int
				if err := l.a.c.db.QueryRow("SELECT count(*) FROM certificates WHERE host_id=? AND serial!='old-member-cert'", handoverMember).Scan(&count); err != nil || count != 0 {
					t.Fatalf("refusal minted credentials: %d, %v", count, err)
				}
			})
		}
	}
}

func TestRevokedCorePlaceholderCannotUseEarlierHandoverToken(t *testing.T) {
	l := newHandoverLab(t)
	l.reportMaster()
	l.a.call("POST", "/api/v1/clusters/"+handoverCluster+"/controller-handover", map[string]string{"request_id": "handover-before-revoke"}, nil, 202)
	var raw string
	if err := l.a.c.db.QueryRow("SELECT command FROM managed_resources WHERE kind=?", protocol.ControllerHandoverCommandKind).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var cmd protocol.Command
	if err := json.Unmarshal([]byte(raw), &cmd); err != nil || cmd.ControllerHandover == nil || len(cmd.ControllerHandover.Members) != 1 {
		t.Fatalf("automatic handover missing: %s, %v", raw, err)
	}
	l.a.call("POST", "/api/v1/hosts/"+handoverMember+"/revoke", nil, nil, 200)
	l.a.enrollWith(protocol.EnrollRequest{Token: cmd.ControllerHandover.Members[0].Token, CSRPEM: csr(t), Hostname: "offline-core", HostID: handoverMember, ClusterID: handoverCluster}, 401)
}
