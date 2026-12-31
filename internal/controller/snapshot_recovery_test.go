// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func settlePath(vm string) string { return "/api/v1/vms/" + vm + "/snapshot-recovery/settle" }

// newSettleLab is the migrate lab with a master that also accepts snapshot settlements.
func newSettleLab(t *testing.T) *joinLab {
	t.Helper()
	l := newMigrateLab(t)
	l.send(&l.master, nil)
	return l
}

func settleAudits(t *testing.T, l *joinLab) int {
	t.Helper()
	var audits []protocol.Audit
	read(t, l.a.call("GET", "/api/v1/audit", nil, nil, http.StatusOK), &audits)
	count := 0
	for _, entry := range audits {
		if entry.Action == "cluster-snapshot-settle" && entry.ResourceID == migrateVMID {
			count++
		}
	}
	return count
}

func settleOperations(t *testing.T, l *joinLab) int {
	t.Helper()
	var ops []protocol.Operation
	read(t, l.a.call("GET", "/api/v1/operations", nil, nil, http.StatusOK), &ops)
	count := 0
	for _, op := range ops {
		if op.Kind == "cluster-snapshot-settle" {
			count++
		}
	}
	return count
}

// The route is administrator-only with CSRF and same-origin, decodes strictly and validates
// the request before anything is queued.
func TestSnapshotSettleRouteBoundaryAndValidation(t *testing.T) {
	l := newSettleLab(t)
	body := map[string]string{"request_id": "settle-1", "outcome": protocol.SnapshotSettlePivoted}
	(&testClient{t: t, c: l.a.c}).call("POST", settlePath(migrateVMID), body, nil, http.StatusUnauthorized)
	(&testClient{t: t, c: l.a.c, cookie: l.a.cookie, csrf: "not-the-token"}).call("POST", settlePath(migrateVMID), body, nil, http.StatusForbidden)
	(&testClient{t: t, c: l.a.c, cookie: l.a.cookie}).call("POST", settlePath(migrateVMID), body, nil, http.StatusForbidden)

	r := httptest.NewRequest("POST", "https://nex.test"+settlePath(migrateVMID), strings.NewReader(`{"request_id":"settle-1","outcome":"pivoted"}`))
	r.AddCookie(l.a.cookie)
	r.Header.Set("X-CSRF-Token", l.a.csrf)
	r.Header.Set("Origin", "https://evil.test")
	w := httptest.NewRecorder()
	l.a.c.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin settlement: %d", w.Code)
	}

	l.a.call("POST", settlePath(migrateVMID), `{"request_id":"settle-1","outcome":"pivoted","extra":true}`, nil, http.StatusBadRequest)
	l.a.call("POST", settlePath(migrateVMID), map[string]string{"request_id": "settle-1", "outcome": "unsure"}, nil, http.StatusBadRequest)
	l.a.call("POST", settlePath(migrateVMID), map[string]string{"request_id": "settle-1"}, nil, http.StatusBadRequest)
	l.a.call("POST", settlePath(migrateVMID), map[string]string{"outcome": protocol.SnapshotSettlePivoted}, nil, http.StatusBadRequest)
	l.a.call("POST", settlePath("0f3f7a86-1d0e-4e3c-a1a4-7c5d3f1e2b91"), body, nil, http.StatusNotFound)

	if commands := l.send(&l.master, nil).Commands; len(commands) != 0 {
		t.Fatalf("a refused request was queued: %+v", commands)
	}
	if n := settleOperations(t, l); n != 0 {
		t.Fatalf("refused requests left %d operations", n)
	}
}

// One durable command goes to the master, never to the VM's own host; an exact retry replays
// it, and the same request_id with anything else is a changed payload.
func TestSnapshotSettleIsRelayedToTheMasterAndReplays(t *testing.T) {
	l := newSettleLab(t)
	body := map[string]string{"request_id": "settle-1", "outcome": protocol.SnapshotSettleNotPivoted}
	var accepted, replay struct {
		VMID      string             `json:"vm_id"`
		Outcome   string             `json:"outcome"`
		Operation protocol.Operation `json:"operation"`
	}
	read(t, l.a.call("POST", settlePath(migrateVMID), body, nil, http.StatusAccepted), &accepted)
	if accepted.VMID != migrateVMID || accepted.Outcome != protocol.SnapshotSettleNotPivoted || accepted.Operation.Kind != "cluster-snapshot-settle" || accepted.Operation.HostID != l.master.id || accepted.Operation.Status != "queued" {
		t.Fatalf("unexpected acceptance: %+v", accepted)
	}
	read(t, l.a.call("POST", settlePath(migrateVMID), body, nil, http.StatusOK), &replay)
	if replay.Operation.ID != accepted.Operation.ID || replay.VMID != migrateVMID || replay.Outcome != protocol.SnapshotSettleNotPivoted {
		t.Fatalf("exact retry did not replay: %+v", replay)
	}
	for _, other := range []struct{ path, outcome string }{
		{settlePath(migrateVMID), protocol.SnapshotSettlePivoted},
		{settlePath("missing-vm"), protocol.SnapshotSettleNotPivoted},
	} {
		w := l.a.call("POST", other.path, map[string]string{"request_id": "settle-1", "outcome": other.outcome}, nil, http.StatusConflict)
		if !strings.Contains(w.Body.String(), "request_id already used for a different request") {
			t.Fatal(w.Body.String())
		}
	}

	if commands := l.send(&l.member, nil).Commands; len(commands) != 0 {
		t.Fatalf("the VM's host was sent the settlement: %+v", commands)
	}
	commands := l.send(&l.master, nil).Commands
	if len(commands) != 1 || commands[0].Kind != "cluster-snapshot-settle" || commands[0].Cluster == nil || commands[0].OperationID != accepted.Operation.ID {
		t.Fatalf("master did not receive the settlement: %+v", commands)
	}
	cmd := commands[0].Cluster
	if cmd.RequestID != "settle-1" || cmd.Action != "snapshot-settle" || cmd.SnapshotSettle == nil || cmd.SnapshotSettle.VMID != migrateVMID || cmd.SnapshotSettle.Outcome != protocol.SnapshotSettleNotPivoted || cmd.Membership.MasterHostID != l.master.id || cmd.Membership.Members != nil {
		t.Fatalf("unexpected command: %+v", cmd)
	}
	if err := cmd.Valid(); err != nil {
		t.Fatalf("delivered command is invalid: %v", err)
	}
	// A dispatched command is delivered again until its result arrives; it is never a second one.
	for _, again := range l.send(&l.master, nil).Commands {
		if again.OperationID != accepted.Operation.ID {
			t.Fatalf("retry queued another command: %+v", again)
		}
	}
	if n := settleAudits(t, l); n != 1 {
		t.Fatalf("settlement audit count: %d", n)
	}
	if n := settleOperations(t, l); n != 1 {
		t.Fatalf("settlement operation count: %d", n)
	}
	// A settlement is not a move: the VM shows no move request for it.
	if vm := listedVM(t, l.a, migrateVMID); vm.Migration != nil {
		t.Fatalf("a settlement was shown as a move: %+v", vm.Migration)
	}
}

// The Controller refuses an appliance, and a master that is silent, before queuing.
func TestSnapshotSettleRefusesBeforeQueuing(t *testing.T) {
	body := map[string]string{"request_id": "settle-1", "outcome": protocol.SnapshotSettlePivoted}

	t.Run("appliance", func(t *testing.T) {
		l := newSettleLab(t)
		if _, err := l.a.c.db.Exec("INSERT INTO appliances VALUES(?,?,?,?,?)", migrateVMID, l.master.cluster, l.member.id, "controller", "adopt-controller"); err != nil {
			t.Fatal(err)
		}
		l.a.call("POST", settlePath(migrateVMID), body, nil, http.StatusConflict)
		if commands := l.send(&l.master, nil).Commands; len(commands) != 0 {
			t.Fatalf("appliance settlement was queued: %+v", commands)
		}
		if n := settleAudits(t, l); n != 0 {
			t.Fatalf("refused request was audited: %d", n)
		}
	})

	t.Run("stale master", func(t *testing.T) {
		l := newSettleLab(t)
		l.forget(&l.master)
		l.a.call("POST", settlePath(migrateVMID), body, nil, http.StatusConflict)
		if settleOperations(t, l) != 0 {
			t.Fatal("a refused request was queued")
		}
	})

	t.Run("unsuccessful create", func(t *testing.T) {
		l := newSettleLab(t)
		if _, err := l.a.c.db.Exec("UPDATE operations SET status='failed' WHERE id=(SELECT operation_id FROM managed_resources WHERE id=?)", migrateVMID); err != nil {
			t.Fatal(err)
		}
		l.a.call("POST", settlePath(migrateVMID), body, nil, http.StatusNotFound)
		if commands := l.send(&l.master, nil).Commands; len(commands) != 0 {
			t.Fatalf("unsuccessful VM creation allowed a settlement: %+v", commands)
		}
	})
}

// The master's settlement state on a pending move reaches the VM API verbatim.
func TestSnapshotSettlementReachesThePendingMigrationUnchanged(t *testing.T) {
	l := newSettleLab(t)
	pending := protocol.ClusterVMMigration{VMID: migrateVMID, OperationID: "op-1", SourceHostID: l.member.id, TargetHostID: l.master.id, Stage: "target-defined", Retargetable: true, SnapshotSettlement: "needed"}
	for _, state := range []string{"needed", protocol.SnapshotSettlePivoted, protocol.SnapshotSettleNotPivoted} {
		pending.SnapshotSettlement = state
		l.master.inv.Managed.ClusterVMMigrations = []protocol.ClusterVMMigration{pending}
		l.send(&l.master, nil)
		if vm := listedVM(t, l.a, migrateVMID); vm.PendingMigration == nil || !reflect.DeepEqual(*vm.PendingMigration, pending) || vm.PendingMigration.SnapshotSettlement != state {
			t.Fatalf("settlement state %q did not reach the VM API unchanged: %+v", state, vm.PendingMigration)
		}
	}
}
