// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const migrateVMID = "6c0f5a2e-3b1d-4f6a-9e2c-1d4b7a9c0e11"

// newMigrateLab is a joined two-host cluster whose master supports moving VMs, with one VM the
// Controller mirrors on the member.
func newMigrateLab(t *testing.T) *joinLab {
	t.Helper()
	l := newDrainLab(t)
	if _, err := l.a.c.db.Exec("UPDATE hosts SET cluster_id=? WHERE id=?", l.master.cluster, l.member.id); err != nil {
		t.Fatal(err)
	}
	l.send(&l.master, nil)
	spec := vmSpec(l.master.cluster, l.member.id, "web", "nfs-1", "lan", "")
	spec.ID = migrateVMID
	tx, err := l.a.c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	cmd := protocol.Command{OperationID: random(), Kind: "vm-create", VM: &spec}
	if _, err = l.a.c.saveResourceStatus(tx, "root", "", "seed-web", l.master.cluster, l.member.id, spec.Name, spec.ID, "succeeded", cmd, spec); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	// The member reports the VM, so the mirror outlives the master's owner reports.
	l.member.inv.VMs = append(l.member.inv.VMs, protocol.VM{ID: spec.ID, Name: spec.Name, State: "shut off"})
	l.member.inv.Checks = []protocol.Check{{Name: "libvirt", Status: "healthy", ObservedAt: time.Now().UTC()}}
	l.send(&l.member, nil)
	return l
}

func migratePath(vm string) string { return "/api/v1/vms/" + vm + "/migrate" }

// TestMigrateRequestIsRelayedToTheMaster covers the route boundary and the relay: only an
// administrator with the session's CSRF token may ask, the request is validated, and one durable
// cluster-migrate command goes to the master, never to the VM's own host.
func TestMigrateRequestIsRelayedToTheMaster(t *testing.T) {
	l := newMigrateLab(t)
	body := map[string]string{"request_id": "move-1", "target_host_id": l.master.id}
	(&testClient{t: t, c: l.a.c}).call("POST", migratePath(migrateVMID), body, nil, http.StatusUnauthorized)
	(&testClient{t: t, c: l.a.c, cookie: l.a.cookie, csrf: "not-the-token"}).call("POST", migratePath(migrateVMID), body, nil, http.StatusForbidden)
	l.a.call("POST", migratePath(migrateVMID), map[string]string{"request_id": "move-1"}, nil, http.StatusBadRequest)
	l.a.call("POST", migratePath(migrateVMID), map[string]string{"target_host_id": l.master.id}, nil, http.StatusBadRequest)
	l.a.call("POST", migratePath("0f3f7a86-1d0e-4e3c-a1a4-7c5d3f1e2b91"), body, nil, http.StatusNotFound)
	l.a.call("POST", migratePath(migrateVMID), map[string]string{"request_id": "move-1", "target_host_id": "no-such-host"}, nil, http.StatusNotFound)

	var accepted struct {
		VMID         string             `json:"vm_id"`
		TargetHostID string             `json:"target_host_id"`
		Operation    protocol.Operation `json:"operation"`
	}
	read(t, l.a.call("POST", migratePath(migrateVMID), body, nil, http.StatusAccepted), &accepted)
	if accepted.VMID != migrateVMID || accepted.TargetHostID != l.master.id || accepted.Operation.Kind != "cluster-migrate" || accepted.Operation.HostID != l.master.id || accepted.Operation.Status != "queued" {
		t.Fatalf("unexpected acceptance: %+v", accepted)
	}
	var replay struct {
		Operation protocol.Operation `json:"operation"`
	}
	read(t, l.a.call("POST", migratePath(migrateVMID), body, nil, http.StatusOK), &replay)
	if replay.Operation.ID != accepted.Operation.ID {
		t.Fatalf("exact retry did not replay: %+v", replay)
	}
	l.a.call("POST", migratePath(migrateVMID), map[string]string{"request_id": "move-1", "target_host_id": "no-such-host"}, nil, http.StatusConflict)

	if commands := l.send(&l.member, nil).Commands; len(commands) != 0 {
		t.Fatalf("the VM's host was sent the move: %+v", commands)
	}
	commands := l.send(&l.master, nil).Commands
	if len(commands) != 1 || commands[0].Kind != "cluster-migrate" || commands[0].Cluster == nil || commands[0].OperationID != accepted.Operation.ID {
		t.Fatalf("master did not receive the move: %+v", commands)
	}
	cmd := commands[0].Cluster
	if cmd.Action != "migrate" || cmd.Migrate == nil || cmd.Migrate.VMID != migrateVMID || cmd.Migrate.TargetHostID != l.master.id || cmd.Membership.MasterHostID != l.master.id || cmd.Membership.Members != nil {
		t.Fatalf("unexpected command: %+v", cmd)
	}
	if err := cmd.Valid(); err != nil {
		t.Fatalf("delivered command is invalid: %v", err)
	}

	// The master's refusal is the operation's outcome, shown on the VM it was asked for.
	refusal := "target host " + l.master.id + " is in maintenance mode"
	l.send(&l.master, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: accepted.Operation.ID, Status: "failed", Error: refusal}}
	})
	if vm := listedVM(t, l.a, migrateVMID); vm.Migration == nil || vm.Migration.Status != "failed" || vm.Migration.Error != refusal || vm.HostID != l.member.id {
		t.Fatalf("refusal not shown on the VM: %+v", vm)
	}
}

func TestMigrateReplaySurvivesVMDeletionAndRehome(t *testing.T) {
	for _, change := range []string{"deleted", "rehomed"} {
		t.Run(change, func(t *testing.T) {
			l := newMigrateLab(t)
			body := map[string]string{"request_id": "move-1", "target_host_id": l.master.id}
			var accepted, replay struct {
				VMID         string             `json:"vm_id"`
				TargetHostID string             `json:"target_host_id"`
				Operation    protocol.Operation `json:"operation"`
			}
			read(t, l.a.call("POST", migratePath(migrateVMID), body, nil, http.StatusAccepted), &accepted)
			l.send(&l.master, nil)
			l.send(&l.master, func(r *protocol.ReportRequest) {
				r.Results = []protocol.Result{{OperationID: accepted.Operation.ID, Status: "succeeded"}}
			})
			if change == "deleted" {
				l.member.inv.Managed.DeletedVMs = []protocol.VMTombstone{{ID: migrateVMID, ClusterID: l.master.cluster, HostID: l.member.id, Tombstone: true}}
				l.send(&l.member, nil)
				var vms []managedAppliance
				read(t, l.a.call("GET", "/api/v1/vms", nil, nil, http.StatusOK), &vms)
				for _, vm := range vms {
					if vm.ID == migrateVMID {
						t.Fatal("Core's deletion did not remove the VM")
					}
				}
			} else {
				l.master.inv.Managed.ClusterVMOwners = []protocol.ClusterVMOwnership{{ClusterID: l.master.cluster, VMID: migrateVMID, HostID: l.master.id, Revision: 1}}
				l.master.inv.Managed.ClusterVMOwnersReported = true
				l.send(&l.master, nil)
				if vm := listedVM(t, l.a, migrateVMID); vm.HostID != l.master.id {
					t.Fatalf("Core's owner report did not rehome the VM: %+v", vm)
				}
			}
			// Replay needs neither a current VM nor a fresh placement/master projection.
			l.forget(&l.master)
			(&testClient{t: t, c: l.a.c}).call("POST", migratePath(migrateVMID), body, nil, http.StatusUnauthorized)
			(&testClient{t: t, c: l.a.c, cookie: l.a.cookie, csrf: "not-the-token"}).call("POST", migratePath(migrateVMID), body, nil, http.StatusForbidden)
			read(t, l.a.call("POST", migratePath(migrateVMID), body, nil, http.StatusOK), &replay)
			if replay.VMID != migrateVMID || replay.TargetHostID != l.master.id || replay.Operation.ID != accepted.Operation.ID || replay.Operation.Status != "succeeded" {
				t.Fatalf("retry lost its original operation: %+v", replay)
			}
			for _, path := range []string{migratePath(migrateVMID), migratePath("missing-vm")} {
				w := l.a.call("POST", path, map[string]string{"request_id": "move-1", "target_host_id": l.member.id}, nil, http.StatusConflict)
				if !strings.Contains(w.Body.String(), "request_id already used for a different request") {
					t.Fatal(w.Body.String())
				}
			}
			var audits []protocol.Audit
			read(t, l.a.call("GET", "/api/v1/audit", nil, nil, http.StatusOK), &audits)
			count := 0
			for _, entry := range audits {
				if entry.Action == "cluster-migrate" && entry.ResourceID == migrateVMID {
					count++
				}
			}
			if count != 1 {
				t.Fatalf("retry changed migration audit count: %d", count)
			}
			if commands := l.send(&l.master, nil).Commands; len(commands) != 0 {
				t.Fatalf("retry queued another command: %+v", commands)
			}
		})
	}
}

func TestMigrateMoveBackDoesNotTrustStaleControllerPlacement(t *testing.T) {
	l := newMigrateLab(t)
	var outward, back struct {
		Operation protocol.Operation `json:"operation"`
	}
	read(t, l.a.call("POST", migratePath(migrateVMID), map[string]string{"request_id": "move-out", "target_host_id": l.master.id}, nil, http.StatusAccepted), &outward)
	l.send(&l.master, nil)
	// Core completed the move, but its updated ownership inventory has not arrived yet.
	l.send(&l.master, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: outward.Operation.ID, Status: "succeeded"}}
	})
	if vm := listedVM(t, l.a, migrateVMID); vm.HostID != l.member.id {
		t.Fatalf("fixture did not retain the stale owner: %+v", vm)
	}
	read(t, l.a.call("POST", migratePath(migrateVMID), map[string]string{"request_id": "move-back", "target_host_id": l.member.id}, nil, http.StatusAccepted), &back)
	if back.Operation.ID == outward.Operation.ID || back.Operation.HostID != l.master.id {
		t.Fatalf("move-back did not get its own master operation: %+v", back)
	}
	if commands := l.send(&l.member, nil).Commands; len(commands) != 0 {
		t.Fatalf("move-back was sent to the mirrored owner: %+v", commands)
	}
	commands := l.send(&l.master, nil).Commands
	if len(commands) != 1 || commands[0].OperationID != back.Operation.ID || commands[0].Cluster == nil || commands[0].Cluster.Migrate == nil || commands[0].Cluster.Migrate.VMID != migrateVMID || commands[0].Cluster.Migrate.TargetHostID != l.member.id {
		t.Fatalf("Core did not receive the move-back for authoritative validation: %+v", commands)
	}
}

func TestMigrateRefusesControllerAppliancesBeforeQueuing(t *testing.T) {
	for _, id := range []string{"controller-vm", migrateVMID} {
		t.Run(id, func(t *testing.T) {
			l := newMigrateLab(t)
			// Protect both appliance-only rows and appliances with a managed-resource mirror.
			if _, err := l.a.c.db.Exec("INSERT INTO appliances VALUES(?,?,?,?,?)", id, l.master.cluster, l.member.id, "controller", "adopt-controller"); err != nil {
				t.Fatal(err)
			}
			w := l.a.call("POST", migratePath(id), map[string]string{"request_id": "move-controller", "target_host_id": l.master.id}, nil, http.StatusConflict)
			if !strings.Contains(w.Body.String(), "Controller appliance") {
				t.Fatal(w.Body.String())
			}
			if commands := l.send(&l.master, nil).Commands; len(commands) != 0 {
				t.Fatalf("protected appliance move was queued: %+v", commands)
			}
			var audits []protocol.Audit
			read(t, l.a.call("GET", "/api/v1/audit", nil, nil, http.StatusOK), &audits)
			for _, entry := range audits {
				if entry.Action == "cluster-migrate" {
					t.Fatalf("refused appliance move was audited as accepted: %+v", entry)
				}
			}
		})
	}
}

func TestMigrateRequiresASuccessfullyCreatedManagedVM(t *testing.T) {
	for status, want := range map[string]int{"queued": 409, "failed": 404, "needs_attention": 409} {
		t.Run(status, func(t *testing.T) {
			l := newMigrateLab(t)
			if _, err := l.a.c.db.Exec("UPDATE operations SET status=? WHERE id=(SELECT operation_id FROM managed_resources WHERE id=?)", status, migrateVMID); err != nil {
				t.Fatal(err)
			}
			l.a.call("POST", migratePath(migrateVMID), map[string]string{"request_id": "move-1", "target_host_id": l.master.id}, nil, want)
			if commands := l.send(&l.master, nil).Commands; len(commands) != 0 {
				t.Fatalf("unsuccessful VM creation allowed a move: %+v", commands)
			}
		})
	}
}

// A live move answers in progress first and reports its outcome later on the same operation; the
// later terminal result settles it.
func TestMigrateLiveOutcomeSettlesTheInProgressOperation(t *testing.T) {
	for _, outcome := range []protocol.Result{{Status: "failed", Error: "virsh failed: cannot migrate domain"}, {Status: "succeeded"}} {
		l := newMigrateLab(t)
		var accepted struct {
			Operation protocol.Operation `json:"operation"`
		}
		read(t, l.a.call("POST", migratePath(migrateVMID), map[string]string{"request_id": "move-1", "target_host_id": l.master.id}, nil, http.StatusAccepted), &accepted)
		l.send(&l.master, nil)
		for _, res := range []protocol.Result{{Status: "needs_attention", Error: "the live migration of VM " + migrateVMID + " is in progress; Core reports its outcome when it settles"}, outcome} {
			res.OperationID = accepted.Operation.ID
			l.send(&l.master, func(r *protocol.ReportRequest) { r.Results = []protocol.Result{res} })
		}
		if vm := listedVM(t, l.a, migrateVMID); vm.Migration == nil || vm.Migration.Status != outcome.Status || vm.Migration.Error != outcome.Error {
			t.Fatalf("%s outcome did not settle the in-progress move: %+v", outcome.Status, vm.Migration)
		}
	}
}

// A move in progress is a running operation: Core's current step replaces the last one, an
// unchanged report is acknowledged without a write, and only a status change is audited.
func TestMigrateRunningResultsShowTheMoveInProgress(t *testing.T) {
	for _, outcome := range []protocol.Result{{Status: "succeeded"}, {Status: "failed", Error: "libvirt refused the target CPU"}} {
		l := newMigrateLab(t)
		var accepted struct {
			Operation protocol.Operation `json:"operation"`
		}
		read(t, l.a.call("POST", migratePath(migrateVMID), map[string]string{"request_id": "move-1", "target_host_id": l.master.id}, nil, http.StatusAccepted), &accepted)
		l.send(&l.master, nil)
		id := accepted.Operation.ID
		report := func(res protocol.Result) {
			t.Helper()
			res.OperationID = id
			if ack := l.send(&l.master, func(r *protocol.ReportRequest) { r.Results = []protocol.Result{res} }).AcknowledgedResults; len(ack) != 1 || ack[0] != id {
				t.Fatalf("%s result not acknowledged: %v", res.Status, ack)
			}
		}
		row := func() (status, message, updated string) {
			t.Helper()
			if err := l.a.c.db.QueryRow("SELECT status,error,updated_at FROM operations WHERE id=?", id).Scan(&status, &message, &updated); err != nil {
				t.Fatal(err)
			}
			return
		}
		audited := func(action string) (n int) {
			t.Helper()
			if err := l.a.c.db.QueryRow("SELECT count(*) FROM audit WHERE action=? AND resource_id=?", action, id).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return
		}
		waiting := "waiting for every required cluster member to acknowledge the move record"
		report(protocol.Result{Status: "running", Error: waiting})
		if status, message, _ := row(); status != "running" || message != waiting {
			t.Fatalf("dispatched move = %s %q", status, message)
		}
		copying := "copying the VM's memory to the target host"
		report(protocol.Result{Status: "running", Error: copying})
		status, message, updated := row()
		if status != "running" || message != copying {
			t.Fatalf("running move did not take the next step: %s %q", status, message)
		}
		report(protocol.Result{Status: "running", Error: copying})
		if _, _, again := row(); again != updated {
			t.Fatalf("unchanged running result was rewritten: %s -> %s", updated, again)
		}
		if n := audited("operation.running"); n != 1 {
			t.Fatalf("operation.running audited %d times", n)
		}
		var ops []protocol.Operation
		read(t, l.a.call("GET", "/api/v1/operations", nil, nil, http.StatusOK), &ops)
		if i := slices.IndexFunc(ops, func(op protocol.Operation) bool { return op.ID == id }); i < 0 || ops[i].Status != "running" || ops[i].Error != copying {
			t.Fatalf("operations list does not show the running move: %+v", ops)
		}
		if vm := listedVM(t, l.a, migrateVMID); vm.Migration == nil || vm.Migration.Status != "running" {
			t.Fatalf("VM does not show the running move: %+v", vm.Migration)
		}

		// Core can stop for the operator and later resume the move by itself.
		report(protocol.Result{Status: "needs_attention", Error: "the target host stopped answering during the move"})
		if status, _, _ := row(); status != "needs_attention" {
			t.Fatalf("running move did not need attention: %s", status)
		}
		report(protocol.Result{Status: "running", Error: copying})
		if status, message, _ := row(); status != "running" || message != copying {
			t.Fatalf("resumed move = %s %q", status, message)
		}
		if n := audited("operation.running"); n != 2 {
			t.Fatalf("operation.running audited %d times after resume", n)
		}

		report(outcome)
		if status, message, _ := row(); status != outcome.Status || message != outcome.Error {
			t.Fatalf("running move did not settle %s: %s %q", outcome.Status, status, message)
		}
		report(protocol.Result{Status: "running", Error: copying})
		if status, message, _ := row(); status != outcome.Status || message != outcome.Error {
			t.Fatalf("settled move changed: %s %q", status, message)
		}
	}
}

// Only a VM move resumes from needs_attention: another kind keeps its attention status.
func TestRunningResultDoesNotReopenAnotherKindNeedingAttention(t *testing.T) {
	l := newMigrateLab(t)
	var id string
	if err := l.a.c.db.QueryRow("SELECT operation_id FROM managed_resources WHERE id=?", migrateVMID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := l.a.c.db.Exec("UPDATE operations SET status='needs_attention',error='interrupted' WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	ack := l.send(&l.member, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: id, Status: "running", Error: "resumed"}}
	}).AcknowledgedResults
	var status, message string
	if err := l.a.c.db.QueryRow("SELECT status,error FROM operations WHERE id=?", id).Scan(&status, &message); err != nil {
		t.Fatal(err)
	}
	if len(ack) != 1 || status != "needs_attention" || message != "interrupted" {
		t.Fatalf("vm-create attention reopened: ack=%v %s %q", ack, status, message)
	}
}

// The operator's powered-off confirmation is a boolean relayed to the master unchanged, and part
// of the request: the same request_id without it is another payload.
func TestMigrateRelaysThePoweredOffConfirmation(t *testing.T) {
	l := newMigrateLab(t)
	l.a.call("POST", migratePath(migrateVMID), map[string]any{"request_id": "move-1", "target_host_id": l.master.id, "source_powered_off": "yes"}, nil, http.StatusBadRequest)
	body := map[string]any{"request_id": "move-1", "target_host_id": l.master.id, "source_powered_off": true}
	var accepted struct {
		Operation protocol.Operation `json:"operation"`
	}
	read(t, l.a.call("POST", migratePath(migrateVMID), body, nil, http.StatusAccepted), &accepted)
	read(t, l.a.call("POST", migratePath(migrateVMID), body, nil, http.StatusOK), &accepted)
	if w := l.a.call("POST", migratePath(migrateVMID), map[string]any{"request_id": "move-1", "target_host_id": l.master.id}, nil, http.StatusConflict); !strings.Contains(w.Body.String(), "request_id already used for a different request") {
		t.Fatal(w.Body.String())
	}
	commands := l.send(&l.master, nil).Commands
	if len(commands) != 1 || commands[0].OperationID != accepted.Operation.ID || commands[0].Cluster.Migrate == nil || !commands[0].Cluster.Migrate.SourcePoweredOff {
		t.Fatalf("master did not receive the confirmation: %+v", commands)
	}
	if err := commands[0].Cluster.Valid(); err != nil {
		t.Fatalf("delivered command is invalid: %v", err)
	}
}

func TestMigrateRelaysOnlyValidExplicitConfirmations(t *testing.T) {
	l := newMigrateLab(t)
	path := migratePath(migrateVMID)
	body := map[string]any{"request_id": "confirm-1", "target_host_id": l.master.id}
	attestation := map[string]any{"operation_id": "move-1", "host_ids": []string{l.member.id}}
	body["confirm_powered_off"] = attestation
	forbidden := scopedAccessClient(t, l.a, "reader", false, accessEntry{Scope: accessScope{ClusterID: l.master.cluster}, Permissions: withRequirements("inventory.read")})
	forbidden.call("POST", path, body, nil, http.StatusForbidden)
	for _, invalid := range []any{
		nil, true, map[string]any{},
		map[string]any{"operation_id": "move-1", "host_ids": []string{}},
		map[string]any{"operation_id": "move-1", "host_ids": []string{"a", "a"}},
		map[string]any{"operation_id": "move-1", "host_ids": []string{"a", "b", "c"}},
		map[string]any{"operation_id": strings.Repeat("a", 201), "host_ids": []string{"a"}},
		map[string]any{"operation_id": "move-1", "host_ids": []string{strings.Repeat("a", 129)}},
		map[string]any{"operation_id": "move-1", "host_ids": []string{"a"}, "extra": true},
	} {
		body["confirm_powered_off"] = invalid
		l.a.call("POST", path, body, nil, http.StatusBadRequest)
	}
	body["confirm_powered_off"], body["source_powered_off"] = attestation, true
	l.a.call("POST", path, body, nil, http.StatusBadRequest)
	delete(body, "source_powered_off")
	var accepted, replay struct {
		VMID         string             `json:"vm_id"`
		TargetHostID string             `json:"target_host_id"`
		Operation    protocol.Operation `json:"operation"`
	}
	read(t, l.a.call("POST", path, body, nil, http.StatusAccepted), &accepted)
	if accepted.VMID != migrateVMID || accepted.TargetHostID != l.master.id {
		t.Fatalf("confirmation did not return the migration response: %+v", accepted)
	}
	attestation["operation_id"] = "move-2"
	l.a.call("POST", path, body, nil, http.StatusConflict)
	attestation["operation_id"], attestation["host_ids"] = "move-1", []string{"other-host"}
	l.a.call("POST", path, body, nil, http.StatusConflict)
	attestation["host_ids"] = []string{l.member.id}
	read(t, l.a.call("POST", path, body, nil, http.StatusOK), &replay)
	if replay.Operation.ID != accepted.Operation.ID || replay.VMID != accepted.VMID || replay.TargetHostID != accepted.TargetHostID {
		t.Fatalf("replay returned a different operation: %+v", replay)
	}
	commands := l.send(&l.master, nil).Commands
	want := protocol.ClusterVMMigrateAttestation{OperationID: "move-1", HostIDs: []string{l.member.id}}
	if len(commands) != 1 || commands[0].OperationID != accepted.Operation.ID || commands[0].Cluster.Action != protocol.ClusterVMMigrateConfirmAction || commands[0].Cluster.Valid() != nil || !reflect.DeepEqual(commands[0].Cluster.Migrate.ConfirmPoweredOff, want) {
		t.Fatalf("master did not receive the exact confirmation: %+v", commands)
	}
}

func TestExplicitMigrateConfirmationKeepsActualMoveStatus(t *testing.T) {
	l := newMigrateLab(t)
	l.send(&l.master, nil)
	path := migratePath(migrateVMID)
	var move, confirm struct {
		Operation protocol.Operation `json:"operation"`
	}
	read(t, l.a.call("POST", path, map[string]any{"request_id": "move-1", "target_host_id": l.master.id}, nil, http.StatusAccepted), &move)
	read(t, l.a.call("POST", path, map[string]any{
		"request_id": "confirm-1", "target_host_id": l.master.id,
		"confirm_powered_off": protocol.ClusterVMMigrateAttestation{OperationID: move.Operation.ID, HostIDs: []string{l.member.id}},
	}, nil, http.StatusAccepted), &confirm)
	l.send(&l.master, nil)
	l.send(&l.master, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{
			{OperationID: move.Operation.ID, Status: "needs_attention"},
			{OperationID: confirm.Operation.ID, Status: "failed", Error: "the host answered"},
		}
	})
	if vm := listedVM(t, l.a, migrateVMID); vm.Migration == nil || vm.Migration.ID != move.Operation.ID || vm.Migration.Status != "needs_attention" {
		t.Fatalf("the confirmation replaced the actual VM move: %+v", vm.Migration)
	}
	var ops []protocol.Operation
	read(t, l.a.call("GET", "/api/v1/operations", nil, nil, http.StatusOK), &ops)
	if idx := slices.IndexFunc(ops, func(op protocol.Operation) bool { return op.ID == confirm.Operation.ID }); idx < 0 || ops[idx].Status != "failed" || ops[idx].Error != "the host answered" {
		t.Fatalf("refusal not available from the confirmation operation: %+v", ops)
	}
}

// A master that is not reporting is refused before anything is queued.
func TestMigrateNeedsAFreshMaster(t *testing.T) {
	l := newMigrateLab(t)
	l.forget(&l.master)
	l.a.call("POST", migratePath(migrateVMID), map[string]string{"request_id": "move-1", "target_host_id": l.master.id}, nil, http.StatusConflict)
	var ops []protocol.Operation
	read(t, l.a.call("GET", "/api/v1/operations", nil, nil, http.StatusOK), &ops)
	for _, op := range ops {
		if op.Kind == "cluster-migrate" {
			t.Fatalf("a refused request was queued: %+v", op)
		}
	}
}

// TestMirrorFollowsTheMasterReportedOwner: a move changes the owner in the master's
// cluster/vms.json, and the Controller's mirror, the master's progress record and every later
// command follow that report. A member's own report never rehomes a VM.
func TestMirrorFollowsTheMasterReportedOwner(t *testing.T) {
	l := newMigrateLab(t)
	owners := func(host string) []protocol.ClusterVMOwnership {
		return []protocol.ClusterVMOwnership{{ClusterID: l.master.cluster, VMID: migrateVMID, HostID: host, Revision: 1}}
	}
	l.member.inv.Managed.ClusterVMOwners, l.member.inv.Managed.ClusterVMOwnersReported = owners(l.master.id), true
	l.send(&l.member, nil)
	if vm := listedVM(t, l.a, migrateVMID); vm.HostID != l.member.id {
		t.Fatalf("a member's report rehomed the VM: %+v", vm)
	}

	pending := protocol.ClusterVMMigration{VMID: migrateVMID, OperationID: "op-1", SourceHostID: l.member.id, TargetHostID: l.master.id, Live: true, Stage: "migrating"}
	l.master.inv.Managed.ClusterVMMigrations = []protocol.ClusterVMMigration{pending}
	l.master.inv.Managed.ClusterVMOwners, l.master.inv.Managed.ClusterVMOwnersReported = owners(l.member.id), true
	l.send(&l.master, nil)
	if vm := listedVM(t, l.a, migrateVMID); vm.HostID != l.member.id || vm.PendingMigration == nil || !reflect.DeepEqual(*vm.PendingMigration, pending) {
		t.Fatalf("progress not shown while the master still records the source: %+v", vm)
	}

	// Core, not the Controller's needs_attention status, authorizes choosing another target.
	pending.Live, pending.Stage, pending.Retargetable = false, "target-defined", true
	l.master.inv.Managed.ClusterVMMigrations = []protocol.ClusterVMMigration{pending}
	l.send(&l.master, nil)
	if vm := listedVM(t, l.a, migrateVMID); vm.HostID != l.member.id || vm.PendingMigration == nil || !reflect.DeepEqual(*vm.PendingMigration, pending) {
		t.Fatalf("Core retarget permission did not reach the VM API unchanged: %+v", vm)
	}

	// Cutover: the master records the target and clears its progress record.
	l.master.inv.Managed.ClusterVMMigrations = nil
	l.master.inv.Managed.ClusterVMOwners = owners(l.master.id)
	l.send(&l.master, nil)
	vm := listedVM(t, l.a, migrateVMID)
	if vm.HostID != l.master.id || vm.Spec == nil || vm.Spec.HostID != l.master.id || vm.PendingMigration != nil {
		t.Fatalf("mirror did not follow the master: %+v", vm)
	}
	host, _, _, _, err := l.a.c.vmPlacement(migrateVMID)
	if err != nil || host != l.master.id {
		t.Fatalf("commands still address the old host: %q %v", host, err)
	}
	// An owner the Controller does not know in the cluster leaves the mirror alone.
	l.master.inv.Managed.ClusterVMOwners = owners("unknown-host")
	l.send(&l.master, nil)
	if vm := listedVM(t, l.a, migrateVMID); vm.HostID != l.master.id {
		t.Fatalf("mirror moved to an unknown host: %+v", vm)
	}
}

// A former master that returns claiming to be master with a stale cluster/vms.json never rehomes
// a VM: only the master this Controller records does.
func TestStaleMasterClaimDoesNotRehome(t *testing.T) {
	l := newMigrateLab(t)
	claim := *l.master.inv.Managed.Membership
	claim.MasterHostID = l.member.id
	if err := claim.Valid(); err != nil {
		t.Fatal(err)
	}
	l.member.inv.Managed.Membership = &claim
	l.member.inv.Managed.ClusterVMOwners = []protocol.ClusterVMOwnership{{ClusterID: l.master.cluster, VMID: migrateVMID, HostID: l.master.id, Revision: 1}}
	l.member.inv.Managed.ClusterVMOwnersReported = true
	l.send(&l.member, nil)
	if vm := listedVM(t, l.a, migrateVMID); vm.HostID != l.member.id {
		t.Fatalf("a host the Controller does not record as master rehomed the VM: %+v", vm)
	}
}

func listedVM(t *testing.T, a *testClient, id string) managedAppliance {
	t.Helper()
	var vms []managedAppliance
	read(t, a.call("GET", "/api/v1/vms", nil, nil, http.StatusOK), &vms)
	for _, vm := range vms {
		if vm.ID == id {
			return vm
		}
	}
	t.Fatalf("VM %s not listed", id)
	return managedAppliance{}
}

// A powered-off confirmation for a failed move whose target was since ejected reaches the master,
// which matches that target against the move it names; a new move to the ejected host is still
// refused, and the confirmation still needs vm.migrate.
func TestMigrateConfirmationReachesTheMasterAfterItsTargetWasEjected(t *testing.T) {
	l := newMigrateLab(t)
	membership := l.joinedMembership(false, time.Time{})
	membership.Generation = 3
	for i := range membership.Members {
		membership.Members[i].Generation = 3
		if membership.Members[i].HostID == l.member.id {
			membership.Members[i].Status = "ejected"
		}
	}
	l.master.inv.Managed.Membership = membership
	l.send(&l.master, nil)
	const vmID = "0b6f3c1e-5a2d-4e7f-8c9b-2d1e4f6a8b30"
	spec := vmSpec(l.master.cluster, l.master.id, "db", "nfs-1", "lan", "")
	spec.ID = vmID
	tx, err := l.a.c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Command{OperationID: random(), Kind: "vm-create", VM: &spec}
	if _, err = l.a.c.saveResourceStatus(tx, "root", "", "seed-db", l.master.cluster, l.master.id, spec.Name, spec.ID, "succeeded", cmd, spec); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	path := migratePath(vmID)
	l.a.call("POST", path, map[string]any{"request_id": "move-2", "target_host_id": l.member.id}, nil, http.StatusNotFound)
	body := map[string]any{"request_id": "confirm-1", "target_host_id": l.member.id,
		"confirm_powered_off": protocol.ClusterVMMigrateAttestation{OperationID: "move-1", HostIDs: []string{l.master.id}}}
	lacking := scopedAccessClient(t, l.a, "lacking", false, accessEntry{Scope: accessScope{Global: true}, Permissions: withRequirements("vm.edit")})
	lacking.call("POST", path, body, nil, http.StatusForbidden)
	clusterLacking := scopedAccessClient(t, l.a, "cluster-lacking", false, accessEntry{Scope: accessScope{ClusterID: l.master.cluster}, Permissions: withRequirements("vm.edit")})
	clusterLacking.call("POST", path, body, nil, http.StatusForbidden)

	// An account scoped only to another cluster must get 404 (not disclose the VM).
	otherSite, otherCluster := "site-other", "cluster-other"
	if _, err := l.a.c.db.Exec("INSERT INTO sites(id,name) VALUES(?,?)", otherSite, "Other"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.a.c.db.Exec("INSERT INTO clusters(id,site_id,name,master_host_id) VALUES(?,?,?,?)", otherCluster, otherSite, "Other", "other-host"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.a.c.db.Exec("INSERT INTO hosts(id,cluster_id,hostname) VALUES(?,?,?)", "other-host", otherCluster, "other-host"); err != nil {
		t.Fatal(err)
	}
	outside := scopedAccessClient(t, l.a, "outside", false, accessEntry{Scope: accessScope{ClusterID: otherCluster}, Permissions: withRequirements("vm.migrate")})
	outside.call("POST", path, body, nil, http.StatusNotFound)

	// A cluster-scoped vm.migrate grant on the VM's cluster can submit confirm_powered_off for
	// the ejected target, but still gets 404 for a new move to the ejected target or bogus
	// confirm_powered_off naming an out-of-scope host.
	clusterAllowed := scopedAccessClient(t, l.a, "cluster-allowed", false, accessEntry{Scope: accessScope{ClusterID: l.master.cluster}, Permissions: withRequirements("vm.migrate")})
	clusterAllowed.call("POST", path, map[string]any{"request_id": "move-new-ejected", "target_host_id": l.member.id}, nil, http.StatusNotFound)
	for _, bogus := range []any{nil, map[string]any{}, map[string]any{"operation_id": "move-1", "host_ids": []string{}}} {
		clusterAllowed.call("POST", path, map[string]any{"request_id": "probe-other", "target_host_id": "other-host", "confirm_powered_off": bogus}, nil, http.StatusNotFound)
	}
	clusterAllowed.call("POST", path, body, nil, http.StatusAccepted)
	commands := l.send(&l.master, nil).Commands
	if len(commands) != 1 || commands[0].Cluster.Action != protocol.ClusterVMMigrateConfirmAction || commands[0].Cluster.Migrate.TargetHostID != l.member.id {
		t.Fatalf("the master did not receive the cluster-scoped confirmation: %+v", commands)
	}
	l.send(&l.master, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: commands[0].OperationID, Status: "succeeded"}}
	})

	// Global vm.migrate also continues to work.
	body["request_id"] = "confirm-2"
	allowed := scopedAccessClient(t, l.a, "allowed", false, accessEntry{Scope: accessScope{Global: true}, Permissions: withRequirements("vm.migrate")})
	allowed.call("POST", path, body, nil, http.StatusAccepted)
	commands = l.send(&l.master, nil).Commands
	if len(commands) != 1 || commands[0].Cluster.Action != protocol.ClusterVMMigrateConfirmAction || commands[0].Cluster.Migrate.TargetHostID != l.member.id {
		t.Fatalf("the master did not receive the confirmation: %+v", commands)
	}
}
