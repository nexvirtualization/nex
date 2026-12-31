// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"github.com/nexvirtualization/nex/internal/protocol"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDeleteVMGatesDispatchAndMirrorRemoval(t *testing.T) {
	l := newManagedLab(t)
	spec := l.spec("guest-delete")
	var created createdVM
	read(t, l.create("create-del", spec, 202), &created)
	id := created.VMID
	commands := l.report().Commands
	applied := *commands[0].VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})

	body := map[string]any{"request_id": "del-1", "delete_disks": false}
	l.a.call("DELETE", "/api/v1/vms/missing", body, nil, 404)
	l.a.c.db.Exec("INSERT INTO appliances VALUES(?,?,?,?,?)", id, l.cluster, l.host.HostID, "controller", "adopt-del")
	if w := l.a.call("DELETE", "/api/v1/vms/"+id, body, nil, 409); !strings.Contains(w.Body.String(), "Controller appliance") {
		t.Fatal(w.Body.String())
	}
	l.a.c.db.Exec("DELETE FROM appliances WHERE id=?", id)

	other := newManagedLab(t)

	// A VM whose creation has not finished says so instead of being missing.
	unfinished := other.spec("unfinished")
	var created3 createdVM
	read(t, other.create("create-3", unfinished, 202), &created3)
	other.report()
	if w := other.a.call("DELETE", "/api/v1/vms/"+created3.VMID, map[string]any{"request_id": "del-unfinished"}, nil, 409); !strings.Contains(w.Body.String(), "This VM is still being created.") {
		t.Fatal(w.Body.String())
	}

	var first map[string]any
	read(t, l.a.call("DELETE", "/api/v1/vms/"+id, body, nil, 202), &first)
	op := first["operation"].(map[string]any)
	if first["vm_id"] != id || first["delete_disks"] != false || op["kind"] != "vm-delete" || op["status"] != "queued" {
		t.Fatalf("delete response %v", first)
	}
	var replay map[string]any
	read(t, l.a.call("DELETE", "/api/v1/vms/"+id, body, nil, 200), &replay)
	if replay["operation"].(map[string]any)["id"] != op["id"] {
		t.Fatal("replay created a second operation")
	}
	if w := l.a.call("DELETE", "/api/v1/vms/"+id, map[string]any{"request_id": "del-2", "delete_disks": true}, nil, 409); !strings.Contains(w.Body.String(), "still pending") {
		t.Fatal(w.Body.String())
	}
	commands = l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}).Commands
	if len(commands) != 1 || commands[0].Kind != "vm-delete" || commands[0].Delete == nil || commands[0].Delete.VMID != id || commands[0].Delete.DeleteDisks {
		t.Fatalf("dispatched %+v", commands)
	}
	tomb := protocol.VMTombstone{ID: id, ClusterID: l.cluster, HostID: l.host.HostID, Tombstone: true}
	l.reportState("shut off", &protocol.ManagedState{DeletedVMs: []protocol.VMTombstone{tomb}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})
	var vms []managedAppliance
	read(t, l.a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
	for _, vm := range vms {
		if vm.ID == id {
			t.Fatalf("deleted VM still listed: %+v", vm)
		}
	}
}

// The operator's snapshot confirmation goes to Core, which checks it against its own list: the
// master's reported list may still hold a snapshot Core has just deleted.
func TestDeleteVMRelaysSnapshotConfirmationToCore(t *testing.T) {
	l := newManagedLab(t)
	var created createdVM
	read(t, l.create("create-snap", l.spec("guest-snap"), 202), &created)
	id := created.VMID
	commands := l.report().Commands
	applied := *commands[0].VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})

	// A count outside 0..32 is a bad request.
	if w := l.a.call("DELETE", "/api/v1/vms/"+id, map[string]any{"request_id": "del-range", "snapshot_count": 33}, nil, 400); !strings.Contains(w.Body.String(), "snapshot_count") {
		t.Fatal(w.Body.String())
	}
	l.a.call("DELETE", "/api/v1/vms/"+id, map[string]any{"request_id": "del-neg", "snapshot_count": -1}, nil, 400)

	membership := &protocol.ClusterMembership{ClusterID: l.cluster, MasterHostID: l.host.HostID, Generation: 1, Members: []protocol.ClusterMember{
		{HostID: l.host.HostID, Hostname: l.host.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
	}}
	stale := []protocol.ClusterVMSnapshot{{ID: "point-1", VMID: id, Name: "point-1", CreatedAt: time.Now().UTC(), SpecRevision: 1, SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64), Capture: protocol.SnapshotCaptureCrash}}
	report := func() protocol.ReportResponse {
		return l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}, Membership: membership, ClusterVMSnapshots: stale, ClusterVMSnapshotsReported: true})
	}
	report()
	body := map[string]any{"request_id": "del-ok", "delete_disks": true, "snapshot_count": 0}
	var first, replay map[string]any
	read(t, l.a.call("DELETE", "/api/v1/vms/"+id, body, nil, 202), &first)
	read(t, l.a.call("DELETE", "/api/v1/vms/"+id, body, nil, 200), &replay)
	if replay["operation"].(map[string]any)["id"] != first["operation"].(map[string]any)["id"] {
		t.Fatal("replay with a snapshot count created a second operation")
	}
	commands = report().Commands
	if len(commands) != 1 || commands[0].Kind != "vm-delete" || commands[0].Delete == nil || commands[0].Delete.SnapshotCount != 0 || !commands[0].Delete.DeleteDisks {
		t.Fatalf("dispatched %+v", commands)
	}
}

func TestFailedVMCreateDoesNotLeaveControllerProjection(t *testing.T) {
	l := newManagedLab(t)
	var created createdVM
	read(t, l.create("failed-create", l.spec("no-space"), 202), &created)
	commands := l.report().Commands
	if len(commands) != 1 || commands[0].OperationID != created.Operation.ID {
		t.Fatalf("create dispatch %+v", commands)
	}

	// Core rejects before libvirt creates anything. The failed task remains, but the
	// Controller must not represent its request as a cluster VM.
	l.report(protocol.Result{OperationID: created.Operation.ID, Status: "failed", Error: "insufficient storage"})
	var replayKey string
	if err := l.a.c.db.QueryRow("SELECT id FROM managed_resources WHERE operation_id=?", created.Operation.ID).Scan(&replayKey); err != nil || replayKey != failedVMCreateRecordID(created.Operation.ID) {
		t.Fatalf("failed replay record still occupies the VM ID: key=%q err=%v", replayKey, err)
	}
	var vms []managedAppliance
	read(t, l.a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
	if len(vms) != 0 {
		t.Fatalf("failed create left VM projection: %+v", vms)
	}
	var operations []protocol.Operation
	read(t, l.a.call("GET", "/api/v1/operations", nil, nil, 200), &operations)
	var failed *protocol.Operation
	for i := range operations {
		if operations[i].ID == created.Operation.ID {
			failed = &operations[i]
		}
	}
	if failed == nil || failed.Status != "failed" || failed.Error != "insufficient storage" {
		t.Fatalf("failed create task was not retained: %+v", operations)
	}
	var replay createdVM
	read(t, l.create("failed-create", l.spec("no-space"), 200), &replay)
	if replay.VMID != created.VMID || replay.Operation.ID != created.Operation.ID || replay.Operation.Status != "failed" {
		t.Fatalf("failed create did not replay its original task: %+v", replay)
	}
	l.create("retry-create", l.spec("no-space"), 202)
}

func TestHistoricalFailedVMCreateStaysHiddenAndReplayable(t *testing.T) {
	l := newManagedLab(t)
	var created createdVM
	read(t, l.create("historic-failure", l.spec("historic-ghost"), 202), &created)
	if commands := l.report().Commands; len(commands) != 1 {
		t.Fatalf("create dispatch %+v", commands)
	}
	report := func(checks []protocol.Check) {
		l.seq++
		inv := &protocol.Inventory{
			Hostname: "core", CPUCount: 8, CPUModels: []string{"Skylake-Server"}, MemoryBytes: 16 << 30,
			Managed: hostDefaults(l.host.HostID),
			Checks:  checks,
		}
		l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: inv})
	}
	// Seed a prior healthy check while the creation is still dispatched, then simulate a
	// Controller version that recorded Core's terminal failure but retained its payload.
	now := time.Now().UTC()
	report([]protocol.Check{{Name: "managed-vms", Status: "healthy", ObservedAt: now}})
	if _, err := l.a.c.db.Exec("UPDATE operations SET status='failed',error='insufficient storage' WHERE id=?", created.Operation.ID); err != nil {
		t.Fatal(err)
	}
	// Merged, missing and stale checks cannot alter a failed request record. It stays out
	// of the VM projection and adoption conflict set, but the original request replays.
	report([]protocol.Check{{Name: "libvirt", Status: "healthy", ObservedAt: now.Add(time.Millisecond)}})
	var vms []managedAppliance
	read(t, l.a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
	if len(vms) != 0 {
		t.Fatalf("failed create reappeared after omitted check: %+v", vms)
	}
	report([]protocol.Check{{Name: "managed-vms", Status: "healthy", ObservedAt: now.Add(-l.a.c.cfg.StaleAfter - time.Second)}})
	read(t, l.a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
	if len(vms) != 0 {
		t.Fatalf("failed create reappeared after stale check: %+v", vms)
	}
	// A later Core definition can even reuse the original identity. Adoption relocates the
	// historical replay row before storing the Core-owned definition.
	adopted := l.spec("historic-ghost")
	adopted.ID = created.VMID
	defaults := hostDefaults(l.host.HostID)
	defaults.VMs = []protocol.VMCreateSpec{adopted}
	l.seq++
	l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: &protocol.Inventory{
		Hostname: "core", CPUCount: 8, CPUModels: []string{"Skylake-Server"}, MemoryBytes: 16 << 30, Managed: defaults,
		Checks: []protocol.Check{{Name: "libvirt", Status: "healthy", ObservedAt: time.Now().UTC()}},
	}})
	read(t, l.a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
	if len(vms) != 1 || vms[0].ID != adopted.ID || vms[0].Status != "succeeded" {
		t.Fatalf("Core definition was blocked by failed create: %+v", vms)
	}
	var replayKey string
	if err := l.a.c.db.QueryRow("SELECT id FROM managed_resources WHERE operation_id=?", created.Operation.ID).Scan(&replayKey); err != nil || replayKey != failedVMCreateRecordID(created.Operation.ID) {
		t.Fatalf("historical replay record was not relocated: key=%q err=%v", replayKey, err)
	}
	var replay createdVM
	read(t, l.create("historic-failure", l.spec("historic-ghost"), 200), &replay)
	if replay.VMID != created.VMID || replay.Operation.ID != created.Operation.ID || replay.Operation.Status != "failed" {
		t.Fatalf("historical failed create did not replay: %+v", replay)
	}
	l.create("historic-retry", l.spec("historic-ghost"), 202)
}

// A delete sent the moment its VM's create settles goes to Core, which admits it, even before the
// host has reported the new VM.
func TestDeleteVMRightAfterCreateGoesToCore(t *testing.T) {
	l := newManagedLab(t)
	var created createdVM
	read(t, l.create("create-quick", l.spec("guest-quick"), 202), &created)
	commands := l.report().Commands
	l.reportState("shut off", nil, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})
	l.a.call("DELETE", "/api/v1/vms/"+created.VMID, map[string]any{"request_id": "del-quick"}, nil, 202)
	commands = l.reportState("shut off", nil).Commands
	if len(commands) != 1 || commands[0].Kind != "vm-delete" || commands[0].Delete.VMID != created.VMID {
		t.Fatalf("dispatched %+v", commands)
	}
}

// The Controller lists only VMs a host reports. A failed create whose VM the cluster master
// briefly recorded is adopted from that record, and leaves the list as soon as neither the master
// nor the VM's host reports it; it returns if the master reports it again.
func TestUnreportedVMLeavesTheList(t *testing.T) {
	l := newManagedLab(t)
	membership := &protocol.ClusterMembership{ClusterID: l.cluster, MasterHostID: l.host.HostID, Generation: 1, Members: []protocol.ClusterMember{
		{HostID: l.host.HostID, Hostname: l.host.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
	}}
	var created createdVM
	read(t, l.create("create-refused", l.spec("refused"), 202), &created)
	commands := l.report().Commands
	spec := *commands[0].VM
	l.reportState("shut off", nil, protocol.Result{OperationID: commands[0].OperationID, Status: "failed", Error: "shared NFS repository is missing its exact cluster lease configuration"})
	owned := &protocol.ManagedState{Membership: membership, ClusterVMOwnersReported: true, ClusterVMOwners: []protocol.ClusterVMOwnership{
		{VMID: spec.ID, HostID: l.host.HostID, ClusterID: l.cluster, Revision: spec.Revision, Spec: &spec},
	}}
	listed := func() bool {
		var vms []managedAppliance
		read(t, l.a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
		return slices.ContainsFunc(vms, func(vm managedAppliance) bool { return vm.ID == spec.ID })
	}
	l.reportState("shut off", owned)
	if !listed() {
		t.Fatal("the master's VM was not adopted")
	}
	l.reportState("shut off", &protocol.ManagedState{Membership: membership, ClusterVMOwnersReported: true})
	if listed() {
		t.Fatal("a VM no host reports is still listed")
	}
	l.reportState("shut off", owned)
	if !listed() {
		t.Fatal("the master's VM was not adopted again")
	}
	// The VM's own host reporting it keeps it listed while the master's list lags.
	l.reportState("shut off", &protocol.ManagedState{Membership: membership, ClusterVMOwnersReported: true, VMs: []protocol.VMCreateSpec{spec}})
	if !listed() {
		t.Fatal("a VM its host reports was dropped")
	}
}

// Another host's absence counts only from a healthy libvirt observation it took after the VM's row
// settled, and a VM the master is moving stays listed. The master does not list a
// member-local VM until every member has reported.
func TestMemberVMLeavesTheListOnlyOnAHealthyLaterObservation(t *testing.T) {
	l := newMigrateLab(t)
	listed := func() bool {
		var vms []managedAppliance
		read(t, l.a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
		return slices.ContainsFunc(vms, func(vm managedAppliance) bool { return vm.ID == migrateVMID })
	}
	member := func(status string, observed time.Time) {
		l.member.inv.VMs = nil
		l.member.inv.Checks = []protocol.Check{{Name: "libvirt", Status: status, ObservedAt: observed}}
		l.send(&l.member, nil)
	}
	l.master.inv.Managed.ClusterVMOwnersReported = true
	l.send(&l.master, nil)
	if !listed() {
		t.Fatal("a VM its healthy host lists was dropped")
	}
	member("failed", time.Now().UTC())
	l.send(&l.master, nil)
	if !listed() {
		t.Fatal("a failed libvirt observation dropped the VM")
	}
	member("healthy", time.Now().UTC().Add(-time.Hour))
	l.send(&l.master, nil)
	if !listed() {
		t.Fatal("an observation older than the VM dropped it")
	}
	member("healthy", time.Now().UTC())
	l.master.inv.Managed.ClusterVMMigrations = []protocol.ClusterVMMigration{{VMID: migrateVMID, OperationID: "move-1", SourceHostID: l.member.id, TargetHostID: l.master.id}}
	l.send(&l.master, nil)
	if !listed() {
		t.Fatal("a VM the master is moving was dropped")
	}
	l.master.inv.Managed.ClusterVMMigrations = nil
	l.send(&l.master, nil)
	if listed() {
		t.Fatal("a VM no host reports is still listed")
	}
}
