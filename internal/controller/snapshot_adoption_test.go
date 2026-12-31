// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestFreshControllerRetainsMasterSnapshotCatalogObservation(t *testing.T) {
	a := newClient(t)
	site := a.site()
	master := a.enroll(a.token(site, ""), csr(t))
	member := a.enroll(a.token(site, ""), csr(t))
	membership := &protocol.ClusterMembership{ClusterID: a.clusterOf(master.HostID), MasterHostID: master.HostID, Generation: 1, Members: []protocol.ClusterMember{
		{HostID: master.HostID, Hostname: master.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
	}}
	snapshot := protocol.ClusterVMSnapshot{ID: "snapshot-1", VMID: "11111111-1111-4111-8111-111111111111", Name: "Before update", Description: "Original description", CreatedAt: time.Now().UTC(), SpecRevision: 2, SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64),
		Capture: protocol.SnapshotCaptureCrash, CaptureNote: "Freeze failed, took a crash-consistent capture: the guest agent did not answer"}
	inv := &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Membership: membership, ClusterVMSnapshots: []protocol.ClusterVMSnapshot{snapshot}, ClusterVMSnapshotsReported: true}}
	report := protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: inv}
	a.report(certificate(t, master.CertificatePEM), report)
	var raw string
	if err := a.c.db.QueryRow("SELECT inventory FROM hosts WHERE id=?", master.HostID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var saved protocol.Inventory
	if err := json.Unmarshal([]byte(raw), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Managed == nil || !saved.Managed.ClusterVMSnapshotsReported || len(saved.Managed.ClusterVMSnapshots) != 1 || saved.Managed.ClusterVMSnapshots[0] != snapshot {
		t.Fatalf("fresh Controller lost Core catalog identity or metadata: %#v", saved.Managed)
	}
	// A member cannot report a master's authoritative catalog under its own certificate.
	a.call("POST", "/api/v1/agent/report", report, certificate(t, member.CertificatePEM), 400)
	inv.Managed.ClusterVMSnapshotsReported = false
	if validateInventory(inv) == nil {
		t.Fatal("accepted nonempty catalog without complete observation")
	}
	inv.Managed.ClusterVMSnapshotsReported = true
	inv.Managed.ClusterVMSnapshots = append(inv.Managed.ClusterVMSnapshots, snapshot)
	if validateInventory(inv) == nil {
		t.Fatal("accepted duplicate snapshot identity")
	}
}

func TestCoreSnapshotOutcomeAdoptionRequiresExplicitSettlement(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	inv := &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{}}
	for i, status := range []string{"needs_attention", "", "succeeded", "needs_attention"} {
		inv.Managed.Outcomes = nil
		if status != "" {
			inv.Managed.Outcomes = []protocol.ManagedOutcome{{OperationID: "snapshot-1", Kind: "snapshot-create", ID: "11111111-1111-4111-8111-111111111111", Name: "Before update", Status: status}}
		}
		response := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: uint64(i + 1), Inventory: inv})
		if len(response.Commands) != 0 {
			t.Fatal("Controller redispatched a Core-owned snapshot")
		}
		var operations []protocol.Operation
		read(t, a.call("GET", "/api/v1/operations", nil, nil, 200), &operations)
		want := "needs_attention"
		if i >= 2 {
			want = "succeeded"
		}
		found := false
		for _, operation := range operations {
			if operation.RequestID == "adopt-outcome:"+host.HostID+":snapshot-1" {
				found = true
				if operation.ID != adoptedSnapshotOperationID(host.HostID, "snapshot-1") || operation.Kind != "snapshot-create" || operation.Status != want || operation.HostID != host.HostID {
					t.Fatalf("step %d snapshot adoption: %#v; want %s", i, operation, want)
				}
			}
		}
		if !found {
			t.Fatal("Core snapshot history was not adopted")
		}
	}
}

func TestCoreSnapshotRevertOutcomeAdoptionRequiresExplicitSettlement(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	inv := &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{}}
	for i, status := range []string{"needs_attention", "", "succeeded"} {
		inv.Managed.Outcomes = nil
		if status != "" {
			inv.Managed.Outcomes = []protocol.ManagedOutcome{{OperationID: "revert-1", Kind: "snapshot-revert", ID: "11111111-1111-4111-8111-111111111111", Status: status}}
		}
		response := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: uint64(i + 1), Inventory: inv})
		if len(response.Commands) != 0 {
			t.Fatal("Controller redispatched a Core-owned snapshot revert")
		}
		var operations []protocol.Operation
		read(t, a.call("GET", "/api/v1/operations", nil, nil, 200), &operations)
		want := "needs_attention"
		if i == 2 {
			want = "succeeded"
		}
		found := false
		for _, operation := range operations {
			if operation.RequestID == "adopt-outcome:"+host.HostID+":revert-1" {
				found = true
				if operation.ID != adoptedSnapshotOperationID(host.HostID, "revert-1") || operation.Kind != "snapshot-revert" || operation.Status != want || operation.HostID != host.HostID {
					t.Fatalf("step %d snapshot-revert adoption: %#v; want %s", i, operation, want)
				}
			}
		}
		if !found {
			t.Fatal("Core snapshot-revert history was not adopted")
		}
	}
}

func TestSnapshotOutcomeIDsAreScopedToCoreHost(t *testing.T) {
	a := newClient(t)
	site := a.site()
	first := a.enroll(a.token(site, ""), csr(t))
	second := a.enroll(a.token(site, ""), csr(t))
	coreOperationID := "same-core-id"
	firstProjectionID := adoptedSnapshotOperationID(first.HostID, coreOperationID)
	for _, item := range []struct {
		host        protocol.EnrollResponse
		sequence    uint64
		kind        string
		operationID string
	}{
		{host: first, sequence: 1, kind: "snapshot-create", operationID: coreOperationID},
		// A Core ID can equal an earlier adopted Controller projection ID. It is
		// still a distinct host-local operation and must receive its own projection.
		{host: first, sequence: 2, kind: "snapshot-create", operationID: firstProjectionID},
		{host: second, sequence: 1, kind: "snapshot-create", operationID: coreOperationID},
		{host: first, sequence: 3, kind: "snapshot-revert", operationID: "same-revert-id"},
		{host: second, sequence: 2, kind: "snapshot-revert", operationID: "same-revert-id"},
	} {
		inv := &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Outcomes: []protocol.ManagedOutcome{{
			OperationID: item.operationID, Kind: item.kind, ID: "11111111-1111-4111-8111-111111111111",
			Name: "Before update", Status: "succeeded",
		}}}}
		a.report(certificate(t, item.host.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: item.sequence, Inventory: inv})
	}

	var operations []protocol.Operation
	read(t, a.call("GET", "/api/v1/operations", nil, nil, 200), &operations)
	firstRevertProjectionID := adoptedSnapshotOperationID(first.HostID, "same-revert-id")
	want := map[string]protocol.Operation{
		"adopt-outcome:" + first.HostID + ":" + coreOperationID:   {ID: firstProjectionID, HostID: first.HostID, Kind: "snapshot-create"},
		"adopt-outcome:" + first.HostID + ":" + firstProjectionID: {ID: adoptedSnapshotOperationID(first.HostID, firstProjectionID), HostID: first.HostID, Kind: "snapshot-create"},
		"adopt-outcome:" + second.HostID + ":" + coreOperationID:  {ID: adoptedSnapshotOperationID(second.HostID, coreOperationID), HostID: second.HostID, Kind: "snapshot-create"},
		"adopt-outcome:" + first.HostID + ":same-revert-id":       {ID: firstRevertProjectionID, HostID: first.HostID, Kind: "snapshot-revert"},
		"adopt-outcome:" + second.HostID + ":same-revert-id":      {ID: adoptedSnapshotOperationID(second.HostID, "same-revert-id"), HostID: second.HostID, Kind: "snapshot-revert"},
	}
	for requestID, expected := range want {
		found := false
		for _, operation := range operations {
			if operation.RequestID != requestID {
				continue
			}
			found = true
			if operation.ID != expected.ID || operation.HostID != expected.HostID || operation.Kind != expected.Kind || operation.Status != "succeeded" {
				t.Fatalf("snapshot outcome %q adopted as %#v; want %#v", requestID, operation, expected)
			}
		}
		if !found {
			t.Fatalf("snapshot outcome %q was lost", requestID)
		}
	}
	if want["adopt-outcome:"+first.HostID+":"+coreOperationID].ID == want["adopt-outcome:"+second.HostID+":"+coreOperationID].ID {
		t.Fatal("host-scoped snapshot operation IDs collided")
	}
	if want["adopt-outcome:"+first.HostID+":same-revert-id"].ID == want["adopt-outcome:"+second.HostID+":same-revert-id"].ID {
		t.Fatal("host-scoped snapshot-revert operation IDs collided")
	}
}

func TestControllerSnapshotOutcomeSettlesOwnOperationWithoutAdoptGhost(t *testing.T) {
	l := newManagedLab(t)
	var created createdVM
	read(t, l.create("create-snap", l.spec("snap-guest"), 202), &created)
	commands := l.report().Commands
	applied := *commands[0].VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})

	var queued map[string]any
	read(t, l.a.call("POST", "/api/v1/vms/"+created.VMID+"/snapshots", map[string]string{
		"request_id": "ctrl-snap-1", "name": "Before update",
	}, nil, 202), &queued)
	op := queued["operation"].(map[string]any)
	if op["id"] != "ctrl-snap-1" || op["kind"] != "snapshot-create" || op["status"] != "queued" {
		t.Fatalf("queued snapshot %#v", queued)
	}
	if w := l.a.call("POST", "/api/v1/vms/"+created.VMID+"/snapshots", map[string]string{
		"request_id": "ctrl-snap-2", "name": "Another",
	}, nil, 409); !strings.Contains(w.Body.String(), "still pending") {
		t.Fatalf("pending snapshot gate: %s", w.Body.String())
	}

	l.seq++
	defaults := hostDefaults(l.host.HostID)
	defaults.VMs = []protocol.VMCreateSpec{applied}
	defaults.Outcomes = []protocol.ManagedOutcome{{
		OperationID: "ctrl-snap-1", Kind: "snapshot-create", ID: created.VMID, Name: "Before update", Status: "queued",
	}}
	inv := &protocol.Inventory{Hostname: "core", CPUCount: 8, MemoryBytes: 16 << 30, NICs: []protocol.NIC{{Name: "nex0", Kind: "physical", Master: "br0"}, {Name: "br0", Kind: "bridge"}},
		Managed: defaults, Checks: []protocol.Check{{Name: "libvirt", Status: "healthy", ObservedAt: time.Now().UTC()}},
		VMs: []protocol.VM{{ID: created.VMID, Name: "snap-guest", State: "shut off"}}}
	response := l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: inv})
	if len(response.Commands) != 1 || response.Commands[0].OperationID != "ctrl-snap-1" || response.Commands[0].Kind != "snapshot-create" {
		t.Fatalf("report commands %#v", response.Commands)
	}

	var operations []protocol.Operation
	read(t, l.a.call("GET", "/api/v1/operations", nil, nil, 200), &operations)
	var snapRows int
	for _, operation := range operations {
		if operation.ID == "ctrl-snap-1" || strings.Contains(operation.RequestID, "ctrl-snap-1") {
			snapRows++
			if operation.ID != "ctrl-snap-1" || operation.RequestID != "ctrl-snap-1" || operation.Kind != "snapshot-create" {
				t.Fatalf("extra or remapped snapshot row %#v", operation)
			}
		}
		if strings.HasPrefix(operation.RequestID, "adopt-outcome:") && strings.Contains(operation.RequestID, "ctrl-snap-1") {
			t.Fatalf("adopt ghost for Controller snapshot: %#v", operation)
		}
	}
	if snapRows != 1 {
		t.Fatalf("expected one Controller snapshot operation, got %d in %#v", snapRows, operations)
	}

	l.seq++
	defaults.Outcomes = []protocol.ManagedOutcome{{
		OperationID: "ctrl-snap-1", Kind: "snapshot-create", ID: created.VMID, Name: "Before update", Status: "succeeded",
	}}
	inv.Managed = defaults
	response = l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: inv,
		Results: []protocol.Result{{OperationID: "ctrl-snap-1", Status: "succeeded"}}})
	if len(response.Commands) != 0 {
		t.Fatalf("settled snapshot still dispatched %#v", response.Commands)
	}
	l.seq++
	defaults.Outcomes = nil
	l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: inv})
	read(t, l.a.call("GET", "/api/v1/operations", nil, nil, 200), &operations)
	for _, operation := range operations {
		if operation.ID == "ctrl-snap-1" {
			if operation.Status != "succeeded" || operation.VMID != created.VMID {
				t.Fatalf("own snapshot not settled for the original VM: %#v", operation)
			}
			return
		}
	}
	t.Fatal("snapshot task disappeared after the host outcome rotated")
}

func TestQueuedAdoptedSnapshotOutcomesAreNotDispatched(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	inv := &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Outcomes: []protocol.ManagedOutcome{{
		OperationID: "core-queued-snap", Kind: "snapshot-create", ID: "11111111-1111-4111-8111-111111111111",
		Name: "Before update", Status: "queued",
	}}}}
	response := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: inv})
	if len(response.Commands) != 0 {
		t.Fatalf("adopted queued snapshot was dispatched: %#v", response.Commands)
	}
	var operations []protocol.Operation
	read(t, a.call("GET", "/api/v1/operations", nil, nil, 200), &operations)
	found := false
	for _, operation := range operations {
		if operation.RequestID == "adopt-outcome:"+host.HostID+":core-queued-snap" {
			found = true
			if operation.Status != "dispatched" || operation.ID != adoptedSnapshotOperationID(host.HostID, "core-queued-snap") {
				t.Fatalf("adopted queued snapshot %#v", operation)
			}
		}
	}
	if !found {
		t.Fatal("queued Core snapshot was not adopted")
	}
	response = a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 2, Inventory: inv})
	if len(response.Commands) != 0 {
		t.Fatalf("second report redispatched adopt-outcome: %#v", response.Commands)
	}
}

func TestSnapshotMetadataNeedsAttentionIsNotAutoSucceeded(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	inv := &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Outcomes: []protocol.ManagedOutcome{{
		OperationID: "meta-1", Kind: "snapshot-metadata", ID: "11111111-1111-4111-8111-111111111111",
		Name: "Before update", Status: "needs_attention", Error: "catalog write interrupted",
	}}}}
	a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: inv})
	inv.Managed.Outcomes = nil
	a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 2, Inventory: inv})
	var operations []protocol.Operation
	read(t, a.call("GET", "/api/v1/operations", nil, nil, 200), &operations)
	found := false
	for _, operation := range operations {
		if operation.RequestID == "adopt-outcome:"+host.HostID+":meta-1" {
			found = true
			if operation.Status != "needs_attention" || operation.Kind != "snapshot-metadata" {
				t.Fatalf("snapshot-metadata auto-succeeded: %#v", operation)
			}
		}
	}
	if !found {
		t.Fatal("snapshot-metadata outcome was not adopted")
	}
}

func TestRemappedSnapshotIDConflictRecordsAttention(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	coreID := "conflict-core"
	projection := adoptedSnapshotOperationID(host.HostID, coreID)
	now := stamp()
	if _, err := a.c.db.Exec("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?)", projection, host.HostID, "vm-create", "other-request", "succeeded", "", now, now, "system"); err != nil {
		t.Fatal(err)
	}
	inv := &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Outcomes: []protocol.ManagedOutcome{{
		OperationID: coreID, Kind: "snapshot-create", ID: "11111111-1111-4111-8111-111111111111",
		Name: "Before update", Status: "succeeded",
	}}}}
	response := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: inv})
	if len(response.Commands) != 0 {
		t.Fatalf("conflict report redispatched commands: %#v", response.Commands)
	}
	var operations []protocol.Operation
	read(t, a.call("GET", "/api/v1/operations", nil, nil, 200), &operations)
	attention := false
	for _, operation := range operations {
		if operation.RequestID == "adopt-attention:"+host.HostID+":snapshot:"+coreID {
			attention = true
			if operation.Status != "needs_attention" || !strings.Contains(operation.Error, "conflicts with existing history") {
				t.Fatalf("attention %#v", operation)
			}
		}
		if operation.RequestID == "adopt-outcome:"+host.HostID+":"+coreID {
			t.Fatalf("conflict still inserted adopt-outcome: %#v", operation)
		}
	}
	if !attention {
		t.Fatalf("missing adopt attention for remapped id conflict: %#v", operations)
	}
}

func TestAdoptedSnapshotOperationsShowCoreVMID(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	var outcomes []protocol.ManagedOutcome
	for _, kind := range snapshotOutcomeKinds {
		outcomes = append(outcomes, protocol.ManagedOutcome{OperationID: kind, Kind: kind, ID: "11111111-1111-4111-8111-111111111111", Status: "succeeded"})
	}
	a.report(certificate(t, host.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Outcomes: outcomes}}})
	var ops []protocol.Operation
	read(t, a.call("GET", "/api/v1/operations", nil, nil, 200), &ops)
	for _, want := range outcomes {
		found := false
		for _, op := range ops {
			if op.ID == adoptedSnapshotOperationID(host.HostID, want.OperationID) && op.Kind == want.Kind && op.VMID == want.ID {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing VM target for %s: %+v", want.Kind, ops)
		}
	}
}

// Controller asks for a snapshot with only a request_id: Core decides the capture and, with no
// name given, the name. A client that still sends a mode is refused by the unknown-field rule.
func TestControllerSnapshotCreateCarriesNoModeAndAllowsAnOmittedName(t *testing.T) {
	l := newManagedLab(t)
	var created createdVM
	read(t, l.create("create-snap-auto", l.spec("auto-guest"), 202), &created)
	commands := l.report().Commands
	applied := *commands[0].VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})
	path := "/api/v1/vms/" + created.VMID + "/snapshots"

	for name, body := range map[string]map[string]string{
		"mode":        {"request_id": "ctrl-auto-1", "mode": "crash"},
		"named mode":  {"request_id": "ctrl-auto-1", "name": "Before update", "mode": "quiesced"},
		"padded name": {"request_id": "ctrl-auto-1", "name": " padded"},
		"long name":   {"request_id": "ctrl-auto-1", "name": strings.Repeat("x", 65)},
		"long note":   {"request_id": "ctrl-auto-1", "description": strings.Repeat("x", 513)},
		"no request":  {"name": "Before update"},
	} {
		if w := l.a.call("POST", path, body, nil, 400); w.Code != 400 {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	var queued map[string]any
	read(t, l.a.call("POST", path, map[string]string{"request_id": "ctrl-auto-1"}, nil, 202), &queued)
	if op := queued["operation"].(map[string]any); op["id"] != "ctrl-auto-1" || op["kind"] != "snapshot-create" || op["status"] != "queued" {
		t.Fatalf("queued snapshot %#v", queued)
	}
	// An exact retry replays the queued request; Core names the point when it runs it.
	l.a.call("POST", path, map[string]string{"request_id": "ctrl-auto-1"}, nil, 200)
	dispatched := l.report().Commands
	if len(dispatched) != 1 || dispatched[0].Kind != "snapshot-create" || dispatched[0].Snapshot == nil ||
		dispatched[0].Snapshot.Name != "" || dispatched[0].Snapshot.Description != "" {
		t.Fatalf("dispatched %#v", dispatched)
	}
	// The task list says which VM the snapshot is of.
	var ops []protocol.Operation
	read(t, l.a.call("GET", "/api/v1/operations", nil, nil, 200), &ops)
	if i := slices.IndexFunc(ops, func(o protocol.Operation) bool { return o.ID == "ctrl-auto-1" }); i < 0 || ops[i].VMID != created.VMID {
		t.Fatalf("snapshot task %+v", ops)
	}
}

func TestControllerBulkSnapshotDeleteValidationReplayConflictAndCommandShape(t *testing.T) {
	l := newManagedLab(t)
	var created createdVM
	read(t, l.create("create-bulk-del-vm", l.spec("bulk-del-guest"), 202), &created)
	commands := l.report().Commands
	applied := *commands[0].VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})
	path := "/api/v1/vms/" + created.VMID + "/snapshots/delete"

	tooMany := make([]string, 33)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("snap-%d", i+1)
	}
	for name, body := range map[string]map[string]any{
		"unknown field":     {"request_id": "bulk-req-1", "snapshot_ids": []string{"snap-1"}, "extra": true},
		"missing request":   {"snapshot_ids": []string{"snap-1"}},
		"invalid request":   {"request_id": "../bad", "snapshot_ids": []string{"snap-1"}},
		"empty ids":         {"request_id": "bulk-req-1", "snapshot_ids": []string{}},
		"missing ids":       {"request_id": "bulk-req-1"},
		"33 ids":            {"request_id": "bulk-req-1", "snapshot_ids": tooMany},
		"duplicate ids":     {"request_id": "bulk-req-1", "snapshot_ids": []string{"snap-1", "snap-1"}},
		"invalid snap id":   {"request_id": "bulk-req-1", "snapshot_ids": []string{"snap-1", "../bad"}},
		"request equals id": {"request_id": "snap-2", "snapshot_ids": []string{"snap-1", "snap-2"}},
	} {
		if w := l.a.call("POST", path, body, nil, 400); w.Code != 400 {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
	}

	good := map[string]any{"request_id": "bulk-req-1", "snapshot_ids": []string{"snap-1", "snap-2"}}
	l.a.call("POST", "/api/v1/vms/33333333-3333-4333-8333-333333333333/snapshots/delete", good, nil, 404)

	csrf := l.a.csrf
	l.a.csrf = ""
	l.a.call("POST", path, good, nil, 403)
	l.a.csrf = csrf
	cookie := l.a.cookie
	l.a.cookie = nil
	l.a.call("POST", path, good, nil, 401)
	l.a.cookie = cookie

	var queued map[string]any
	read(t, l.a.call("POST", path, good, nil, 202), &queued)
	if queued["vm_id"] != created.VMID {
		t.Fatalf("queued response vm_id = %v, want %s", queued["vm_id"], created.VMID)
	}
	if op := queued["operation"].(map[string]any); op["id"] != "bulk-req-1" || op["kind"] != "snapshot-delete" || op["status"] != "queued" {
		t.Fatalf("queued operation = %#v", op)
	}

	// Exact replay returns 200 with the same operation.
	var replayed map[string]any
	read(t, l.a.call("POST", path, good, nil, 200), &replayed)
	if op := replayed["operation"].(map[string]any); op["id"] != "bulk-req-1" || op["kind"] != "snapshot-delete" {
		t.Fatalf("replayed operation = %#v", op)
	}

	// Changed payload under the same request_id conflicts with 409.
	l.a.call("POST", path, map[string]any{"request_id": "bulk-req-1", "snapshot_ids": []string{"snap-1", "snap-3"}}, nil, 409)
	l.a.call("POST", "/api/v1/vms/"+created.VMID+"/snapshots/snap-1/delete", map[string]string{"request_id": "bulk-req-1"}, nil, 409)

	// While the bulk delete is pending, another snapshot operation on the VM is refused with 409.
	l.a.call("POST", path, map[string]any{"request_id": "bulk-req-2", "snapshot_ids": []string{"snap-3"}}, nil, 409)
	l.a.call("POST", "/api/v1/vms/"+created.VMID+"/snapshots/snap-3/delete", map[string]string{"request_id": "single-del-1"}, nil, 409)

	dispatched := l.report().Commands
	if len(dispatched) != 1 || dispatched[0].OperationID != "bulk-req-1" || dispatched[0].Kind != "snapshot-delete" ||
		dispatched[0].VM == nil || dispatched[0].VM.ID != created.VMID || dispatched[0].Snapshot == nil ||
		dispatched[0].Snapshot.SnapshotID != "" || dispatched[0].Snapshot.Target != nil ||
		!reflect.DeepEqual(dispatched[0].Snapshot.SnapshotIDs, []string{"snap-1", "snap-2"}) {
		t.Fatalf("dispatched = %#v", dispatched)
	}
}

// An offline master's list can include snapshots the member has deleted.
// List snapshots from the VM's host and forward the delete count without checking the stale list.
func TestVMSnapshotListFollowsVMHostWhileMasterOffline(t *testing.T) {
	a := newClient(t)
	site := a.site()
	master := a.enroll(a.token(site, ""), csr(t))
	member := a.enroll(a.token(site, ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	if _, err := a.c.db.Exec("UPDATE hosts SET cluster_id=? WHERE id=?", cluster, member.HostID); err != nil {
		t.Fatal(err)
	}
	caps := []string{}
	membership := &protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 1, Members: []protocol.ClusterMember{
		{HostID: master.HostID, Hostname: master.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
		{HostID: member.HostID, Hostname: member.HostID, CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"},
	}}
	vmID := "11111111-1111-4111-8111-111111111111"
	point := func(id string) protocol.ClusterVMSnapshot {
		return protocol.ClusterVMSnapshot{ID: id, VMID: vmID, Name: id, CreatedAt: time.Now().UTC(), SpecRevision: 1, SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64), Capture: protocol.SnapshotCaptureCrash}
	}
	masterState := hostDefaults(master.HostID)
	masterState.Membership, masterState.ClusterVMSnapshots, masterState.ClusterVMSnapshotsReported = membership, []protocol.ClusterVMSnapshot{point("bsn-old")}, true
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: caps,
		Inventory: &protocol.Inventory{Hostname: "master", Managed: masterState}})
	vm := vmSpec(cluster, member.HostID, "member-guest", "member-storage", "member-network", "")
	vm.ID = vmID
	memberState := hostDefaults(member.HostID)
	memberState.Storage[0].ID, memberState.Storage[0].ClusterID = "member-storage", cluster
	memberState.Networks[0].ID, memberState.Networks[0].ClusterID = "member-network", cluster
	memberState.VMs = []protocol.VMCreateSpec{vm}
	seq := uint64(0)
	reportMember := func() protocol.ReportResponse {
		seq++
		now := time.Now().UTC()
		return a.report(certificate(t, member.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: seq, Capabilities: caps,
			Inventory: &protocol.Inventory{ObservedAt: now, Hostname: "member", Managed: memberState, VMs: []protocol.VM{{ID: vmID, Name: vm.Name, State: "shut off"}},
				Checks: []protocol.Check{{Name: "libvirt", Status: "healthy", ObservedAt: now}}}})
	}
	reportMember()
	var hostname string
	if err := a.c.db.QueryRow("SELECT hostname FROM hosts WHERE id=?", member.HostID).Scan(&hostname); err != nil || hostname == "" {
		t.Fatalf("member hostname %q: %v", hostname, err)
	}
	path := "/api/v1/vms/" + vmID + "/snapshots"
	var listed []protocol.ClusterVMSnapshot
	read(t, a.call("GET", path, nil, nil, 200), &listed)
	if len(listed) != 1 || listed[0].ID != "bsn-old" {
		t.Fatalf("fresh master's snapshots: %+v", listed)
	}

	// A restarting master omits its list until it catches up, so the VM's host answers.
	masterState.ClusterVMSnapshots, masterState.ClusterVMSnapshotsReported = nil, false
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 2, Capabilities: caps,
		Inventory: &protocol.Inventory{Hostname: "master", Managed: masterState}})
	relay, done := startStatsRelay(t, a, member.HostID, reportMember, path)
	current := []protocol.ClusterVMSnapshot{point("bsn-new-1"), point("bsn-new-2")}
	relay.answerJSON(200, current)
	read(t, relay.result(done, 200), &listed)
	if len(listed) != 2 || listed[0].ID != "bsn-new-1" {
		t.Fatalf("VM host's snapshots while the master catches up: %+v", listed)
	}
	done = relay.query(path)
	relay.answer(503, `{"error":"the cluster master keeps this VM's snapshots"}`)
	if w := relay.result(done, 503); !strings.Contains(w.Body.String(), "the cluster master is catching up; try again shortly") {
		t.Fatal(w.Body.String())
	}

	a.c.mu.Lock()
	a.c.seen[master.HostID] = time.Now().Add(-2 * a.c.cfg.StaleAfter)
	a.c.mu.Unlock()
	done = relay.query(path)
	if req := relay.answerJSON(200, current); req.URL.Path != "/vm-snapshots" || req.URL.RawQuery != "vm_id="+vmID {
		t.Fatalf("asked the VM's host %s", req.URL)
	}
	read(t, relay.result(done, 200), &listed)
	if len(listed) != 2 || listed[0].ID != "bsn-new-1" {
		t.Fatalf("VM host's snapshots: %+v", listed)
	}
	done = relay.query(path)
	relay.answerJSON(200, []protocol.ClusterVMSnapshot{{ID: "other", VMID: "22222222-2222-4222-8222-222222222222"}})
	relay.result(done, 502)
	done = relay.query(path)
	relay.answer(503, `{"error":"the cluster master keeps this VM's snapshots"}`)
	if w := relay.result(done, 503); !strings.Contains(w.Body.String(), hostname+" cannot list this VM's snapshots: the cluster master keeps this VM's snapshots\"") {
		t.Fatal(w.Body.String())
	}
	done = relay.query(path)
	relay.answer(400, `{"error":"invalid VM identity"}`)
	if w := relay.result(done, 400); !strings.Contains(w.Body.String(), "invalid VM identity") {
		t.Fatal(w.Body.String())
	}
	// The host's count of 2 is confirmed although the stale master's list holds 1.
	a.call("DELETE", "/api/v1/vms/"+vmID, map[string]any{"request_id": "delete-offline", "snapshot_count": 2}, nil, 202)

	a.c.mu.Lock()
	a.c.seen[member.HostID] = time.Now().Add(-2 * a.c.cfg.StaleAfter)
	a.c.mu.Unlock()
	if w := a.call("GET", path, nil, nil, 503); !strings.Contains(w.Body.String(), "the cluster master and the VM's host "+hostname+" are offline or not reporting") {
		t.Fatal(w.Body.String())
	}
}
