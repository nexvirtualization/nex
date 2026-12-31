// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestPowerRequestsAreAuthorizedDurableAndDispatched(t *testing.T) {
	a := newClient(t)
	site := a.site()
	host := a.enroll(a.token(site, ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	cluster := a.clusterOf(host.HostID)
	vm := "0f3f7a86-1d0e-4e3c-a1a4-7c5d3f1e2b91"
	body := map[string]string{"request_id": "power-1", "action": "start"}
	a.call("POST", "/api/v1/vms/"+vm+"/power", body, nil, 404)
	a.c.db.Exec("INSERT INTO appliances VALUES(?,?,?,?,?)", vm, cluster, host.HostID, "controller", "adopt-2")
	a.call("POST", "/api/v1/vms/"+vm+"/power", map[string]string{"request_id": "power-1", "action": "explode"}, nil, 400)
	a.call("POST", "/api/v1/vms/"+vm+"/power", body, nil, 409) // never reported
	sequence := uint64(0)
	report := func(results ...protocol.Result) protocol.ReportResponse {
		sequence++
		now := time.Now().UTC()
		inv := &protocol.Inventory{ObservedAt: now, Hostname: "core", CPUCount: 4, MemoryBytes: 8 << 30, Checks: []protocol.Check{{Name: "libvirt", Status: "healthy", ObservedAt: now}}, VMs: []protocol.VM{{ID: vm, Name: "controller", State: "shut off"}}}
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Inventory: inv, Results: results})
	}
	// The host owns its default resources, so an enrolled host is handed no commands.
	if enrolled := report().Commands; len(enrolled) != 0 {
		t.Fatalf("enrollment commands %+v", enrolled)
	}
	report()
	var first map[string]any
	read(t, a.call("POST", "/api/v1/vms/"+vm+"/power", body, nil, 202), &first)
	op := first["operation"].(map[string]any)
	if first["vm_id"] != vm || first["action"] != "start" || op["kind"] != "vm-power" || op["status"] != "queued" {
		t.Fatalf("power response %v", first)
	}
	var replay map[string]any
	read(t, a.call("POST", "/api/v1/vms/"+vm+"/power", body, nil, 200), &replay)
	if replay["operation"].(map[string]any)["id"] != op["id"] {
		t.Fatal("replay created a second operation")
	}
	a.call("POST", "/api/v1/vms/"+vm+"/power", map[string]string{"request_id": "power-1", "action": "reboot"}, nil, 409)
	commands := report().Commands
	if len(commands) != 1 || commands[0].Kind != "vm-power" || commands[0].Power == nil || commands[0].Power.VMID != vm || commands[0].Power.Action != "start" || commands[0].Power.HostID != host.HostID || commands[0].Power.ClusterID != cluster {
		t.Fatalf("dispatched %+v", commands)
	}
	report(protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})
	var ops []protocol.Operation
	read(t, a.call("GET", "/api/v1/operations", nil, nil, 200), &ops)
	if ops[0].Kind != "vm-power" || ops[0].Status != "succeeded" || ops[0].HostID != host.HostID {
		t.Fatalf("operation %+v", ops[0])
	}
	if ops[0].VMID != vm || ops[0].Action != "start" {
		t.Fatalf("power operation names VM %q action %q", ops[0].VMID, ops[0].Action)
	}
	a.call("POST", "/api/v1/hosts/"+host.HostID+"/operations", map[string]string{"request_id": "refresh-1", "kind": "refresh-inventory"}, nil, 202)
	ops = nil
	read(t, a.call("GET", "/api/v1/operations", nil, nil, 200), &ops)
	if ops[0].Kind != "refresh-inventory" || ops[0].VMID != "" || ops[0].Action != "" {
		t.Fatalf("other kinds carry no VM or action: %+v", ops[0])
	}
	read(t, a.call("POST", "/api/v1/vms/"+vm+"/power", map[string]string{"request_id": "power-2", "action": "force-stop"}, nil, 202), &first)
	var vms []managedAppliance
	read(t, a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
	if len(vms) != 1 {
		t.Fatalf("power rows leaked into the VM list: %d", len(vms))
	}
}

// A creation whose automatic start failed is still a succeeded creation: the host reports the
// failed start as a <operation>:start vm-power outcome, which lands in task history, while the
// VM itself is adopted as a normal managed VM that accepts a power request.
func TestPowerAcceptedAfterFailedAutomaticStart(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	guest := vmSpec("old-cluster", "old-host", "guest1", "host-iso", "host-untagged", "")
	guest.ID, guest.StartAfterCreate = "12345678-1234-4234-8234-123456789012", true
	managed := hostDefaults(host.HostID)
	managed.VMs = []protocol.VMCreateSpec{guest}
	managed.Outcomes = []protocol.ManagedOutcome{{OperationID: "op-create:start", Kind: "vm-power", ID: guest.ID, Name: guest.Name, Status: "failed", Error: "VM created but not started: libvirt did not confirm the start request; inspect the VM on its host"}}
	now := time.Now().UTC()
	inv := &protocol.Inventory{ObservedAt: now, Hostname: "core", CPUCount: 8, MemoryBytes: 16 << 30, Managed: managed,
		NICs:   []protocol.NIC{{Name: "nex0", Kind: "physical", Master: "br0"}, {Name: "br0", Kind: "bridge"}},
		VMs:    []protocol.VM{{ID: guest.ID, Name: guest.Name, State: "shut off"}},
		Checks: []protocol.Check{{Name: "libvirt", Status: "healthy", ObservedAt: now}}}
	seq := uint64(0)
	report := func() protocol.ReportResponse {
		seq++
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: seq, Inventory: inv})
	}
	if cmds := report().Commands; len(cmds) != 0 {
		t.Fatalf("adoption dispatched commands: %+v", cmds)
	}
	var vms []managedAppliance
	read(t, a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
	if len(vms) != 1 || vms[0].ID != guest.ID || vms[0].Status != "succeeded" || vms[0].State != "shut off" {
		t.Fatalf("VM with a failed start not adopted as a normal VM: %+v", vms)
	}
	var ops []protocol.Operation
	read(t, a.call("GET", "/api/v1/operations", nil, nil, 200), &ops)
	found := false
	for _, op := range ops {
		if op.ID == "op-create:start" {
			found = op.Kind == "vm-power" && op.Status == "failed" && strings.HasPrefix(op.Error, "VM created but not started") && op.RequestID == "adopt-outcome:"+host.HostID+":op-create:start"
		}
	}
	if !found {
		t.Fatalf("failed start missing from task history: %+v", ops)
	}
	var first map[string]any
	read(t, a.call("POST", "/api/v1/vms/"+guest.ID+"/power", map[string]string{"request_id": "power-1", "action": "start"}, nil, 202), &first)
	cmds := report().Commands
	if len(cmds) != 1 || cmds[0].Kind != "vm-power" || cmds[0].Power == nil || cmds[0].Power.VMID != guest.ID || cmds[0].Power.Action != "start" {
		t.Fatalf("power on the VM was not dispatched: %+v", cmds)
	}
	// The outcome is recorded once, however many reports repeat it.
	read(t, a.call("GET", "/api/v1/operations", nil, nil, 200), &ops)
	n := 0
	for _, op := range ops {
		if op.ID == "op-create:start" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("start outcome recorded %d times", n)
	}
}

func TestPowerQueuePreservesOrderAndReplay(t *testing.T) {
	l := newManagedLab(t)
	var created createdVM
	read(t, l.create("create-queue", l.spec("Queued guest"), 202), &created)
	create := l.report().Commands[0]
	applied := *create.VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: create.OperationID, Status: "succeeded"})
	next := applied
	next.Description = "before start"
	edit := l.update("edit-queue", applied.ID, next, 202)
	editID := edit["operation"].(map[string]any)["id"].(string)
	body := map[string]string{"request_id": "queued-start", "action": "start"}
	var power map[string]any
	read(t, l.a.call("POST", "/api/v1/vms/"+applied.ID+"/power", body, nil, 202), &power)
	var replay map[string]any
	read(t, l.a.call("POST", "/api/v1/vms/"+applied.ID+"/power", body, nil, 200), &replay)
	powerID := power["operation"].(map[string]any)["id"].(string)
	if replay["operation"].(map[string]any)["id"] != powerID {
		t.Fatal("replayed queue request created duplicate work")
	}
	// Wall-clock changes cannot reorder admission. Both tasks are delivered in one report.
	if _, err := l.a.c.db.Exec("UPDATE operations SET created_at='2000-01-01T00:00:00Z' WHERE id=?", powerID); err != nil {
		t.Fatal(err)
	}
	cmds := l.report().Commands
	if len(cmds) != 2 || cmds[0].OperationID != editID || cmds[1].OperationID != powerID || cmds[1].Power.AfterOperationID != "" {
		t.Fatalf("queue order: %+v", cmds)
	}
}

// Core decides what a power request waits for. The Controller tied each request to the VM's last
// open one, so a second click failed because the first had.
func TestRepeatedPowerRequestIsNotTiedToTheFirst(t *testing.T) {
	l := newManagedLab(t)
	var created createdVM
	read(t, l.create("create-repeat", l.spec("Repeat guest"), 202), &created)
	create := l.report().Commands[0]
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{*create.VM}}, protocol.Result{OperationID: create.OperationID, Status: "succeeded"})
	for _, request := range []string{"start-1", "start-2"} {
		l.a.call("POST", "/api/v1/vms/"+created.VMID+"/power", map[string]string{"request_id": request, "action": "start"}, nil, 202)
	}
	cmds := l.report().Commands
	if len(cmds) != 2 || cmds[0].Power == nil || cmds[1].Power == nil || cmds[1].Power.AfterOperationID != "" {
		t.Fatalf("second start: %+v", cmds)
	}
}

// A listed VM whose creation has not succeeded answered 404 "VM not found".
func TestPowerOnAnUnfinishedVMSaysWhy(t *testing.T) {
	l := newManagedLab(t)
	var created createdVM
	read(t, l.create("create-unfinished", l.spec("Unfinished guest"), 202), &created)
	start := func(want int, message string) {
		t.Helper()
		w := l.a.call("POST", "/api/v1/vms/"+created.VMID+"/power", map[string]string{"request_id": "start-unfinished", "action": "start"}, nil, want)
		if !strings.Contains(w.Body.String(), message) {
			t.Fatalf("answer %s, want %q", w.Body.String(), message)
		}
	}
	start(409, "still being created")
	create := l.report().Commands[0]
	start(409, "still being created")
	l.report(protocol.Result{OperationID: create.OperationID, Status: "needs_attention", Error: "disk allocation interrupted"})
	start(409, "not fully created")
	var vms []managedAppliance
	read(t, l.a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
	if len(vms) != 1 || vms[0].ID != created.VMID {
		t.Fatalf("listed VMs: %+v", vms)
	}
	if cmds := l.report().Commands; len(cmds) != 0 {
		t.Fatalf("an unfinished VM was started: %+v", cmds)
	}
	l.a.call("POST", "/api/v1/vms/unknown-vm/power", map[string]string{"request_id": "start-unknown", "action": "start"}, nil, 404)
}

func TestHostQueueAdoptedWithoutRedispatch(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	inv := &protocol.Inventory{Hostname: "core", CPUCount: 4, MemoryBytes: 8 << 30, Managed: hostDefaults(host.HostID)}
	inv.Managed.Outcomes = []protocol.ManagedOutcome{{OperationID: "host-queued-power", Kind: "vm-power", ID: "guest", Status: "queued"}}
	for i, status := range []string{"queued", "queued", "succeeded", "queued"} {
		inv.Managed.Outcomes[0].Status = status
		r := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: uint64(i + 1), Inventory: inv})
		if len(r.Commands) != 0 {
			t.Fatalf("adoption redispatched host queue: %+v", r.Commands)
		}
		var ops []protocol.Operation
		read(t, a.call("GET", "/api/v1/operations", nil, nil, 200), &ops)
		want := "dispatched"
		if i >= 2 {
			want = "succeeded"
		}
		if len(ops) != 3 || ops[0].ID != "host-queued-power" || ops[0].Status != want {
			t.Fatalf("adopted task: %+v", ops)
		}
	}
}

func TestHostQueueLargeOutcomeHistory(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	inv := &protocol.Inventory{Managed: &protocol.ManagedState{}}
	// More than 16383 outcomes exceeded SQLite's two-placeholder lookup limit.
	for i := 0; i < 16384; i++ {
		inv.Managed.Outcomes = append(inv.Managed.Outcomes, protocol.ManagedOutcome{OperationID: fmt.Sprintf("completed-%d", i), Kind: "vm-power", ID: "guest", Status: "succeeded"})
	}
	for seq := uint64(1); seq <= 2; seq++ {
		r := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: seq, Inventory: inv})
		if len(r.Commands) != 0 {
			t.Fatal("history was redispatched")
		}
	}
	var count int
	if err := a.c.db.QueryRow("SELECT count(*) FROM operations WHERE host_id=?", host.HostID).Scan(&count); err != nil || count != 16384 {
		t.Fatalf("history count=%d err=%v", count, err)
	}
	inv.Managed.Outcomes = make([]protocol.ManagedOutcome, 30000)
	if err := validateInventory(inv); err != nil {
		t.Fatal(err)
	}
	inv.Managed.Outcomes = append(inv.Managed.Outcomes, protocol.ManagedOutcome{})
	if err := validateInventory(inv); err == nil {
		t.Fatal("unbounded outcome inventory accepted")
	}
}

func TestPowerOutcomeTargetFreshImport(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	base := time.Date(2026, 11, 15, 1, 0, 0, 0, time.UTC)
	outcomes := []protocol.ManagedOutcome{
		{OperationID: "failed-start", Kind: "vm-power", ID: "vm-a", Action: "start", Status: "failed", Error: "original failure"},
		{OperationID: "succeeded-start", Kind: "vm-power", ID: "vm-a", Action: "start", Status: "succeeded"},
		{OperationID: "other-vm", Kind: "vm-power", ID: "vm-b", Action: "start", Status: "failed"},
		{OperationID: "other-action", Kind: "vm-power", ID: "vm-a", Action: "stop", Status: "failed"},
		{OperationID: "legacy", Kind: "vm-power", ID: "vm-a", Status: "failed"},
	}
	for i := range outcomes {
		outcomes[i].RequestedAt = base.Add(time.Duration(i) * time.Minute)
		outcomes[i].ObservedAt = outcomes[i].RequestedAt.Add(time.Second)
	}
	for seq := uint64(1); seq <= 2; seq++ {
		response := a.report(certificate(t, host.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: seq, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Outcomes: outcomes}}})
		if len(response.Commands) != 0 {
			t.Fatalf("ack/redispatch: %+v", response)
		}
		var ops []protocol.Operation
		read(t, a.call("GET", "/api/v1/operations", nil, nil, 200), &ops)
		if len(ops) != len(outcomes) {
			t.Fatalf("lost history: %+v", ops)
		}
		for _, want := range outcomes {
			found := false
			for _, got := range ops {
				if got.RequestID == "adopt-outcome:"+host.HostID+":"+want.OperationID {
					found = true
					if got.VMID != want.ID || got.Action != want.Action || got.Status != want.Status || got.Error != want.Error || !got.UpdatedAt.Equal(want.ObservedAt) {
						t.Fatalf("target/history lost: %+v want %+v", got, want)
					}
				}
			}
			if !found {
				t.Fatalf("missing %s", want.OperationID)
			}
		}
	}
	var count int
	if err := a.c.db.QueryRow("SELECT count(*) FROM managed_resources WHERE kind='vm-power'").Scan(&count); err != nil || count != 0 {
		t.Fatalf("executable history: %d %v", count, err)
	}
	var raw string
	if err := a.c.db.QueryRow("SELECT inventory FROM hosts WHERE id=?", host.HostID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var inv protocol.Inventory
	if err := json.Unmarshal([]byte(raw), &inv); err != nil {
		t.Fatal(err)
	}
	if inv.Managed == nil || len(inv.Managed.Outcomes) != len(outcomes) {
		t.Fatalf("power-only observation lost: %s", raw)
	}
	for i, o := range inv.Managed.Outcomes {
		if o.Status != outcomes[i].Status || o.Error != "" || !o.ObservedAt.IsZero() {
			t.Fatalf("not compact: %+v", o)
		}
	}
}
