// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"github.com/nexvirtualization/nex/internal/protocol"
	"testing"
)

func TestClusterRenameCoreAuthorityAndRetry(t *testing.T) {
	l := newTransferLab(t)
	path := "/api/v1/clusters/" + l.master.cluster + "/name"
	old := l.clusterName(t)
	body := map[string]any{"request_id": "rename-one", "name": "Operations cluster", "expected_name": old}
	l.send(&l.master, nil)
	l.a.call("PUT", path, map[string]any{"request_id": "stale", "name": "Operations cluster", "expected_name": "Former name"}, nil, 409)
	cookie := l.a.cookie
	l.a.cookie = nil
	l.a.call("PUT", path, body, nil, 401)
	l.a.cookie = cookie
	csrf := l.a.csrf
	l.a.csrf = ""
	l.a.call("PUT", path, body, nil, 403)
	l.a.csrf = csrf
	for _, name := range []string{"", " ", "bad\nname"} {
		l.a.call("PUT", path, map[string]any{"request_id": "invalid", "name": name, "expected_name": old}, nil, 400)
	}
	var op, replay protocol.Operation
	read(t, l.a.call("PUT", path, body, nil, 202), &op)
	read(t, l.a.call("PUT", path, body, nil, 200), &replay)
	if replay.ID != op.ID || l.clusterName(t) != old {
		t.Fatal("retry changed intent or Controller renamed before Core")
	}
	cmds := l.send(&l.master, nil).Commands
	if len(cmds) != 1 || cmds[0].ClusterRename == nil || cmds[0].ClusterRename.ExpectedName != old {
		t.Fatalf("commands: %+v", cmds)
	}
	l.send(&l.master, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: op.ID, Status: "succeeded"}}
	})
	var status string
	l.a.c.db.QueryRow("SELECT status FROM operations WHERE id=?", op.ID).Scan(&status)
	if status != "needs_attention" || l.clusterName(t) != old {
		t.Fatalf("unproven success: %s", status)
	}
	l.master.inv.Managed.ClusterName = "Operations cluster"
	l.master.inv.Managed.Membership.Name = "Operations cluster"
	l.master.inv.Managed.Membership.Renames = map[string]protocol.ClusterRenameRequest{op.ID: *cmds[0].ClusterRename}
	l.send(&l.master, nil)
	if l.clusterName(t) != "Operations cluster" {
		t.Fatal("Core name not adopted")
	}
	l.a.c.db.QueryRow("SELECT status FROM operations WHERE id=?", op.ID).Scan(&status)
	if status != "succeeded" {
		t.Fatalf("reconciled status %s", status)
	}
	read(t, l.a.call("PUT", path, body, nil, 200), &replay)
	if replay.ID != op.ID {
		t.Fatal("retry after completion created new operation")
	}
	replacement := newClient(t)
	recovered := replacement.enrollWith(protocol.EnrollRequest{Token: replacement.token(replacement.site(), ""), CSRPEM: csr(t), HostID: l.master.id, ClusterID: l.master.cluster, ClusterName: "Operations cluster", Hostname: "core"}, 200)
	if recovered.ClusterID != l.master.cluster || recovered.ClusterName != "Operations cluster" {
		t.Fatal("replacement Controller lost Core cluster identity")
	}
	body["name"] = "Different"
	l.a.call("PUT", path, body, nil, 409)
	l.member.inv.Managed.ClusterName = "Member override"
	l.send(&l.member, nil)
	if l.clusterName(t) != "Operations cluster" {
		t.Fatal("member renamed cluster")
	}
}

// A master report whose cluster name has no membership proving it (Core could not read it, or the
// membership names another master) still carries results and inventory; only the name mirror is skipped.
func TestMasterReportWithoutProvingMembershipIsAcceptedWithoutRename(t *testing.T) {
	l := newTransferLab(t)
	old := l.clusterName(t)
	l.master.inv.Managed.ClusterName = "Unproven name"
	membership := l.master.inv.Managed.Membership
	l.master.inv.Managed.Membership = nil
	l.send(&l.master, nil)
	if l.clusterName(t) != old {
		t.Fatal("cluster renamed without a membership")
	}
	other := *membership
	other.MasterHostID = l.member.id
	l.master.inv.Managed.Membership = &other
	l.send(&l.master, nil)
	if l.clusterName(t) != old {
		t.Fatal("cluster renamed by a membership naming another master")
	}
}

func haPolicy(triggerAction string) map[string]any {
	return map[string]any{"id": "web", "name": "Web", "vm_ids": []string{"vm-a", "vm-b"},
		"triggers": []map[string]any{{"id": "down", "kind": "host-down", "action": map[string]any{"kind": triggerAction}}},
		"return":   map[string]any{"mode": "move-back", "after_minutes": 15},
		"limits":   map[string]any{"max_actions_per_hour": 6}}
}

func (l *joinLab) clusterHA(t *testing.T) clusterHAView {
	t.Helper()
	var out clusterHAView
	read(t, l.a.call("GET", "/api/v1/clusters/"+l.master.cluster+"/ha", nil, nil, 200), &out)
	return out
}

func TestClusterHARelaysToMasterAndReadsItBack(t *testing.T) {
	l := newTransferLab(t)
	path := "/api/v1/clusters/" + l.master.cluster + "/ha"
	policy := map[string]any{"enabled": true, "policies": []any{haPolicy("restart-elsewhere")}, "default_policy_id": "web"}
	body := map[string]any{"request_id": "ha-one", "ha": policy}
	cookie, csrf := l.a.cookie, l.a.csrf
	l.a.cookie = nil
	l.a.call("PUT", path, body, nil, 401)
	l.a.cookie, l.a.csrf = cookie, ""
	l.a.call("PUT", path, body, nil, 403)
	l.a.csrf = csrf
	for _, ha := range []map[string]any{
		{"enabled": true, "policies": []any{haPolicy("restart")}},
		{"enabled": true, "policies": []any{haPolicy("move")}},
		{"enabled": true, "policies": []any{haPolicy("restart-elsewhere")}, "default_policy_id": "missing"},
		{"enabled": true, "policies": []any{map[string]any{"id": "Bad ID"}}},
	} {
		l.a.call("PUT", path, map[string]any{"request_id": "invalid", "ha": ha}, nil, 400)
	}
	l.a.call("PUT", path, map[string]any{"ha": policy}, nil, 400)
	l.a.call("PUT", "/api/v1/clusters/missing/ha", body, nil, 404)
	var op, replay protocol.Operation
	read(t, l.a.call("PUT", path, body, nil, 202), &op)
	read(t, l.a.call("PUT", path, body, nil, 200), &replay)
	if replay.ID != op.ID {
		t.Fatal("retry created a new operation")
	}
	l.a.call("PUT", path, map[string]any{"request_id": "ha-one", "ha": map[string]any{"enabled": false}}, nil, 409)
	if l.clusterHA(t).HA != nil {
		t.Fatal("Controller reported HA before the master did")
	}
	cmds := l.send(&l.master, nil).Commands
	if len(cmds) != 1 || cmds[0].Kind != "cluster-ha" || cmds[0].ClusterHA == nil || cmds[0].ClusterHA.ClusterID != l.master.cluster || len(cmds[0].ClusterHA.HA.Policies) != 1 || cmds[0].ClusterHA.HA.Policies[0].Return.AfterMinutes != 15 {
		t.Fatalf("commands: %+v", cmds)
	}
	l.master.inv.Managed.Membership.HA = &cmds[0].ClusterHA.HA
	l.master.inv.Managed.HARefusals = map[string]string{"vm-c": "its disk is not on shared storage with leases"}
	l.master.inv.Managed.HAStatus = []protocol.HAVMStatus{{VMID: "vm-a", PolicyID: "web", Source: "direct"}}
	l.master.inv.Managed.HAApprovals = []protocol.HAApproval{{ID: "ask-1", VMID: "vm-a", Action: "return", Reason: "host healthy"}}
	l.master.inv.Managed.HAEvents = []protocol.HAEvent{{VMID: "vm-a", Action: "notify", Result: "notified"}}
	l.send(&l.master, nil)
	view := l.clusterHA(t)
	if !view.Authoritative || view.Connection != "fresh" || view.HA == nil || len(view.HA.Policies) != 1 || view.Refusals["vm-c"] == "" || len(view.Status) != 1 || len(view.Approvals) != 1 || len(view.Events) != 1 {
		t.Fatalf("HA view = %+v", view)
	}
	if members := l.members(t); members.ClusterID == "" {
		t.Fatal("members view lost")
	}
}

func TestClusterHAViewStaleMasterIsEmpty(t *testing.T) {
	l := newTransferLab(t)
	l.master.inv.Managed.Membership.HA = &protocol.ClusterHA{Enabled: true}
	l.master.inv.Managed.HAEvents = []protocol.HAEvent{{VMID: "vm-a", Action: "notify", Result: "notified"}}
	l.send(&l.master, nil)
	l.a.c.mu.Lock()
	delete(l.a.c.seen, l.master.id)
	l.a.c.mu.Unlock()
	view := l.clusterHA(t)
	if view.Authoritative || view.HA != nil || view.Refusals == nil || view.Status == nil || view.Approvals == nil || view.Events == nil || len(view.Events) != 0 {
		t.Fatalf("stale HA view = %+v", view)
	}
	var raw map[string]json.RawMessage
	read(t, l.a.call("GET", "/api/v1/clusters/"+l.master.cluster+"/ha", nil, nil, 200), &raw)
	if string(raw["events"]) != "[]" || string(raw["approvals"]) != "[]" || string(raw["status"]) != "[]" || string(raw["refusals"]) != "{}" || string(raw["ha"]) != "null" {
		t.Fatalf("stale HA JSON = %s", raw)
	}
	l.a.call("GET", "/api/v1/clusters/missing/ha", nil, nil, 404)
}

func TestClusterHAApprovalRelay(t *testing.T) {
	l := newTransferLab(t)
	path := "/api/v1/clusters/" + l.master.cluster + "/ha/approvals/ask-1"
	body := map[string]any{"request_id": "approve-one", "approve": true}
	cookie, csrf := l.a.cookie, l.a.csrf
	l.a.cookie = nil
	l.a.call("POST", path, body, nil, 401)
	l.a.cookie, l.a.csrf = cookie, ""
	l.a.call("POST", path, body, nil, 403)
	l.a.csrf = csrf
	l.a.call("POST", path, map[string]any{"approve": true}, nil, 400)
	l.a.call("POST", path, body, nil, 404) // the master reports no such approval yet
	l.master.inv.Managed.HAApprovals = []protocol.HAApproval{{ID: "ask-1", VMID: "vm-a", Action: "move", Reason: "ping failed"}}
	l.send(&l.master, nil)
	var op, replay protocol.Operation
	read(t, l.a.call("POST", path, body, nil, 202), &op)
	read(t, l.a.call("POST", path, body, nil, 200), &replay)
	if replay.ID != op.ID {
		t.Fatal("retry created a new operation")
	}
	l.a.call("POST", path, map[string]any{"request_id": "approve-one", "approve": false}, nil, 409)
	cmds := l.send(&l.master, nil).Commands
	if len(cmds) != 1 || cmds[0].Kind != "cluster-ha-approval" || cmds[0].ClusterHAApproval == nil || cmds[0].ClusterHAApproval.ApprovalID != "ask-1" || !cmds[0].ClusterHAApproval.Approve || cmds[0].ClusterHAApproval.ClusterID != l.master.cluster {
		t.Fatalf("commands: %+v", cmds)
	}
	l.a.c.mu.Lock()
	delete(l.a.c.seen, l.master.id)
	l.a.c.mu.Unlock()
	l.a.call("POST", path, map[string]any{"request_id": "approve-two", "approve": false}, nil, 409)
}

func TestClusterHARefusedWithoutFreshMaster(t *testing.T) {
	l := newTransferLab(t)
	path := "/api/v1/clusters/" + l.master.cluster + "/ha"
	l.a.c.mu.Lock()
	delete(l.a.c.seen, l.master.id)
	l.a.c.mu.Unlock()
	l.a.call("PUT", path, map[string]any{"request_id": "ha-stale", "ha": map[string]any{"enabled": true}}, nil, 409)
}
