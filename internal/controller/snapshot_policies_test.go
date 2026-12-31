// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func snapshotPolicyBody(requestID string) map[string]any {
	return map[string]any{
		"request_id": requestID, "name": "Nightly", "enabled": true, "time_zone": "UTC",
		"rule": map[string]any{"frequency": "daily", "hour": 2}, "vm_ids": []string{"vm-1"}, "keep": 7,
	}
}

func snapshotPolicyMembership(cluster, master string) *protocol.ClusterMembership {
	return &protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master, Generation: 1, Members: []protocol.ClusterMember{
		{HostID: master, Hostname: master, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}}}
}

func TestSnapshotPolicyRoutesRequireAdminAndCSRF(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	base := "/api/v1/clusters/" + cluster + "/snapshot-policies"
	csrf, cookie := a.csrf, a.cookie
	for _, tc := range []struct{ method, path string }{
		{"POST", base}, {"PUT", base + "/pol-1"}, {"POST", base + "/pol-1/pause"}, {"POST", base + "/pol-1/delete"},
	} {
		a.csrf = ""
		a.call(tc.method, tc.path, snapshotPolicyBody("auth-1"), nil, 403)
		a.csrf, a.cookie = csrf, nil
		a.call(tc.method, tc.path, snapshotPolicyBody("auth-1"), nil, 401)
		a.cookie = cookie
	}
	a.cookie = nil
	a.call("GET", base, nil, nil, 401)
}

func TestSnapshotPolicyInvalidInputRefused(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{
		Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Hostname: "core", Managed: hostDefaults(master.HostID)},
	})
	base := "/api/v1/clusters/" + cluster + "/snapshot-policies"
	for name, mutate := range map[string]func(map[string]any){
		"keep zero":     func(b map[string]any) { b["keep"] = 0 },
		"keep 32":       func(b map[string]any) { b["keep"] = 32 },
		"bad time zone": func(b map[string]any) { b["time_zone"] = "Mars/Base" },
		"no request id": func(b map[string]any) { delete(b, "request_id") },
		"no vms":        func(b map[string]any) { b["vm_ids"] = []string{} },
		"unknown field": func(b map[string]any) { b["retention"] = map[string]any{"keep_latest": 1} },
		"expected on create": func(b map[string]any) {
			b["expected_revision"] = 1
		},
	} {
		body := snapshotPolicyBody("invalid-1")
		mutate(body)
		if w := a.call("POST", base, body, nil, 400); w.Code != 400 {
			t.Fatalf("%s: %d", name, w.Code)
		}
	}
	update := snapshotPolicyBody("update-invalid")
	a.call("PUT", base+"/pol-1", update, nil, 400) // expected_revision missing
	update["expected_revision"] = 0
	a.call("PUT", base+"/pol-1", update, nil, 400)
	update["expected_revision"] = 1
	update["keep"] = 40
	a.call("PUT", base+"/pol-1", update, nil, 400)
	a.call("POST", base+"/pol-1/pause", map[string]any{"paused": true}, nil, 400)
	a.call("POST", base+"/pol-1/pause", map[string]any{"request_id": "pol-1", "paused": true}, nil, 400)
	a.call("POST", base+"/pol-1/delete", map[string]any{"request_id": "delete-empty"}, nil, 400)
	a.call("POST", base+"/pol-1/delete", map[string]any{"request_id": "pol-1", "confirmation": "Nightly"}, nil, 400)
	a.call("POST", "/api/v1/clusters/no-such-cluster/snapshot-policies", snapshotPolicyBody("no-cluster"), nil, 404)
}

func TestSnapshotPolicyCommandsQueueToMasterAndReplay(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	cert := certificate(t, master.CertificatePEM)
	a.report(cert, protocol.ReportRequest{
		Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Hostname: "core", Managed: hostDefaults(master.HostID)},
	})
	base := "/api/v1/clusters/" + cluster + "/snapshot-policies"
	type queued struct {
		Operation protocol.Operation `json:"operation"`
	}
	body := snapshotPolicyBody("snap-create")
	body["id"] = "pol-1"
	var created queued
	read(t, a.call("POST", base, body, nil, 202), &created)
	if created.Operation.ID != "snap-create" || created.Operation.Kind != "snapshot-policy-upsert" {
		t.Fatalf("queued create %+v", created.Operation)
	}
	var replayed queued
	read(t, a.call("POST", base, body, nil, 200), &replayed)
	if replayed.Operation.ID != created.Operation.ID {
		t.Fatalf("replay returned %+v, want %+v", replayed.Operation, created.Operation)
	}
	changed := snapshotPolicyBody("snap-create")
	changed["id"] = "pol-1"
	changed["keep"] = 3
	a.call("POST", base, changed, nil, 409)

	update := snapshotPolicyBody("snap-update")
	update["expected_revision"] = 1
	update["keep"] = 5
	a.call("PUT", base+"/pol-1", update, nil, 202)
	a.call("PUT", base+"/pol-2", update, nil, 409) // same request_id, different policy
	a.call("POST", base+"/pol-1/pause", map[string]any{"request_id": "snap-pause", "paused": true}, nil, 202)
	a.call("POST", base+"/pol-1/pause", map[string]any{"request_id": "snap-pause", "paused": true}, nil, 200)
	a.call("POST", base+"/pol-1/pause", map[string]any{"request_id": "snap-pause", "paused": false}, nil, 409)
	del := map[string]any{"request_id": "snap-delete", "confirmation": "Nightly"}
	a.call("POST", base+"/pol-1/delete", del, nil, 202)
	a.call("POST", base+"/pol-1/delete", del, nil, 200)
	a.call("POST", base+"/pol-2/delete", del, nil, 409)
	// Each request is audited under its stable row ID, never the policy's mutable display name.
	var stable, stray int
	a.c.db.QueryRow("SELECT count(*) FROM audit WHERE action LIKE 'snapshot-policy-%' AND resource_id LIKE 'snapshot-policy:%'").Scan(&stable)
	a.c.db.QueryRow("SELECT count(*) FROM audit WHERE action LIKE 'snapshot-policy-%' AND resource_id NOT LIKE 'snapshot-policy:%'").Scan(&stray)
	if stable != 4 || stray != 0 {
		t.Fatalf("snapshot policy audits: %d under a stable ID, %d under a name or policy ID", stable, stray)
	}

	want := map[string]bool{"snapshot-policy-upsert": false, "snapshot-policy-pause": false, "snapshot-policy-delete": false}
	seen := map[string]protocol.Command{}
	for seq := uint64(2); seq < 6 && len(seen) < 4; seq++ {
		for _, command := range a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: seq}).Commands {
			seen[command.OperationID] = command
		}
	}
	for _, command := range seen {
		want[command.Kind] = true
	}
	for kind, ok := range want {
		if !ok {
			t.Fatalf("%s was not delivered to the cluster master", kind)
		}
	}
	if c := seen["snap-create"]; c.SnapshotPolicy == nil || c.SnapshotPolicy.ID != "pol-1" || c.SnapshotPolicy.ClusterID != cluster || c.SnapshotPolicy.Keep != 7 || c.SnapshotPolicy.Revision != 1 || c.SnapshotPolicy.ExpectedRevision != nil {
		t.Fatalf("create command %+v", c.SnapshotPolicy)
	}
	if c := seen["snap-update"]; c.SnapshotPolicy == nil || c.SnapshotPolicy.ExpectedRevision == nil || *c.SnapshotPolicy.ExpectedRevision != 1 || c.SnapshotPolicy.Keep != 5 {
		t.Fatalf("update command %+v", c.SnapshotPolicy)
	}
	if c := seen["snap-pause"]; c.SnapshotPolicy == nil || c.SnapshotPolicy.ID != "pol-1" || !c.SnapshotPolicy.Paused {
		t.Fatalf("pause command %+v", c.SnapshotPolicy)
	}
	if c := seen["snap-delete"]; c.DeleteSnapPolicy == nil || c.DeleteSnapPolicy.PolicyID != "pol-1" || c.DeleteSnapPolicy.Confirmation != "Nightly" {
		t.Fatalf("delete command %+v", c.DeleteSnapPolicy)
	}
}

func TestSnapshotPolicyListReadsReportedInventory(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	cert := certificate(t, master.CertificatePEM)
	base := "/api/v1/clusters/" + cluster + "/snapshot-policies"
	a.call("GET", base, nil, nil, 503) // nothing reported yet
	policy := protocol.SnapshotPolicy{ID: "pol-1", ClusterID: cluster, Name: "Nightly", Enabled: true, TimeZone: "UTC",
		Rule: protocol.BackupScheduleRule{Frequency: "daily", Hour: 2}, VMIDs: []string{"vm-1"}, Keep: 7, Revision: 4}
	a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{
		Membership: snapshotPolicyMembership(cluster, master.HostID), SnapshotPoliciesReported: true,
		SnapshotPolicies: []protocol.SnapshotPolicy{policy},
	}}})
	var listed []protocol.SnapshotPolicy
	read(t, a.call("GET", base, nil, nil, 200), &listed)
	if len(listed) != 1 || listed[0].ID != "pol-1" || listed[0].Revision != 4 || listed[0].Keep != 7 {
		t.Fatalf("listed %+v", listed)
	}
}

// A fresh Controller learns the policies from the master's report alone and keeps them as the
// latest observation; a mismatched cluster or an unreported list is refused.
func TestSnapshotPolicyObservationAdoptedByFreshController(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	cert := certificate(t, master.CertificatePEM)
	policy := protocol.SnapshotPolicy{ID: "pol-1", ClusterID: cluster, Name: "Nightly", Enabled: true, TimeZone: "UTC",
		Rule: protocol.BackupScheduleRule{Frequency: "daily", Hour: 2}, VMIDs: []string{"vm-1"}, Keep: 7, Revision: 1}
	report := func(seq uint64, managed *protocol.ManagedState, status int) {
		managed.Membership = snapshotPolicyMembership(cluster, master.HostID)
		a.call("POST", "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version, Sequence: seq,
			Inventory: &protocol.Inventory{Hostname: "core", Managed: managed}}, cert, status)
	}
	foreign := policy
	foreign.ClusterID = "other-cluster"
	report(1, &protocol.ManagedState{SnapshotPoliciesReported: true, SnapshotPolicies: []protocol.SnapshotPolicy{foreign}}, 400)
	report(2, &protocol.ManagedState{SnapshotPolicies: []protocol.SnapshotPolicy{policy}}, 400)
	bad := policy
	bad.Keep = 99
	report(3, &protocol.ManagedState{SnapshotPoliciesReported: true, SnapshotPolicies: []protocol.SnapshotPolicy{bad}}, 400)
	report(4, &protocol.ManagedState{SnapshotPoliciesReported: true, SnapshotPolicies: []protocol.SnapshotPolicy{policy, policy}}, 400)
	report(5, &protocol.ManagedState{SnapshotPoliciesReported: true, SnapshotPolicies: []protocol.SnapshotPolicy{policy}}, 200)

	var raw string
	if err := a.c.db.QueryRow("SELECT inventory FROM hosts WHERE id=?", master.HostID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var saved protocol.Inventory
	if err := json.Unmarshal([]byte(raw), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Managed == nil || !saved.Managed.SnapshotPoliciesReported || len(saved.Managed.SnapshotPolicies) != 1 || saved.Managed.SnapshotPolicies[0].ID != "pol-1" {
		t.Fatalf("Controller lost the Core snapshot policy observation: %#v", saved.Managed)
	}
}

func TestSnapshotPolicyOutcomeAdoption(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	for i, kind := range []string{"snapshot-policy-upsert", "snapshot-policy-pause", "snapshot-policy-delete"} {
		outcomes := []protocol.ManagedOutcome{{OperationID: "snap-core-" + kind, Kind: kind, ID: "pol-1", Status: "succeeded"}}
		response := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: uint64(i + 1), Inventory: &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Outcomes: outcomes}}})
		if len(response.Commands) != 0 {
			t.Fatalf("%s: adopted outcome was dispatched", kind)
		}
		var status, gotKind string
		if err := a.c.db.QueryRow("SELECT status,kind FROM operations WHERE id=?", adoptedBackupOperationID(host.HostID, "snap-core-"+kind)).Scan(&status, &gotKind); err != nil || status != "succeeded" || gotKind != kind {
			t.Fatalf("%s outcome: %q %q %v", kind, status, gotKind, err)
		}
	}
}
