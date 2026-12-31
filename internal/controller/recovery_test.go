// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// newRecoveryLab is a joined two-host cluster whose master advertises guided recovery.
func newRecoveryLab(t *testing.T) *joinLab {
	t.Helper()
	l := newTransferLab(t)
	l.send(&l.master, nil)
	return l
}

func (l *joinLab) recoveryPath(suffix string) string {
	return "/api/v1/clusters/" + l.master.cluster + "/recovery" + suffix
}

func (l *joinLab) recoveryRound(path string, body any, answer func(protocol.ClusterRequest) protocol.ClusterResult) *httptest.ResponseRecorder {
	l.t.Helper()
	return l.broker(l.a, &l.master, "POST", path, body, answer)
}

func recoveryAnswer(request protocol.ClusterRequest) protocol.ClusterResult {
	return protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "succeeded", ObservedAt: time.Now().UTC()}
}

func labDiscovery() *protocol.RecoveryDiscovery {
	return &protocol.RecoveryDiscovery{
		Repositories: []protocol.RecoveryRepository{{ID: "repo-1", Name: "SAN", Kind: "iscsi", Record: protocol.RecoveryRecordOK, SourceClusterID: "cluster-lost", VMs: 1}},
		VMs:          []protocol.RecoveryVM{{VMID: "vm-1", Name: "web", FormerHost: "node-b.example.com", StorageIDs: []string{"repo-1"}, Status: protocol.RecoveryVMReady}},
		CheckedAt:    time.Now().UTC(),
	}
}

func labPreflight() *protocol.RecoveryPreflight {
	return &protocol.RecoveryPreflight{
		VMs:                  []protocol.RecoveryPreflightVM{{VMID: "vm-1", Name: "web", HostID: "host-1", HostName: "node-a", Checks: []protocol.RecoveryCheck{{Name: "Storage", Status: "passed"}}, Ready: true}},
		PoweredOffHosts:      []string{"node-b.example.com"},
		ConfirmationRequired: true,
		Ready:                true,
		CheckedAt:            time.Now().UTC(),
	}
}

// TestRecoveryDiscoverAndPreflightAreOneRoundTripAndStoreNothing: both answers are the master's
// own, relayed verbatim, and the Controller keeps and queues nothing for either.
func TestRecoveryDiscoverAndPreflightAreOneRoundTripAndStoreNothing(t *testing.T) {
	l := newRecoveryLab(t)
	var discovered struct {
		ClusterID string                     `json:"cluster_id"`
		Discovery protocol.RecoveryDiscovery `json:"discovery"`
	}
	w := l.recoveryRound(l.recoveryPath("/discover"), map[string]any{"storage_ids": []string{"repo-1"}}, func(request protocol.ClusterRequest) protocol.ClusterResult {
		if request.Action != protocol.ClusterRequestRecoveryDiscover || request.HostID != l.master.id || request.ClusterID != l.master.cluster ||
			request.Recovery == nil || !slices.Equal(request.Recovery.StorageIDs, []string{"repo-1"}) {
			t.Errorf("unexpected cluster request: %+v", request)
		}
		result := recoveryAnswer(request)
		result.RecoveryDiscovery = labDiscovery()
		return result
	})
	read(t, w, &discovered)
	if w.Code != 200 || discovered.ClusterID != l.master.cluster || len(discovered.Discovery.VMs) != 1 || discovered.Discovery.VMs[0].FormerHost != "node-b.example.com" ||
		discovered.Discovery.Repositories[0].SourceClusterID != "cluster-lost" {
		t.Fatalf("discovery was not relayed verbatim: %d %s", w.Code, w.Body.String())
	}

	var planned struct {
		Preflight protocol.RecoveryPreflight `json:"preflight"`
	}
	plan := map[string]any{"vms": []map[string]string{{"vm_id": "vm-1", "host_id": "host-1"}}, "network_map": map[string]string{"net-old": "net-new"}, "start": true}
	w = l.recoveryRound(l.recoveryPath("/preflight"), plan, func(request protocol.ClusterRequest) protocol.ClusterResult {
		if request.Action != protocol.ClusterRequestRecoveryPreflight || request.Recovery == nil || len(request.Recovery.VMs) != 1 || request.Recovery.VMs[0].HostID != "host-1" ||
			request.Recovery.NetworkMap["net-old"] != "net-new" || !request.Recovery.Start {
			t.Errorf("unexpected cluster request: %+v", request)
		}
		result := recoveryAnswer(request)
		result.RecoveryPreflight = labPreflight()
		return result
	})
	read(t, w, &planned)
	if w.Code != 200 || !planned.Preflight.Ready || !slices.Equal(planned.Preflight.PoweredOffHosts, []string{"node-b.example.com"}) || planned.Preflight.VMs[0].HostName != "node-a" {
		t.Fatalf("preflight was not relayed verbatim: %d %s", w.Code, w.Body.String())
	}

	var rows, audits int
	if err := l.a.c.db.QueryRow("SELECT count(*) FROM managed_resources").Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("a read-only recovery request stored %d managed rows (%v)", rows, err)
	}
	if err := l.a.c.db.QueryRow("SELECT count(*) FROM audit WHERE action LIKE 'cluster.recover%'").Scan(&audits); err != nil || audits != 0 {
		t.Fatalf("a read-only recovery request wrote %d audit rows (%v)", audits, err)
	}
	if commands := l.send(&l.master, nil).Commands; len(commands) != 0 {
		t.Fatalf("a read-only recovery request queued a command: %+v", commands)
	}
}

// TestRecoveryReadRoutesRefusals: authorization, validation, an old master, a quiet master, Core's
// own refusal and the deadline.
func TestRecoveryReadRoutesRefusals(t *testing.T) {
	l := newRecoveryLab(t)
	cookie, csrf := l.a.cookie, l.a.csrf
	for _, path := range []string{l.recoveryPath("/discover"), l.recoveryPath("/preflight"), l.recoveryPath(""), l.recoveryPath("/cancel")} {
		l.a.cookie = nil
		l.a.call("POST", path, map[string]any{}, nil, 401)
		l.a.cookie, l.a.csrf = cookie, ""
		l.a.call("POST", path, map[string]any{}, nil, 403)
		l.a.csrf = csrf
	}
	l.a.cookie = nil
	l.a.call("GET", l.recoveryPath(""), nil, nil, 401)
	l.a.cookie = cookie

	l.a.call("POST", l.recoveryPath("/discover"), map[string]any{"storage_ids": []string{"repo-1", "repo-1"}}, nil, 400)
	l.a.call("POST", l.recoveryPath("/discover"), map[string]any{"vms": []map[string]string{{"vm_id": "vm-1"}}}, nil, 400)
	l.a.call("POST", l.recoveryPath("/preflight"), map[string]any{}, nil, 400)
	l.a.call("POST", l.recoveryPath("/preflight"), map[string]any{"vms": []map[string]string{{"vm_id": "vm-1"}, {"vm_id": "vm-1"}}}, nil, 400)
	l.a.call("POST", "/api/v1/clusters/no-such-cluster/recovery/discover", map[string]any{}, nil, 404)

	// Core's own sentence is shown verbatim, and an answer that is not the asked-for report is not an answer.
	w := l.recoveryRound(l.recoveryPath("/discover"), map[string]any{}, func(request protocol.ClusterRequest) protocol.ClusterResult {
		result := recoveryAnswer(request)
		result.Status, result.Error = "failed", "guided recovery runs on the cluster master, and this host is not a cluster master whose authority it can write"
		return result
	})
	if w.Code != 409 || !strings.Contains(w.Body.String(), "whose authority it can write") {
		t.Fatalf("Core's refusal = %d %s", w.Code, w.Body.String())
	}
	previous := clusterJoinWait
	clusterJoinWait = 300 * time.Millisecond
	t.Cleanup(func() { clusterJoinWait = previous })
	w = l.recoveryRound(l.recoveryPath("/preflight"), map[string]any{"vms": []map[string]string{{"vm_id": "vm-1"}}}, func(request protocol.ClusterRequest) protocol.ClusterResult {
		result := recoveryAnswer(request)
		result.RecoveryDiscovery = labDiscovery() // not the preflight that was asked for
		return result
	})
	if w.Code != 504 || !strings.Contains(w.Body.String(), "did not answer the recovery preflight before the deadline") {
		t.Fatalf("a wrong answer = %d %s", w.Code, w.Body.String())
	}

	// A quiet master cannot answer, and is refused before the broker waits for it.
	l.forget(&l.master)
	if body := l.a.call("POST", l.recoveryPath("/discover"), map[string]any{}, nil, 409).Body.String(); !strings.Contains(body, "must be online and reporting") {
		t.Fatalf("a quiet master was not refused: %s", body)
	}
}

func TestRecoveryResultValidation(t *testing.T) {
	ok := func(action string, edit func(*protocol.ClusterResult)) bool {
		result := protocol.ClusterResult{RequestID: "r", ClusterID: "c", HostID: "h", Status: "succeeded", ObservedAt: time.Now().UTC()}
		switch action {
		case protocol.ClusterRequestRecoveryDiscover:
			result.RecoveryDiscovery = labDiscovery()
		default:
			result.RecoveryPreflight = labPreflight()
		}
		edit(&result)
		return clusterResultValid(action, result)
	}
	for _, action := range []string{protocol.ClusterRequestRecoveryDiscover, protocol.ClusterRequestRecoveryPreflight} {
		if !ok(action, func(*protocol.ClusterResult) {}) {
			t.Fatalf("%s: a good answer was refused", action)
		}
		if ok(action, func(r *protocol.ClusterResult) { r.RecoveryDiscovery, r.RecoveryPreflight = nil, nil }) {
			t.Fatalf("%s: an empty success was accepted", action)
		}
		if ok(action, func(r *protocol.ClusterResult) {
			r.RecoveryDiscovery, r.RecoveryPreflight = labDiscovery(), labPreflight()
		}) {
			t.Fatalf("%s: both reports were accepted", action)
		}
		if ok(action, func(r *protocol.ClusterResult) { r.Promotion = &protocol.ClusterPromotionVerdict{} }) {
			t.Fatalf("%s: a rider payload was accepted", action)
		}
		if ok(action, func(r *protocol.ClusterResult) { r.Invitation = &protocol.ClusterJoinInvitation{} }) {
			t.Fatalf("%s: an invitation rode along", action)
		}
		if ok(action, func(r *protocol.ClusterResult) { r.Status = "failed" }) {
			t.Fatalf("%s: a failed answer carrying a report was accepted", action)
		}
		if !ok(action, func(r *protocol.ClusterResult) {
			r.Status, r.Error, r.RecoveryDiscovery, r.RecoveryPreflight = "failed", "refused", nil, nil
		}) {
			t.Fatalf("%s: a plain refusal was rejected", action)
		}
		if ok(action, func(r *protocol.ClusterResult) { r.Status, r.Error = "failed", strings.Repeat("x", 5000) }) {
			t.Fatalf("%s: an oversized error was accepted", action)
		}
	}
	if !ok(protocol.ClusterRequestRecoveryDiscover, func(r *protocol.ClusterResult) { r.RecoveryDiscovery.VMs = make([]protocol.RecoveryVM, 1) }) {
		t.Fatal("a discovery with a VM was refused")
	}
	if ok(protocol.ClusterRequestRecoveryDiscover, func(r *protocol.ClusterResult) { r.RecoveryDiscovery.CheckedAt = time.Time{} }) {
		t.Fatal("a discovery with no time was accepted")
	}
}

type recoveryAcceptance struct {
	Operation protocol.Operation `json:"operation"`
}

func recoveryBody(l *joinLab, id string, extra map[string]any) map[string]any {
	body := map[string]any{
		"request_id": id, "confirmation": l.clusterName(l.t),
		"vms":                      []map[string]string{{"vm_id": "vm-b"}, {"vm_id": "vm-a", "host_id": "host-1"}},
		"storage_ids":              []string{"repo-2", "repo-1"},
		"network_map":              map[string]string{"net-old": "net-new"},
		"hosts_powered_off":        true,
		"powered_off_hosts":        []string{"node-c", "node-b"},
		"start":                    true,
		"allow_unrecorded_volumes": []string{"vm-b", "vm-a"},
	}
	for key, value := range extra {
		body[key] = value
	}
	return body
}

// TestRecoverRelaysOneDurableCommandToTheMaster: the operator's confirmation goes, sorted, to the
// cluster master as one durable command; an exact retry is the same operation; Core decides the
// rest.
func TestRecoverRelaysOneDurableCommandToTheMaster(t *testing.T) {
	l := newRecoveryLab(t)
	body := recoveryBody(l, "recover-1", nil)
	var accepted recoveryAcceptance
	w := l.a.call("POST", l.recoveryPath(""), body, nil, 202)
	read(t, w, &accepted)
	if accepted.Operation.Kind != "cluster-recover" || accepted.Operation.HostID != l.master.id || accepted.Operation.Status != "queued" {
		t.Fatalf("unexpected acceptance: %s", w.Body.String())
	}
	commands := l.send(&l.master, nil).Commands
	if len(commands) != 1 || commands[0].Kind != "cluster-recover" || commands[0].Cluster == nil || commands[0].OperationID != accepted.Operation.ID {
		t.Fatalf("the master did not receive the recovery: %+v", commands)
	}
	cluster := commands[0].Cluster
	if cluster.Action != protocol.ClusterCommandRecover || cluster.RequestID != "recover-1" || cluster.Membership.MasterHostID != l.master.id || cluster.Recovery == nil {
		t.Fatalf("unexpected command: %+v", cluster)
	}
	request := cluster.Recovery
	if len(request.VMs) != 2 || request.VMs[0].VMID != "vm-a" || request.VMs[0].HostID != "host-1" || request.VMs[1].VMID != "vm-b" ||
		!slices.Equal(request.StorageIDs, []string{"repo-1", "repo-2"}) || !slices.Equal(request.PoweredOffHosts, []string{"node-b", "node-c"}) ||
		!slices.Equal(request.AllowUnrecordedVolumes, []string{"vm-a", "vm-b"}) || !request.HostsPoweredOff || !request.Start || request.NetworkMap["net-old"] != "net-new" {
		t.Fatalf("the master did not receive the operator's choices, sorted: %+v", request)
	}

	// The same request typed in another order is the same recovery.
	reordered := recoveryBody(l, "recover-1", map[string]any{
		"vms": []map[string]string{{"vm_id": "vm-a", "host_id": "host-1"}, {"vm_id": "vm-b"}}, "powered_off_hosts": []string{"node-b", "node-c"},
	})
	var replay recoveryAcceptance
	read(t, l.a.call("POST", l.recoveryPath(""), reordered, nil, 200), &replay)
	if replay.Operation.ID != accepted.Operation.ID {
		t.Fatalf("an exact retry made a second operation: %+v", replay)
	}
	l.a.call("POST", l.recoveryPath(""), recoveryBody(l, "recover-1", map[string]any{"start": false}), nil, 409)
	var operations, audited int
	if err := l.a.c.db.QueryRow("SELECT count(*) FROM operations WHERE kind='cluster-recover'").Scan(&operations); err != nil || operations != 1 {
		t.Fatalf("%d recovery operations (%v)", operations, err)
	}
	if err := l.a.c.db.QueryRow("SELECT count(*) FROM audit WHERE action='cluster.recover' AND resource_id=?", l.master.cluster).Scan(&audited); err != nil || audited != 1 {
		t.Fatalf("%d audit rows (%v)", audited, err)
	}
}

// TestRecoverRefusalMatrix covers every refusal the Controller is allowed to make: the typed
// cluster name, the shape of the request, an unknown cluster, a master that is quiet or old. The
// power-off confirmation and every ownership proof are Core's to judge.
func TestRecoverRefusalMatrix(t *testing.T) {
	l := newRecoveryLab(t)
	if body := l.a.call("POST", l.recoveryPath(""), recoveryBody(l, "wrong-name", map[string]any{"confirmation": "not-the-cluster"}), nil, 400).Body.String(); !strings.Contains(body, "must be the cluster name") {
		t.Fatalf("a wrong confirmation was not refused: %s", body)
	}
	l.a.call("POST", l.recoveryPath(""), recoveryBody(l, "no-vms", map[string]any{"vms": []map[string]string{}}), nil, 400)
	l.a.call("POST", l.recoveryPath(""), recoveryBody(l, "twice", map[string]any{"vms": []map[string]string{{"vm_id": "vm-a"}, {"vm_id": "vm-a"}}}), nil, 400)
	l.a.call("POST", l.recoveryPath(""), recoveryBody(l, "decision", map[string]any{"allow_unrecorded_volumes": []string{"vm-z"}}), nil, 400)
	l.a.call("POST", l.recoveryPath(""), recoveryBody(l, "settlement", map[string]any{"snapshot_settlements": map[string]string{"vm-a": "maybe"}}), nil, 400)
	l.a.call("POST", l.recoveryPath(""), recoveryBody(l, "hosts", map[string]any{"powered_off_hosts": []string{"node-b", "node-b"}}), nil, 400)
	l.a.call("POST", l.recoveryPath(""), recoveryBody(l, "unconfirmed", map[string]any{"hosts_powered_off": false}), nil, 400)
	l.a.call("POST", l.recoveryPath(""), map[string]any{"confirmation": l.clusterName(t), "vms": []map[string]string{{"vm_id": "vm-a"}}}, nil, 400)
	l.a.call("POST", "/api/v1/clusters/no-such-cluster/recovery", recoveryBody(l, "unknown", nil), nil, 404)

	// Core refuses a confirmation that does not cover the hosts it lists; the Controller cannot
	// know them, so a request with no hosts at all is accepted and judged there.
	l.a.call("POST", l.recoveryPath(""), recoveryBody(l, "no-hosts", map[string]any{"hosts_powered_off": false, "powered_off_hosts": []string{}}), nil, 202)

	l.forget(&l.master)
	if body := l.a.call("POST", l.recoveryPath(""), recoveryBody(l, "quiet", nil), nil, 409).Body.String(); !strings.Contains(body, "must be online and reporting to recover VMs") {
		t.Fatalf("a quiet master was not refused: %s", body)
	}
}

// TestRecoverCancelRelaysOneDurableCommand: the cancel names the recovery it stops and replays by its
// own request_id; whether it is still allowed is Core's word.
func TestRecoverCancelRelaysOneDurableCommand(t *testing.T) {
	l := newRecoveryLab(t)
	body := map[string]any{"request_id": "cancel-1", "recovery_id": "recover-1"}
	var accepted recoveryAcceptance
	read(t, l.a.call("POST", l.recoveryPath("/cancel"), body, nil, 202), &accepted)
	commands := l.send(&l.master, nil).Commands
	if len(commands) != 1 || commands[0].Cluster == nil || commands[0].Cluster.Action != protocol.ClusterCommandRecoverCancel || commands[0].Cluster.RecoveryID != "recover-1" ||
		commands[0].Cluster.Recovery != nil || commands[0].OperationID != accepted.Operation.ID {
		t.Fatalf("the master did not receive the cancel: %+v", commands)
	}
	var replay recoveryAcceptance
	read(t, l.a.call("POST", l.recoveryPath("/cancel"), body, nil, 200), &replay)
	if replay.Operation.ID != accepted.Operation.ID {
		t.Fatalf("an exact retry made a second operation: %+v", replay)
	}
	l.a.call("POST", l.recoveryPath("/cancel"), map[string]any{"request_id": "cancel-1", "recovery_id": "recover-2"}, nil, 409)
	l.a.call("POST", l.recoveryPath("/cancel"), map[string]any{"request_id": "cancel-2"}, nil, 400)
	l.a.call("POST", l.recoveryPath("/cancel"), map[string]any{"recovery_id": "recover-1"}, nil, 400)
	l.a.call("POST", "/api/v1/clusters/no-such-cluster/recovery/cancel", map[string]any{"request_id": "cancel-unknown", "recovery_id": "recover-1"}, nil, 404)
}

// TestRecoveryIsShownFromTheMastersReport: the Controller reads the job from inventory, so a
// Controller with no history of the recovery shows the same job.
func TestRecoveryIsShownFromTheMastersReport(t *testing.T) {
	l := newTransferLab(t)
	type view struct {
		ClusterID string                `json:"cluster_id"`
		Recovery  *protocol.RecoveryJob `json:"recovery"`
	}
	var got view
	l.send(&l.master, nil)
	read(t, l.a.call("GET", l.recoveryPath(""), nil, nil, 200), &got)
	if got.ClusterID != l.master.cluster || got.Recovery != nil {
		t.Fatalf("a master with no recovery = %+v", got)
	}

	now := time.Now().UTC()
	job := &protocol.RecoveryJob{ID: "recover-1", ClusterID: l.master.cluster, State: protocol.RecoveryJobRunning,
		Plan:            protocol.RecoveryPlan{VMs: []protocol.RecoveryVMChoice{{VMID: "vm-a"}}, Start: true},
		PoweredOffHosts: []string{"node-b"}, SourceClusterIDs: []string{"cluster-lost"},
		VMs:       []protocol.RecoveryJobVM{{VMID: "vm-a", Name: "web", HostID: l.master.id, Stage: protocol.RecoveryStageImported}},
		CreatedAt: now, UpdatedAt: now}
	l.master.inv.Managed.Recovery = job
	l.send(&l.master, nil)
	got = view{}
	read(t, l.a.call("GET", l.recoveryPath(""), nil, nil, 200), &got)
	if got.Recovery == nil || got.Recovery.ID != "recover-1" || got.Recovery.State != protocol.RecoveryJobRunning || len(got.Recovery.VMs) != 1 || got.Recovery.VMs[0].Stage != protocol.RecoveryStageImported ||
		got.Recovery.PoweredOffHosts[0] != "node-b" {
		t.Fatalf("the master's recovery was not shown: %+v", got.Recovery)
	}

	// The job is the master's: the next report replaces it, and a finished one stays until another starts.
	job.State, job.VMs[0].Stage = protocol.RecoveryJobFinished, protocol.RecoveryStageStarted
	l.send(&l.master, nil)
	got = view{}
	read(t, l.a.call("GET", l.recoveryPath(""), nil, nil, 200), &got)
	if got.Recovery == nil || got.Recovery.State != protocol.RecoveryJobFinished || got.Recovery.VMs[0].Stage != protocol.RecoveryStageStarted {
		t.Fatalf("the finished recovery = %+v", got.Recovery)
	}

	// A job a host reports malformed is not shown.
	job.VMs[0].Stage = "exploded"
	l.send(&l.master, nil)
	got = view{}
	read(t, l.a.call("GET", l.recoveryPath(""), nil, nil, 200), &got)
	if got.Recovery != nil {
		t.Fatalf("a malformed job was shown: %+v", got.Recovery)
	}
	l.a.call("GET", "/api/v1/clusters/no-such-cluster/recovery", nil, nil, 404)
}
