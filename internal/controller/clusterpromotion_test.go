// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// newPromotionLab is a joined two-host cluster where the member is a promotion candidate: it
// holds a verified replica and advertises the transfer capability.
func newPromotionLab(t *testing.T) *joinLab {
	t.Helper()
	l := newTransferLab(t)
	l.member.inv.Managed.Replica = heldReplica(9, true, "")
	l.send(&l.master, nil)
	l.send(&l.member, nil)
	return l
}

func (l *joinLab) preflightPath() string {
	return "/api/v1/clusters/" + l.master.cluster + "/master/promote/preflight"
}
func (l *joinLab) promotePath() string {
	return "/api/v1/clusters/" + l.master.cluster + "/master/promote"
}

func labVerdict(request protocol.ClusterRequest, canPromote bool) protocol.ClusterResult {
	return protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "succeeded", ObservedAt: time.Now().UTC(),
		Promotion: &protocol.ClusterPromotionVerdict{
			ClusterID: request.ClusterID, CandidateHostID: request.HostID, OldMasterHostID: "core-gone",
			AuthorityGeneration: 9, CanPromote: canPromote, FenceHostIDs: []string{"core-gone"},
			Checks: []protocol.ClusterPromotionCheck{
				{Name: "replica-integrity", Status: "passed"},
				{Name: "old-master-exclusion", Status: "unknown", Reason: "Core cannot see whether cluster host core-gone is powered off; power it off, then confirm it to promote this host", Hosts: []string{"core-gone"}},
			},
			ObservedAt: time.Now().UTC(),
		}}
}

func (l *joinLab) preflight(h *joinHost, body any, answer func(protocol.ClusterRequest) protocol.ClusterResult) *httptest.ResponseRecorder {
	l.t.Helper()
	return l.broker(l.a, h, "POST", l.preflightPath(), body, answer)
}

type preflightResponse struct {
	HostID    string                            `json:"host_id"`
	Promotion *protocol.ClusterPromotionVerdict `json:"promotion"`
}

type promotionAcceptance struct {
	HostID    string             `json:"host_id"`
	Action    string             `json:"action"`
	Operation protocol.Operation `json:"operation"`
}

// With the master offline, the candidate answers preflight in one report.
// The Controller must not store the verdict.
func TestPromotionPreflightIsOneRoundTripAndStoresNothing(t *testing.T) {
	l := newPromotionLab(t)
	// The master is the host that died. That is the point, so it must not block anything.
	l.forget(&l.master)
	var got preflightResponse
	read(t, l.preflight(&l.member, map[string]string{"host_id": l.member.id}, func(request protocol.ClusterRequest) protocol.ClusterResult {
		if request.Action != "promotion-preflight" || request.HostID != l.member.id || request.ClusterID != l.master.cluster || request.MemberHostID != "" {
			t.Errorf("unexpected cluster request: %+v", request)
		}
		return labVerdict(request, false)
	}), &got)
	if got.HostID != l.member.id || got.Promotion == nil || got.Promotion.CandidateHostID != l.member.id || len(got.Promotion.Checks) != 2 {
		t.Fatalf("verdict was not relayed verbatim: %+v", got)
	}
	if got.Promotion.Checks[1].Status != "unknown" || len(got.Promotion.FenceHostIDs) != 1 {
		t.Fatalf("an unproved exclusion must not be reported as passed: %+v", got.Promotion.Checks[1])
	}
	// Nothing was journalled, audited or queued: a preflight changes nothing.
	var rows, audits int
	if err := l.a.c.db.QueryRow("SELECT count(*) FROM managed_resources").Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("a preflight stored %d managed rows (%v)", rows, err)
	}
	if err := l.a.c.db.QueryRow("SELECT count(*) FROM audit WHERE action='cluster.promote'").Scan(&audits); err != nil || audits != 0 {
		t.Fatalf("a preflight wrote %d cluster audit rows (%v)", audits, err)
	}
	if commands := l.send(&l.member, nil).Commands; len(commands) != 0 {
		t.Fatalf("a preflight queued a command: %+v", commands)
	}
}

// TestPromotionPreflightDeadlineAndRefusals: the candidate is the host that must be fresh,
// capable and not already the master; the deadline is honest about who did not answer.
func TestPromotionPreflightDeadlineAndRefusals(t *testing.T) {
	l := newPromotionLab(t)
	previous := clusterJoinWait
	clusterJoinWait = 300 * time.Millisecond
	t.Cleanup(func() { clusterJoinWait = previous })

	w := l.preflight(&l.member, map[string]string{"host_id": l.member.id}, nil)
	if w.Code != 504 || !strings.Contains(w.Body.String(), "the host chosen as the new master did not answer in time") {
		t.Fatalf("deadline answer: %d %s", w.Code, w.Body.String())
	}
	l.a.call("POST", l.preflightPath(), map[string]string{"host_id": ""}, nil, 400)
	l.a.call("POST", "/api/v1/clusters/no-such-cluster/master/promote/preflight", map[string]string{"host_id": l.member.id}, nil, 404)
	l.a.call("POST", l.preflightPath(), map[string]string{"host_id": "no-such-host"}, nil, 404)
	// A host of another cluster answers as an unknown one, so the route reveals no host outside it.
	elsewhere := l.a.enroll(l.a.token(l.a.site(), ""), csr(t)).HostID
	l.a.call("POST", l.preflightPath(), map[string]string{"host_id": elsewhere}, nil, 404)
	if body := l.a.call("POST", l.preflightPath(), map[string]string{"host_id": l.master.id}, nil, 409).Body.String(); !strings.Contains(body, "already the cluster master") {
		t.Fatalf("the recorded master was not refused: %s", body)
	}
	// A candidate that is not reporting cannot answer, and is refused before anything is
	// relayed to it.
	l.forget(&l.member)
	if body := l.a.call("POST", l.preflightPath(), map[string]string{"host_id": l.member.id}, nil, 409).Body.String(); !strings.Contains(body, "must be online and reporting to answer a preflight") {
		t.Fatalf("a quiet candidate was not refused: %s", body)
	}
}

// TestPromoteRelaysOneCommandToTheCandidate is the whole relay: one durable command, sent to
// the candidate rather than the master, carrying the operator's acknowledgement and nothing
// else. The master is not told anything; it is gone.
func TestPromoteRelaysOneCommandToTheCandidate(t *testing.T) {
	l := newPromotionLab(t)
	l.forget(&l.master)
	body := map[string]any{"request_id": "promote-1", "host_id": l.member.id, "confirmation": l.clusterName(t), "fence_confirmed": true, "fence_host_ids": []string{l.master.id}}
	var accepted promotionAcceptance
	read(t, l.a.call("POST", l.promotePath(), body, nil, 202), &accepted)
	if accepted.HostID != l.member.id || accepted.Action != "promote" || accepted.Operation.Kind != "cluster-promote" || accepted.Operation.HostID != l.member.id {
		t.Fatalf("unexpected acceptance: %+v", accepted)
	}
	commands := l.send(&l.member, nil).Commands
	if len(commands) != 1 || commands[0].Kind != "cluster-promote" || commands[0].Cluster == nil {
		t.Fatalf("the candidate did not receive the promotion: %+v", commands)
	}
	cmd := commands[0].Cluster
	if cmd.Action != "promote" || cmd.MemberHostID != l.member.id || cmd.RequestID != "promote-1" || !cmd.FenceConfirmed {
		t.Fatalf("unexpected command: %+v", cmd)
	}
	// No membership is composed here: the candidate reads the replica it already holds.
	if cmd.Membership.MasterHostID != "" || cmd.Membership.Members != nil || cmd.ExpectedVersion != 0 {
		t.Fatalf("the Controller composed cluster state: %+v", cmd.Membership)
	}
	if err := cmd.Valid(); err != nil {
		t.Fatalf("delivered command is invalid: %v", err)
	}
	var replay promotionAcceptance
	read(t, l.a.call("POST", l.promotePath(), body, nil, 200), &replay)
	if replay.Operation.ID != accepted.Operation.ID {
		t.Fatalf("exact retry made a second operation: %+v", replay)
	}
	changed := map[string]any{"request_id": "promote-1", "host_id": l.master.id, "confirmation": l.clusterName(t), "fence_confirmed": true, "fence_host_ids": []string{l.master.id}}
	l.a.call("POST", l.promotePath(), changed, nil, 409)
	var rows int
	if err := l.a.c.db.QueryRow("SELECT count(*) FROM managed_resources WHERE kind='cluster-promote'").Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("expected exactly one stored promotion row, got %d (%v)", rows, err)
	}
	var audited int
	if err := l.a.c.db.QueryRow("SELECT count(*) FROM audit WHERE action='cluster.promote' AND resource_id=?", l.master.cluster).Scan(&audited); err != nil || audited != 1 {
		t.Fatalf("promotion audit rows: %d (%v)", audited, err)
	}
}

// TestPromoteRefusalMatrix covers every refusal the Controller is allowed to make, and the
// one it must never make: it does not judge the old cluster master.
func TestPromoteRefusalMatrix(t *testing.T) {
	l := newPromotionLab(t)
	name := l.clusterName(t)
	base := func(extra map[string]any) map[string]any {
		body := map[string]any{"request_id": "refuse-" + randomSuffix(extra), "host_id": l.member.id, "confirmation": name, "fence_confirmed": true, "fence_host_ids": []string{l.master.id}}
		for k, v := range extra {
			body[k] = v
		}
		return body
	}
	if body := l.a.call("POST", l.promotePath(), base(map[string]any{"confirmation": "not-the-cluster"}), nil, 400).Body.String(); !strings.Contains(body, "must be the cluster name") {
		t.Fatalf("a wrong confirmation was not refused: %s", body)
	}
	if body := l.a.call("POST", l.promotePath(), base(map[string]any{"fence_confirmed": false}), nil, 400).Body.String(); !strings.Contains(body, "hosts this cluster reports are powered off") {
		t.Fatalf("a missing acknowledgement was not refused: %s", body)
	}
	l.a.call("POST", l.promotePath(), map[string]any{"host_id": l.member.id, "confirmation": name, "fence_confirmed": true, "fence_host_ids": []string{l.master.id}}, nil, 400)
	l.a.call("POST", "/api/v1/clusters/no-such-cluster/master/promote", base(nil), nil, 404)
	l.a.call("POST", l.promotePath(), base(map[string]any{"host_id": "no-such-host"}), nil, 404)
	if body := l.a.call("POST", l.promotePath(), base(map[string]any{"host_id": l.master.id}), nil, 409).Body.String(); !strings.Contains(body, "already the cluster master") {
		t.Fatalf("the recorded master was not refused: %s", body)
	}

	// The old master answering the Controller is not evidence about the cluster network, so a
	// promotion is accepted while it is perfectly fresh here: Core probes it and refuses.
	l.a.call("POST", l.promotePath(), base(map[string]any{"request_id": "master-fresh"}), nil, 202)

	// A candidate whose own membership names it master is already the master.
	// At the same generation as the mirrored one, so this is a claim, not evidence: the
	// cluster row does not move and the refusal is about what the candidate itself says.
	l.member.inv.Managed.Membership = l.transferMembership(2, l.member.id)
	l.send(&l.member, nil)
	if body := l.a.call("POST", l.promotePath(), base(map[string]any{"request_id": "self-master"}), nil, 409).Body.String(); !strings.Contains(body, "already the cluster master") {
		t.Fatalf("a self-declared master was not refused: %s", body)
	}
	// A candidate that is a member but not ready cannot be promoted.
	notReady := l.transferMembership(2, l.master.id)
	notReady.Members[1].Status = "pending"
	l.member.inv.Managed.Membership = notReady
	l.send(&l.member, nil)
	if body := l.a.call("POST", l.promotePath(), base(map[string]any{"request_id": "not-ready"}), nil, 409).Body.String(); !strings.Contains(body, "only a ready member of this cluster can be promoted") {
		t.Fatalf("a pending member was not refused: %s", body)
	}
	// A candidate that has not reported a membership at all says so honestly.
	l.member.inv.Managed.Membership = nil
	l.send(&l.member, nil)
	if body := l.a.call("POST", l.promotePath(), base(map[string]any{"request_id": "no-membership"}), nil, 409).Body.String(); !strings.Contains(body, "has not reported its cluster membership") {
		t.Fatalf("an unreported membership was not refused: %s", body)
	}
	// Freshness is about the candidate.
	l.member.inv.Managed.Membership = l.transferMembership(2, l.master.id)
	l.send(&l.member, nil)
	l.forget(&l.member)
	if body := l.a.call("POST", l.promotePath(), base(map[string]any{"request_id": "quiet"}), nil, 409).Body.String(); !strings.Contains(body, "must be online and reporting to be promoted") {
		t.Fatalf("a quiet candidate was not refused: %s", body)
	}
}

// randomSuffix keeps each refusal on its own request_id without inventing a counter.
func randomSuffix(extra map[string]any) string {
	if id, ok := extra["request_id"].(string); ok {
		return id
	}
	return random()
}

// TestPromotionRefusalFromCoreIsSurfacedVerbatim: Core's own sentence arrives on the
// operation and is shown where the operator acted, unrewritten.
func TestPromotionRefusalFromCoreIsSurfacedVerbatim(t *testing.T) {
	l := newPromotionLab(t)
	var accepted promotionAcceptance
	read(t, l.a.call("POST", l.promotePath(), map[string]any{"request_id": "async-1", "host_id": l.member.id, "confirmation": l.clusterName(t), "fence_confirmed": true, "fence_host_ids": []string{l.master.id}}, nil, 202), &accepted)
	commands := l.send(&l.member, nil).Commands
	if len(commands) != 1 {
		t.Fatalf("candidate did not receive the command: %+v", commands)
	}
	refusal := "the cluster master " + l.master.id + " is reachable and holds this cluster's authority; change the cluster master with a planned master change instead of promoting"
	l.send(&l.member, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: commands[0].OperationID, Status: "failed", Error: refusal, ObservedAt: time.Now().UTC()}}
	})
	last := l.members(t).LastPromotion
	if last == nil || last.OperationID != accepted.Operation.ID || last.Action != "promote" || last.Error != refusal || last.Conflict || last.Retryable {
		t.Fatalf("Core's refusal was not surfaced verbatim: %+v", last)
	}
}

func TestPromotionOperationRecoversAfterCoreCompletes(t *testing.T) {
	l := newPromotionLab(t)
	var accepted promotionAcceptance
	read(t, l.a.call("POST", l.promotePath(), map[string]any{"request_id": "recover-promote", "host_id": l.member.id, "confirmation": l.clusterName(t), "fence_confirmed": true, "fence_host_ids": []string{l.master.id}}, nil, 202), &accepted)
	if commands := l.send(&l.member, nil).Commands; len(commands) != 1 || commands[0].OperationID != accepted.Operation.ID {
		t.Fatalf("promotion command = %+v", commands)
	}
	operation := func() protocol.Operation {
		var operations []protocol.Operation
		read(t, l.a.call("GET", "/api/v1/operations", nil, nil, 200), &operations)
		for _, candidate := range operations {
			if candidate.ID == accepted.Operation.ID {
				return candidate
			}
		}
		t.Fatalf("promotion operation %s missing", accepted.Operation.ID)
		return protocol.Operation{}
	}
	l.send(&l.member, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: accepted.Operation.ID, Status: "needs_attention", Error: "temporary fencer failure", ObservedAt: time.Now().UTC()}}
	})
	if got := operation(); got.Status != "needs_attention" {
		t.Fatalf("interrupted promotion = %+v", got)
	}
	l.send(&l.member, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: accepted.Operation.ID, Status: "succeeded", ObservedAt: time.Now().UTC()}}
	})
	if got := operation(); got.Status != "succeeded" || got.Error != "" {
		t.Fatalf("recovered promotion = %+v", got)
	}
}

func TestPromotionMembershipConflictIsMarkedConflict(t *testing.T) {
	l := newPromotionLab(t)
	var accepted promotionAcceptance
	read(t, l.a.call("POST", l.promotePath(), map[string]any{"request_id": "async-conflict", "host_id": l.member.id, "confirmation": l.clusterName(t), "fence_confirmed": true, "fence_host_ids": []string{l.master.id}}, nil, 202), &accepted)
	commands := l.send(&l.member, nil).Commands
	if len(commands) != 1 {
		t.Fatalf("candidate did not receive the command: %+v", commands)
	}
	refusal := clusterPromotionConflicts[0]
	l.send(&l.member, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: commands[0].OperationID, Status: "failed", Error: refusal, ObservedAt: time.Now().UTC()}}
	})
	last := l.members(t).LastPromotion
	if last == nil || last.OperationID != accepted.Operation.ID || last.Error != refusal || !last.Conflict {
		t.Fatalf("membership conflict was not marked: %+v", last)
	}
}

// TestPromotionProjectionShowsMemberOwnReportsWithAStaleMaster checks that each member
// keeps its own report: choosing a promotion candidate means reading each surviving member's
// own report, and the master is the host that is gone.
func TestPromotionProjectionShowsMemberOwnReportsWithAStaleMaster(t *testing.T) {
	l := newPromotionLab(t)
	// The master's membership records each host's own watchdog report, which is master-derived.
	membership := l.transferMembership(2, l.master.id)
	membership.Members[0].Watchdog = &protocol.ClusterHostWatchdog{Kind: "hardware", Device: "/dev/watchdog0", TimeoutSeconds: 60}
	l.master.inv.Managed.Membership, l.member.inv.Managed.Membership = membership, membership
	l.member.inv.Checks = []protocol.Check{{Name: "cluster-restricted", Status: "failed", ObservedAt: time.Now().UTC(), Error: "this cluster master has not confirmed its authority since it restarted"}}
	l.member.inv.Managed.Restricted = &protocol.ClusterRestrictedStatus{Reason: "this cluster master has not confirmed its authority since it restarted", Since: time.Now().UTC(), Conflicts: []string{"vm-7"}, ObservedAt: time.Now().UTC()}
	l.member.inv.Managed.Promotion = &protocol.ClusterPromotionStatus{OperationID: "op-1", Stage: "activate", Status: "pending", ObservedAt: time.Now().UTC()}
	l.send(&l.master, nil)
	l.send(&l.member, nil)

	fresh := l.memberView(t, l.member.id)
	master := l.memberView(t, l.master.id)
	if master.Watchdog == nil || master.Watchdog.Kind != "hardware" {
		t.Fatalf("the master's watchdog report was not projected: %+v", master.Watchdog)
	}
	if fresh.Restricted == nil || len(fresh.Restricted.Conflicts) != 1 {
		t.Fatalf("member-own fields missing with a fresh master: %+v", fresh)
	}
	view := l.members(t)
	if view.Promotion == nil || view.Promotion.HostID != l.member.id || view.Promotion.Stage != "activate" {
		t.Fatalf("the candidate's promotion was not projected: %+v", view.Promotion)
	}

	// Now the master goes away. Everything it observes becomes unknown; everything the
	// member reports about itself stays.
	l.forget(&l.master)
	view = l.members(t)
	if view.Authoritative || view.Promotion == nil || view.Promotion.Stage != "activate" {
		t.Fatalf("a quiet master erased the candidate's promotion: %+v", view)
	}
	stale := l.memberView(t, l.member.id)
	if stale.Restricted == nil || stale.Restricted.Reason == "" || stale.Restricted.Conflicts[0] != "vm-7" {
		t.Fatalf("a quiet master erased the member's own restriction: %+v", stale.Restricted)
	}
	restricted := false
	for _, check := range stale.Checks {
		if check.Name == "cluster-restricted" {
			restricted = check.Status == "failed"
		}
	}
	if !restricted {
		t.Fatalf("a quiet master erased the member's own checks: %+v", stale.Checks)
	}
	if stale.Replica == nil || stale.Replica.Generation != 9 || !stale.Replica.Verified {
		t.Fatalf("a quiet master erased the member's own replica: %+v", stale.Replica)
	}
	// Master-derived halves are unknown, and no state is claimed that needs the master.
	if stale.Replica.AcknowledgedGeneration != 0 || stale.Replica.AcknowledgedAt != "" || stale.Replica.State != "unknown" {
		t.Fatalf("a quiet master's observation was reported as present truth: %+v", stale.Replica)
	}
	if stale.Status != "unknown" || stale.Maintenance != nil || stale.Watchdog != nil {
		t.Fatalf("master-derived fields survived a quiet master: %+v", stale)
	}
	// A member that is not reporting either says nothing at all.
	l.forget(&l.member)
	quiet := l.memberView(t, l.member.id)
	if quiet.Restricted != nil || len(quiet.Checks) != 0 || (quiet.Replica != nil && quiet.Replica.Generation != 0) {
		t.Fatalf("a quiet member still reported for itself: %+v", quiet)
	}
}

// A promotion requires a higher membership generation, just like a planned transfer.
// Later reports from the fenced master at the old generation cannot reverse it.
func TestPromotedMasterIsAdoptedAndTheFencedOldMasterCannotFlapIt(t *testing.T) {
	l := newPromotionLab(t)
	recorded := func() string {
		var master string
		if err := l.a.c.db.QueryRow("SELECT master_host_id FROM clusters WHERE id=?", l.master.cluster).Scan(&master); err != nil {
			t.Fatal(err)
		}
		return master
	}
	promoted := l.transferMembership(3, l.member.id)
	l.member.inv.Managed.Membership = promoted
	l.member.inv.Managed.Authority = labAuthority(10)
	l.send(&l.member, nil)
	if recorded() != l.member.id {
		t.Fatalf("the promotion was not adopted: %s", recorded())
	}
	// The fenced old master powers back on still believing it is master, at the generation
	// it was fenced at. It is not newer, so it changes nothing, and it is restricted.
	l.master.inv.Managed.Restricted = &protocol.ClusterRestrictedStatus{Reason: "this host's cluster authority was superseded by another master; it starts no shared-storage guest and writes no cluster authority until it has rejoined and reconciled", Since: time.Now().UTC(), ObservedAt: time.Now().UTC()}
	for i := 0; i < 3; i++ {
		l.send(&l.master, nil)
		if recorded() != l.member.id {
			t.Fatalf("a stale old master flapped the cluster row: %s", recorded())
		}
	}
	view := l.members(t)
	// The old master claims mastery at a strictly lower generation, which is not a rival
	// claim at all: the cluster simply moved on without it.
	if view.MasterHostID != l.member.id || len(view.MasterConflict) != 0 {
		t.Fatalf("the promoted master was not the recorded one: %+v", view)
	}
	old := l.memberView(t, l.master.id)
	if old.Restricted == nil || !strings.Contains(old.Restricted.Reason, "superseded by another master") {
		t.Fatalf("the restricted old master was not projected with its reason: %+v", old.Restricted)
	}
}

// TestPromotionSurvivesAControllerReplacement: the Controller is a relay. Reopened from the
// same database mid-promotion it knows nothing, and re-projects the promotion from the
// hosts' next reports.
func TestPromotionSurvivesAControllerReplacement(t *testing.T) {
	l := newPromotionLab(t)
	read(t, l.a.call("POST", l.promotePath(), map[string]any{"request_id": "survive-1", "host_id": l.member.id, "confirmation": l.clusterName(t), "fence_confirmed": true, "fence_host_ids": []string{l.master.id}}, nil, 202), &promotionAcceptance{})
	l.member.inv.Managed.Promotion = &protocol.ClusterPromotionStatus{OperationID: "op-1", Stage: "activate", Status: "pending", ObservedAt: time.Now().UTC()}
	l.send(&l.member, nil)
	cfg := l.a.c.cfg
	if err := l.a.c.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	l.a.c = reopened
	if view := l.members(t); view.Promotion != nil {
		t.Fatalf("a reopened Controller claimed to know the promotion: %+v", view.Promotion)
	}
	l.send(&l.member, nil)
	view := l.members(t)
	if view.Promotion == nil || view.Promotion.Stage != "activate" || view.Promotion.HostID != l.member.id {
		t.Fatalf("the reopened Controller did not re-project the promotion: %+v", view.Promotion)
	}
	commands := l.send(&l.member, nil).Commands
	if len(commands) != 1 || commands[0].Kind != "cluster-promote" {
		t.Fatalf("the durable command did not survive the replacement: %+v", commands)
	}
	var rows int
	if err := l.a.c.db.QueryRow("SELECT count(*) FROM managed_resources WHERE kind='cluster-promote'").Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("expected exactly one stored promotion row, got %d (%v)", rows, err)
	}
}
