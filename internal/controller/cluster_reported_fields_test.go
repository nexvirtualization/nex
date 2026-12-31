// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// rawMembers reads generic JSON to distinguish missing fields from Go zero values.
func (l *joinLab) rawMembers(t *testing.T) map[string]any {
	t.Helper()
	out := map[string]any{}
	if err := json.Unmarshal(l.a.call("GET", "/api/v1/clusters/"+l.master.cluster+"/members", nil, nil, 200).Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func rawMember(t *testing.T, view map[string]any, host string) map[string]any {
	t.Helper()
	members, _ := view["members"].([]any)
	for _, entry := range members {
		row, _ := entry.(map[string]any)
		if row["host_id"] == host {
			return row
		}
	}
	t.Fatalf("no member row for %s: %+v", host, view)
	return nil
}

// Forward Core's transfer, promotion and restriction fields unchanged so the UI
// never has to infer state from stage names or error messages.
func TestClusterMembersReportsCoreOwnedTransferAndRestrictionFields(t *testing.T) {
	l := newTransferLab(t)
	now := time.Now().UTC()
	l.master.inv.Managed.Transfer = &protocol.ClusterTransferStatus{OperationID: "op-1", Action: "promote", Role: "source", TargetHostID: l.member.id, Stage: "freeze", Status: "pending", Frozen: true, Cancellable: true, HandedOff: true, AuthorityGeneration: 9, ObservedAt: now}
	l.member.inv.Managed.Transfer = &protocol.ClusterTransferStatus{OperationID: "op-1", Action: "promote", Role: "target", TargetHostID: l.member.id, Stage: "activate", Status: "pending", Cancellable: true, AuthorityGeneration: 9, ObservedAt: now}
	l.member.inv.Managed.Restricted = &protocol.ClusterRestrictedStatus{Kind: "superseded", Reason: "this host's cluster authority was superseded by another master", Since: now, Conflicts: []string{"vm-7"}, ObservedAt: now}
	l.member.inv.Managed.Promotion = &protocol.ClusterPromotionStatus{OperationID: "op-2", Stage: "activate", Status: "pending", Cancellable: false, ObservedAt: now,
		Verdict: &protocol.ClusterPromotionVerdict{ClusterID: l.master.cluster, CandidateHostID: l.member.id, OldMasterHostID: l.master.id, AuthorityGeneration: 9,
			CanPromote: false, ReadyToFence: true, FenceHostIDs: []string{l.master.id}, ObservedAt: now}}
	l.send(&l.master, nil)
	l.send(&l.member, nil)

	view := l.rawMembers(t)
	transfer, _ := view["transfer"].(map[string]any)
	if transfer == nil || transfer["cancellable"] != true {
		t.Fatalf("the master's own cancellable flag did not reach the client: %+v", view["transfer"])
	}
	// handed_off is the source's own answer to "has the authority already moved?", and the
	// resume gate reads it instead of matching Core's sentence, so it must arrive verbatim
	// and be present on a target that never sets it.
	if transfer["handed_off"] != true {
		t.Fatalf("the master's own handed_off flag did not reach the client: %+v", view["transfer"])
	}
	member := rawMember(t, view, l.member.id)
	memberTransfer, _ := member["transfer"].(map[string]any)
	if memberTransfer == nil || memberTransfer["cancellable"] != true {
		t.Fatalf("the member's own cancellable flag did not reach the client: %+v", member["transfer"])
	}
	if got, ok := memberTransfer["handed_off"]; !ok || got != false {
		t.Fatalf("the target's handed_off flag = %v (present %v), want false and present: %+v", got, ok, memberTransfer)
	}
	restricted, _ := member["restricted"].(map[string]any)
	if restricted == nil || restricted["kind"] != "superseded" {
		t.Fatalf("the restriction kind did not reach the client: %+v", member["restricted"])
	}
	promotion, _ := view["promotion"].(map[string]any)
	if promotion == nil || promotion["host_id"] != l.member.id {
		t.Fatalf("the candidate's promotion was not projected: %+v", view["promotion"])
	}
	// Core reports false explicitly so the UI can distinguish it from a missing flag.
	if _, ok := promotion["cancellable"]; ok && promotion["cancellable"] != false {
		t.Fatalf("the promotion's cancellable flag was rewritten: %+v", promotion["cancellable"])
	}
	verdict, _ := promotion["verdict"].(map[string]any)
	if verdict == nil {
		t.Fatalf("the promotion verdict was not projected: %+v", promotion)
	}
	for field, want := range map[string]any{
		"ready_to_fence": true,
		"can_promote":    false,
	} {
		if got, ok := verdict[field]; !ok || got != want {
			t.Fatalf("verdict %s = %v (present %v), want %v", field, got, ok, want)
		}
	}
	l.member.inv.Managed.Promotion.Cancellable = true
	l.send(&l.member, nil)
	promotion, _ = l.rawMembers(t)["promotion"].(map[string]any)
	if promotion["cancellable"] != true {
		t.Fatalf("the promotion's reported cancellable flag was not mirrored: %+v", promotion)
	}
}

// TestPromotionPreflightReportsTheWholeFenceVerdict: the preflight body is the candidate's
// verdict verbatim, including the field that tells the UI to offer the power-off confirmation.
func TestPromotionPreflightReportsTheWholeFenceVerdict(t *testing.T) {
	l := newPromotionLab(t)
	l.forget(&l.master)
	w := l.preflight(&l.member, map[string]string{"host_id": l.member.id}, func(request protocol.ClusterRequest) protocol.ClusterResult {
		result := labVerdict(request, false)
		result.Promotion.ReadyToFence = true
		return result
	})
	body := map[string]any{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	verdict, _ := body["promotion"].(map[string]any)
	if verdict == nil || verdict["ready_to_fence"] != true {
		t.Fatalf("the preflight did not relay the verdict fields: %+v", body["promotion"])
	}
}

// The stale-master banner uses the host's last_seen without storing a separate timestamp.
func TestClusterMembersReportsWhenTheMasterLastReported(t *testing.T) {
	l := newTransferLab(t)
	view := l.members(t)
	seen, err := time.Parse(time.RFC3339, view.MasterSeenAt)
	if err != nil || time.Since(seen) > time.Minute {
		t.Fatalf("master_seen_at = %q (%v)", view.MasterSeenAt, err)
	}
	// It is the last report, not the freshness verdict: a master that has gone quiet still
	// says when it was last heard from.
	l.forget(&l.master)
	if quiet := l.members(t); quiet.MasterConnection != "stale" || quiet.MasterSeenAt != view.MasterSeenAt {
		t.Fatalf("a quiet master lost its last-seen stamp: %+v", quiet)
	}
	// A host that has never reported has no stamp at all.
	if got := hostSeenAt(""); got != "" {
		t.Fatalf("a host that never reported claimed a last-seen of %q", got)
	}
}

// TestClusterMemberChecksIncludeTheTransferCheck: hosts report cluster-authority-transfer like
// the other cluster checks, so it belongs in the same column. The order is the client
// contract, so this pins it.
func TestClusterMemberChecksIncludeTheTransferCheck(t *testing.T) {
	l := newTransferLab(t)
	l.member.inv.Checks = []protocol.Check{
		{Name: "cluster-authority-transfer", Status: "failed", Error: "this host has not re-pointed at the new cluster master", ObservedAt: time.Now().UTC()},
		{Name: "cluster-vm-cpu", Status: "degraded", Error: "web uses a CPU other hosts don't support. Shut it down and start it again to fix.", ObservedAt: time.Now().UTC()},
	}
	l.send(&l.member, nil)
	checks := l.memberView(t, l.member.id).Checks
	want := []string{"cluster-storage-reconciliation", "cluster-network-reconciliation", "cluster-authority-replica", "cluster-restricted", "cluster-promotion", "cluster-authority-transfer", "cluster-vm-cpu"}
	if len(checks) != len(want) {
		t.Fatalf("member checks: %+v", checks)
	}
	for i, name := range want {
		if checks[i].Name != name {
			t.Fatalf("check %d is %q, want %q: %+v", i, checks[i].Name, name, checks)
		}
	}
	transfer, cpu := checks[len(checks)-2], checks[len(checks)-1]
	if transfer.Status != "failed" || transfer.Detail != "this host has not re-pointed at the new cluster master" {
		t.Fatalf("the transfer check was not projected from the host's own report: %+v", transfer)
	}
	if cpu.Status != "degraded" || cpu.Detail != "web uses a CPU other hosts don't support. Shut it down and start it again to fix." {
		t.Fatalf("the VM CPU check was not projected from the host's own report: %+v", cpu)
	}
}

// TestClusterMembersReplacesRestrictedFailureWithCoreClear proves the projection consumes the
// Core-owned clear sample. ClusterRestrictedCheck emits this healthy observation only after the
// durable restriction is gone; retaining the prior failed row would falsely show a recovered
// host as restricted.
func TestClusterMembersReplacesRestrictedFailureWithCoreClear(t *testing.T) {
	l := newTransferLab(t)
	failedAt := time.Now().UTC()
	l.member.inv.Managed.Restricted = &protocol.ClusterRestrictedStatus{Kind: "superseded", Reason: "this host's cluster authority was superseded by another master", Since: failedAt, ObservedAt: failedAt}
	l.member.inv.Checks = []protocol.Check{{Name: "cluster-restricted", Status: "failed", Freshness: "fresh", ObservedAt: failedAt, Error: l.member.inv.Managed.Restricted.Reason}}
	l.send(&l.member, nil)

	if member := l.memberView(t, l.member.id); member.Restricted == nil || member.Checks[3].Status != "failed" {
		t.Fatalf("restricted Core report was not projected: %+v", member)
	}

	clearedAt := failedAt.Add(time.Millisecond)
	l.member.inv.Managed.Restricted = nil
	l.member.inv.Checks = []protocol.Check{{Name: "cluster-restricted", Status: "healthy", Freshness: "fresh", ObservedAt: clearedAt}}
	l.send(&l.member, nil)

	member := l.memberView(t, l.member.id)
	if member.Restricted != nil {
		t.Fatalf("cleared Core restriction remained projected: %+v", member.Restricted)
	}
	for _, check := range member.Checks {
		if check.Name == "cluster-restricted" {
			if check.Status != "healthy" || check.Detail != "" {
				t.Fatalf("clear Core check = %+v, want healthy without old refusal", check)
			}
			return
		}
	}
	t.Fatalf("cluster-restricted check missing from %+v", member.Checks)
}

// Once a transfer is irreversible, refusing cancellation is a conflict that
// requires operator action. Retrying the same request cannot undo the transfer.
func TestForwardOnlyCancelRefusalsAreConflicts(t *testing.T) {
	l := newTransferLab(t)
	for i, refusal := range []string{
		"host " + l.member.id + " is already removed from this cluster's membership; the eject can only go forward",
		"this cluster promotion has powered the old cluster master off; it cannot be cancelled and can only go forward",
	} {
		id := "forward-only-" + string(rune('a'+i))
		l.a.call("POST", "/api/v1/clusters/"+l.master.cluster+"/master/cancel", map[string]any{"request_id": id, "host_id": l.member.id}, nil, 202)
		commands := l.send(&l.master, nil).Commands
		if len(commands) != 1 {
			t.Fatalf("master did not receive the cancel: %+v", commands)
		}
		l.send(&l.master, func(r *protocol.ReportRequest) {
			r.Results = []protocol.Result{{OperationID: commands[0].OperationID, Status: "failed", Error: refusal, ObservedAt: time.Now().UTC()}}
		})
		last := l.members(t).LastTransfer
		if last == nil || last.Action != "transfer-cancel" || !last.Conflict || last.Retryable {
			t.Fatalf("%q was surfaced as %+v", refusal, last)
		}
	}
}

func claimInventory(cluster, master string, generation uint64, hosts ...string) protocol.Inventory {
	claim := &protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master, Generation: generation}
	for _, host := range hosts {
		claim.Members = append(claim.Members, protocol.ClusterMember{HostID: host, Hostname: host, CertificateSHA256: labCertificateHash, Generation: generation, Status: "ready", ObservedAt: time.Now().UTC()})
	}
	return protocol.Inventory{Managed: &protocol.ManagedState{Membership: claim}}
}

// TestMasterClaimantsFollowsTheAdoptionRule pins master_conflict to the rule adoption uses:
// a strictly higher generation reported by the host its own membership names as master is
// evidence this Controller follows, so it is never a conflict. What is left is an
// equal-generation rival, or a newer membership naming a third host, which adoption cannot
// take from this reporter.
func TestMasterClaimantsFollowsTheAdoptionRule(t *testing.T) {
	const cluster, master = "p-1", "m"
	hosts := map[string]hostRow{
		// The recorded master itself is never a claimant.
		master: {id: master, clusterID: cluster, inventory: claimInventory(cluster, master, 7, master, "rival-equal")},
		// A rival at the mirrored generation: neither side is newer.
		"rival-equal": {id: "rival-equal", clusterID: cluster, inventory: claimInventory(cluster, "rival-equal", 7, "rival-equal", master)},
		// A self-claim one generation on is exactly what adoptReportedMaster follows.
		"rival-newer": {id: "rival-newer", clusterID: cluster, inventory: claimInventory(cluster, "rival-newer", 8, "rival-newer", master)},
		// A self-claim behind the mirror is stale, not a conflict.
		"rival-older": {id: "rival-older", clusterID: cluster, inventory: claimInventory(cluster, "rival-older", 6, "rival-older", master)},
		// A newer membership naming a third host: adoption follows only that host's own
		// report, so the mirror is knowingly behind and says so.
		"third-party": {id: "third-party", clusterID: cluster, inventory: claimInventory(cluster, "x", 9, "x", "third-party")},
		// A newer membership that still names the recorded master is just a fresher copy.
		"agrees-newer": {id: "agrees-newer", clusterID: cluster, inventory: claimInventory(cluster, master, 9, master, "agrees-newer")},
		// An ordinary member at the mirrored generation.
		"follower": {id: "follower", clusterID: cluster, inventory: claimInventory(cluster, master, 7, master, "follower")},
		// Another cluster's master is not this cluster's conflict.
		"other-cluster": {id: "other-cluster", clusterID: "p-2", inventory: claimInventory("p-2", "other-cluster", 9, "other-cluster")},
		// An invalid membership is no evidence at all.
		"garbage": {id: "garbage", clusterID: cluster, inventory: claimInventory(cluster, "garbage", 7)},
		// A host that reports no membership.
		"silent": {id: "silent", clusterID: cluster},
	}
	got := masterClaimants(hosts, cluster, master, 7)
	want := []string{"rival-equal", "third-party"}
	if len(got) != len(want) {
		t.Fatalf("master_conflict = %v, want %v", got, want)
	}
	for i, id := range want {
		if got[i] != id {
			t.Fatalf("master_conflict = %v, want %v", got, want)
		}
	}
	// With no mirrored membership there is no generation for a self-claim to equal, and
	// every self-claim is therefore adoptable rather than a conflict; a membership naming
	// a third host still is one.
	if got = masterClaimants(hosts, cluster, master, 0); len(got) != 1 || got[0] != "third-party" {
		t.Fatalf("master_conflict without a mirrored membership = %v", got)
	}
}

// TestClusterMembersReportsWhenEachMemberJoined: joined_at is the master's durable admission
// time for the member, copied as reported. Like peer_origin it is a record, not an
// observation, so a quiet master still reports it; a record without one reports "".
func TestClusterMembersReportsWhenEachMemberJoined(t *testing.T) {
	l := newTransferLab(t)
	joined := time.Date(2026, 9, 1, 10, 30, 0, 0, time.UTC)
	l.master.inv.Managed.Membership.Members[1].ObservedAt = joined
	l.master.inv.Managed.Membership.Members[0].ObservedAt = time.Time{}
	l.send(&l.master, nil)
	if got := rawMember(t, l.rawMembers(t), l.member.id)["joined_at"]; got != "2026-09-01T10:30:00Z" {
		t.Fatalf("joined_at = %v", got)
	}
	if got := rawMember(t, l.rawMembers(t), l.master.id)["joined_at"]; got != "" {
		t.Fatalf("a member record without an admission time reported joined_at %v", got)
	}
	l.forget(&l.master)
	if got := rawMember(t, l.rawMembers(t), l.member.id)["joined_at"]; got != "2026-09-01T10:30:00Z" {
		t.Fatalf("a quiet master lost the join time: %v", got)
	}
}
