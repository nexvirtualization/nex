// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// newReplicaLab is a joined cluster whose hosts both support the signed authority replica.
func newReplicaLab(t *testing.T) *joinLab {
	t.Helper()
	l := newJoinLab(t)
	l.master.inv.Managed.Membership = l.joinedMembership(false, time.Time{})
	l.member.inv.Managed.Membership = l.joinedMembership(false, time.Time{})
	l.send(&l.master, nil)
	l.send(&l.member, nil)
	return l
}

// setReplica makes both hosts report one authority-replica situation: what the master last
// saw the member acknowledge, and what the member itself says it holds.
func (l *joinLab) setReplica(ackGeneration uint64, ackError string, held *protocol.ClusterReplicaStatus) {
	membership := l.joinedMembership(false, time.Time{})
	member := &membership.Members[1]
	member.ReplicaGeneration, member.ReplicaError, member.ReplicaDigest = ackGeneration, ackError, "9f2c"
	if ackGeneration != 0 || ackError != "" {
		member.ReplicaObservedAt = time.Now().UTC()
	}
	l.master.inv.Managed.Membership = membership
	l.member.inv.Managed.Replica = held
	l.send(&l.master, nil)
	l.send(&l.member, nil)
}

func heldReplica(generation uint64, verified bool, err string) *protocol.ClusterReplicaStatus {
	return &protocol.ClusterReplicaStatus{Generation: generation, Digest: "9f2c", Verified: verified, Error: err, ReceivedAt: time.Now().UTC(), SignedAt: time.Now().UTC()}
}

func (l *joinLab) replica(t *testing.T, host string) clusterMemberReplica {
	t.Helper()
	view := l.memberView(t, host)
	if view.Replica == nil {
		t.Fatalf("no replica projection for %s: %+v", host, view)
	}
	return *view.Replica
}

// TestClusterMemberReplicaStates walks every state the projection can report, from the two host
// reports it is allowed to read and nothing else.
func TestClusterMemberReplicaStates(t *testing.T) {
	l := newReplicaLab(t)

	// Nothing has been pushed yet: honest, not healthy.
	l.setReplica(0, "", nil)
	if got := l.replica(t, l.member.id); got.State != "awaiting" || got.Generation != 0 || got.AcknowledgedGeneration != 0 {
		t.Fatalf("awaiting: %+v", got)
	}

	// Both sides agree at one generation, verified, no error.
	l.setReplica(7, "", heldReplica(7, true, ""))
	got := l.replica(t, l.member.id)
	if got.State != "current" || got.Generation != 7 || got.AcknowledgedGeneration != 7 || !got.Verified || got.ReceivedAt == "" || got.AcknowledgedAt == "" {
		t.Fatalf("current: %+v", got)
	}

	// The member says it holds 8, the master only ever saw 7: the two reports disagree,
	// so neither is evidence that this member is current.
	l.setReplica(7, "", heldReplica(8, true, ""))
	if got := l.replica(t, l.member.id); got.State != "behind" || got.Generation != 8 || got.AcknowledgedGeneration != 7 {
		t.Fatalf("member ahead of the master's observation: %+v", got)
	}
	// ...and the other way round.
	l.setReplica(9, "", heldReplica(8, true, ""))
	if got := l.replica(t, l.member.id); got.State != "behind" {
		t.Fatalf("member behind the master's acknowledgement: %+v", got)
	}

	// Bytes the member has not proven against the cluster CA are never current.
	l.setReplica(7, "", heldReplica(7, false, ""))
	if got := l.replica(t, l.member.id); got.State != "unverified" {
		t.Fatalf("unverified: %+v", got)
	}

	// A master-reported refusal wins over everything but freshness.
	l.setReplica(0, "cluster member did not report its authority replica", heldReplica(7, true, ""))
	if got := l.replica(t, l.member.id); got.State != "refused" || got.Error == "" {
		t.Fatalf("master refusal: %+v", got)
	}
	// So does the member's own reported refusal.
	l.setReplica(7, "", heldReplica(7, true, "cluster authority replica section digest does not match"))
	if got := l.replica(t, l.member.id); got.State != "refused" || got.Error != "cluster authority replica section digest does not match" {
		t.Fatalf("member refusal: %+v", got)
	}

	// The master's row carries no replica: it holds the authority, not a copy of it.
	if master := l.memberView(t, l.master.id); master.Replica != nil {
		t.Fatalf("master row carries a replica: %+v", master.Replica)
	}
}

// A fresh member report can guide promotion even when the master is offline.
// Comparing replicas requires fresh reports from both hosts. Ignore stale observations.
func TestClusterMemberReplicaUnknownWhenEitherSideIsStale(t *testing.T) {
	for _, stale := range []string{"master", "member"} {
		t.Run(stale, func(t *testing.T) {
			l := newReplicaLab(t)
			l.setReplica(7, "", heldReplica(7, true, ""))
			if got := l.replica(t, l.member.id); got.State != "current" {
				t.Fatalf("precondition: %+v", got)
			}
			if stale == "master" {
				l.forget(&l.master)
			} else {
				l.forget(&l.member)
			}
			got := l.replica(t, l.member.id)
			if got.State != "unknown" || got.AcknowledgedGeneration != 0 || got.AcknowledgedAt != "" {
				t.Fatalf("stale %s still reported the master's observation: %+v", stale, got)
			}
			if stale == "member" && (got.Generation != 0 || got.ReceivedAt != "" || got.Digest != "" || got.Verified) {
				t.Fatalf("a member that is not reporting still reported a replica: %+v", got)
			}
			if stale == "master" && (got.Generation != 7 || got.Digest == "" || !got.Verified || got.ReceivedAt == "") {
				t.Fatalf("a reporting member's own replica was blanked by a quiet master: %+v", got)
			}
		})
	}
}

// TestClusterMemberReplicaPreservesMasterDeliveryErrorForOfflineMember verifies that when a member
// stops reporting but the cluster master is fresh and reports a replica delivery error (such as
// the member being unreachable), the Controller preserves that error on the member's own row
// without surfacing stale member-reported fields or blaming the master.
func TestClusterMemberReplicaPreservesMasterDeliveryErrorForOfflineMember(t *testing.T) {
	l := newReplicaLab(t)
	l.setReplica(0, "member-1 could not be reached", heldReplica(7, true, ""))
	l.forget(&l.member)

	got := l.replica(t, l.member.id)
	if got.State != "refused" || got.Error != "member-1 could not be reached" {
		t.Fatalf("offline member replica = %+v, want refused with master delivery error", got)
	}
	if got.Generation != 0 || got.ReceivedAt != "" || got.Digest != "" || got.Verified || got.AcknowledgedGeneration != 0 || got.AcknowledgedAt != "" {
		t.Fatalf("offline member still reported stale replica fields: %+v", got)
	}

	// Without a fresh master, the master's delivery error must not be repeated either.
	l.forget(&l.master)
	got = l.replica(t, l.member.id)
	if got.State != "unknown" || got.Error != "" {
		t.Fatalf("stale master still reported delivery error: %+v", got)
	}
}

// TestClusterMemberReplicaCheckIsProjected: the member's own cluster-authority-replica health check
// is carried in the same per-member checks list as the three convergence checks.
func TestClusterMemberReplicaCheckIsProjected(t *testing.T) {
	l := newReplicaLab(t)
	l.member.inv.Checks = []protocol.Check{{Name: "cluster-authority-replica", Status: "failed", ObservedAt: time.Now().UTC(), Error: "cluster authority replica observation is stale"}}
	l.setReplica(7, "", heldReplica(7, true, ""))
	found := false
	for _, check := range l.memberView(t, l.member.id).Checks {
		if check.Name != "cluster-authority-replica" {
			continue
		}
		found = true
		if check.Status != "failed" || check.Detail != "cluster authority replica observation is stale" {
			t.Fatalf("replica check: %+v", check)
		}
	}
	if !found {
		t.Fatal("cluster-authority-replica is missing from the member's checks")
	}
	// The member's checks remain valid even when the master's report is stale.
	l.forget(&l.master)
	checks := l.memberView(t, l.member.id).Checks
	kept := false
	for _, check := range checks {
		if check.Name == "cluster-authority-replica" {
			kept = check.Status == "failed" && check.Detail == "cluster authority replica observation is stale"
		}
	}
	if !kept {
		t.Fatalf("a quiet master erased the member's own checks: %+v", checks)
	}
}

// TestClusterMemberReplicaPeerLagIsBehind covers the one input the HTTP lab cannot produce with
// two hosts: a peer of the same cluster acknowledged at a higher generation.
func TestClusterMemberReplicaPeerLagIsBehind(t *testing.T) {
	host := hostRow{id: "core-02", connection: "fresh",
		inventory: protocol.Inventory{Managed: &protocol.ManagedState{Replica: heldReplica(5, true, "")}}}
	member := protocol.ClusterMember{HostID: "core-02", ReplicaGeneration: 5, ReplicaObservedAt: time.Now().UTC()}
	if got := memberReplica(true, host, member, 5, 0); got.State != "current" {
		t.Fatalf("highest generation in the cluster: %+v", got)
	}
	if got := memberReplica(true, host, member, 6, 0); got.State != "behind" {
		t.Fatalf("a peer holds a newer replica: %+v", got)
	}
	// The master now reports its own authority generation, so a member that agrees
	// with the master's observation but lags the authority itself is behind.
	if got := memberReplica(true, host, member, 5, 5); got.State != "current" {
		t.Fatalf("at the master's reported authority generation: %+v", got)
	}
	if got := memberReplica(true, host, member, 5, 6); got.State != "behind" {
		t.Fatalf("below the master's reported authority generation: %+v", got)
	}
}

// Reading replica status must not create an operation, managed resource or audit row.
func TestClusterMemberReplicaProjectionPersistsNothing(t *testing.T) {
	l := newReplicaLab(t)
	l.setReplica(7, "", heldReplica(7, true, ""))
	counts := func() [3]int {
		t.Helper()
		var out [3]int
		for i, table := range []string{"operations", "managed_resources", "audit"} {
			if err := l.a.c.db.QueryRow("SELECT count(*) FROM " + table).Scan(&out[i]); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	before := counts()
	if got := l.replica(t, l.member.id); got.State != "current" {
		t.Fatalf("precondition: %+v", got)
	}
	l.members(t)
	if after := counts(); after != before {
		t.Fatalf("the replica projection wrote rows: %v -> %v", before, after)
	}
}
