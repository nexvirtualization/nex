// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

// Pass the queued command to the real agent so a fake Core cannot mask a missing
// fence_host_ids list. The operator must confirm each host named by preflight is off.

// Keep the expected refusal independent of Core's constant so the test catches contract drift.
const clusterPromotionFenceConsent = "a promotion needs the operator's confirmation that the hosts this cluster reports are powered off; power them off and confirm them"

// coreStore supplies the state directory used by Core's command handler.
func coreStore(t *testing.T, host string) *agent.Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s, err := agent.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	s.State.HostID = host
	return s
}

func TestPromotionFenceConsentReachesCoreEndToEnd(t *testing.T) {
	l := newPromotionLab(t)
	// The old master is the host that died: it is one of the hosts the promotion powers
	// off, together with a partitioned host this Controller has never heard of.
	fenced := []string{"core-ghost", l.master.id}
	slices.Sort(fenced)
	l.forget(&l.master)

	var verdict preflightResponse
	read(t, l.preflight(&l.member, map[string]string{"host_id": l.member.id}, func(request protocol.ClusterRequest) protocol.ClusterResult {
		result := labVerdict(request, false)
		result.Promotion.OldMasterHostID = l.master.id
		result.Promotion.ReadyToFence = true
		result.Promotion.FenceHostIDs = fenced
		return result
	}), &verdict)
	if verdict.Promotion == nil || !slices.Equal(verdict.Promotion.FenceHostIDs, fenced) {
		t.Fatalf("the preflight verdict did not reach the operator with the hosts it would power off: %+v", verdict.Promotion)
	}

	// The operator confirms what the preflight named. The order is the caller's, so it is
	// deliberately reversed here: the list is a set, and a replay of the same confirmation
	// must not depend on how it was typed.
	confirmed := append([]string(nil), verdict.Promotion.FenceHostIDs...)
	slices.Reverse(confirmed)
	body := map[string]any{"request_id": "promote-consent", "host_id": l.member.id, "confirmation": l.clusterName(t), "fence_confirmed": true, "fence_host_ids": confirmed}
	var accepted promotionAcceptance
	read(t, l.a.call("POST", l.promotePath(), body, nil, 202), &accepted)
	commands := l.send(&l.member, nil).Commands
	if len(commands) != 1 || commands[0].Kind != "cluster-promote" || commands[0].Cluster == nil {
		t.Fatalf("the candidate did not receive the promotion: %+v", commands)
	}
	cmd := commands[0]
	if err := cmd.Cluster.Valid(); err != nil {
		t.Fatalf("the queued command is not a valid cluster command: %v", err)
	}
	if !cmd.Cluster.FenceConfirmed || !slices.Equal(cmd.Cluster.FenceHostIDs, fenced) {
		t.Fatalf("the command must carry the confirmed hosts, sorted: %+v", cmd.Cluster)
	}
	// An exact retry, typed in the other order again, is the same operation: the payload
	// is normalised before it is recorded.
	var replay promotionAcceptance
	read(t, l.a.call("POST", l.promotePath(), map[string]any{"request_id": "promote-consent", "host_id": l.member.id, "confirmation": l.clusterName(t), "fence_confirmed": true, "fence_host_ids": fenced}, nil, 200), &replay)
	if replay.Operation.ID != accepted.Operation.ID {
		t.Fatalf("the same confirmation in another order made a second operation: %+v", replay)
	}

	// The empty store lacks membership, so check only for a consent refusal.
	// Removing the list must trigger that refusal on the same command.
	if result := agent.ExecuteClusterPromotion(context.Background(), coreStore(t, l.member.id), cmd); result.Error == clusterPromotionFenceConsent {
		t.Fatalf("Core refused the Controller's own promotion command for missing fence consent: %+v", result)
	}
	stripped, cluster := cmd, *cmd.Cluster
	cluster.FenceHostIDs = nil
	stripped.Cluster = &cluster
	if result := agent.ExecuteClusterPromotion(context.Background(), coreStore(t, l.member.id), stripped); result.Error != clusterPromotionFenceConsent {
		t.Fatalf("Core's fence-consent gate is not where this check expects it: %+v", result)
	}
}

// The Controller never composes, completes or corrects the list: it is the operator's
// confirmation of what Core named, and Core re-computes it at execution time.
func TestPromoteFenceHostRefusals(t *testing.T) {
	l := newPromotionLab(t)
	name := l.clusterName(t)
	body := func(hosts any, id string) map[string]any {
		out := map[string]any{"request_id": id, "host_id": l.member.id, "confirmation": name, "fence_confirmed": true}
		if hosts != nil {
			out["fence_host_ids"] = hosts
		}
		return out
	}
	for _, refusal := range []struct {
		name  string
		hosts any
		id    string
	}{
		{"absent", nil, "no-list"},
		{"empty", []string{}, "empty-list"},
		{"duplicated", []string{l.master.id, l.master.id}, "duplicate"},
		{"blank", []string{""}, "blank"},
	} {
		got := l.a.call("POST", l.promotePath(), body(refusal.hosts, refusal.id), nil, 400).Body.String()
		if !strings.Contains(got, "preflight") {
			t.Fatalf("the %s list was not refused with a pointer to the preflight: %s", refusal.name, got)
		}
	}
	// A host this Controller mirrors in another cluster cannot be one this cluster would fence.
	// A host it has never heard of is accepted: the mirror is not the cluster's record, and
	// Core re-computes the whole list before it powers anything off.
	if _, err := l.a.c.db.Exec("INSERT INTO clusters(id,site_id,name,master_host_id) SELECT 'other-cluster',site_id,'Other','core-other' FROM clusters WHERE id=?", l.master.cluster); err != nil {
		t.Fatal(err)
	}
	if _, err := l.a.c.db.Exec("INSERT INTO hosts(id,cluster_id,hostname) VALUES('core-other','other-cluster','core-other')"); err != nil {
		t.Fatal(err)
	}
	other := l.a.call("POST", l.promotePath(), body([]string{l.master.id, "core-other"}, "other-cluster-host"), nil, 400).Body.String()
	if !strings.Contains(other, "core-other") {
		t.Fatalf("a host of another cluster was not refused by name: %s", other)
	}
	l.a.call("POST", l.promotePath(), body([]string{l.master.id, "core-ghost"}, "unknown-host"), nil, 202)
}

// A fence host in a cluster the caller cannot read is treated as an unknown host, so the answer
// does not disclose it; a caller covering that cluster keeps the refusal.
func TestPromoteFenceHostOutsideScopeIsUnknown(t *testing.T) {
	l := newPromotionLab(t)
	if _, err := l.a.c.db.Exec("INSERT INTO clusters(id,site_id,name,master_host_id) SELECT 'other-cluster',site_id,'Other','core-other' FROM clusters WHERE id=?", l.master.cluster); err != nil {
		t.Fatal(err)
	}
	if _, err := l.a.c.db.Exec("INSERT INTO hosts(id,cluster_id,hostname) VALUES('core-other','other-cluster','core-other')"); err != nil {
		t.Fatal(err)
	}
	recovery := accessEntry{Scope: accessScope{ClusterID: l.master.cluster}, Permissions: withRequirements("cluster.recovery")}
	scoped := scopedAccessClient(t, l.a, "recovery", false, recovery)
	scopedAccessClient(t, l.a, "recovery-reads-other", false, recovery, viewerAt(accessScope{ClusterID: "other-cluster"}))
	tx, err := l.a.c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		user, host string
		status     int
	}{
		{"recovery", "core-ghost", 0}, {"recovery", "core-other", 0}, {"recovery-reads-other", "core-other", 400}, {"root", "core-other", 400},
	} {
		if status, _ := mirroredFenceHostsOfCluster(tx, check.user, l.master.cluster, []string{l.master.id, check.host}); status != check.status {
			t.Errorf("%s naming %s: status %d, want %d", check.user, check.host, status, check.status)
		}
	}
	tx.Rollback()
	name := l.clusterName(t)
	scoped.call("POST", l.promotePath(), map[string]any{"request_id": "scoped-other", "host_id": l.member.id, "confirmation": name, "fence_confirmed": true, "fence_host_ids": []string{l.master.id, "core-other"}}, nil, 202)
}
