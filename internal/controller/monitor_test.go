// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"github.com/nexvirtualization/nex/internal/protocol"
	"os"
	"testing"
	"time"
)

func TestMergeIndependentProbeAndTimeout(t *testing.T) {
	now := time.Now()
	old := &protocol.Inventory{ObservedAt: now, CPUCount: 2, VMs: []protocol.VM{{ID: "vm", Name: "vm", State: "running"}}, Checks: []protocol.Check{{Name: "inventory", Status: "healthy", ObservedAt: now}, {Name: "libvirt", Status: "healthy", ObservedAt: now}}}
	incoming := &protocol.Inventory{ObservedAt: now, CPUCount: 99, VMs: []protocol.VM{{ID: "vm", Name: "vm", State: "paused"}}, Checks: []protocol.Check{{Name: "inventory", Status: "unknown", ObservedAt: now, Error: "probe deadline exceeded"}, {Name: "libvirt", Status: "healthy", ObservedAt: now.Add(time.Second)}}}
	got := mergeInventory(old, incoming)
	if got.CPUCount != 2 || got.VMs[0].State != "paused" || got.Checks[0].Status != "unknown" {
		t.Fatalf("independent probes lost: %+v", got)
	}
	incoming.Checks[1].ObservedAt = now.Add(-time.Second)
	incoming.VMs = []protocol.VM{{ID: "vm", Name: "vm", State: "stopped"}}
	got = mergeInventory(got, incoming)
	if got.VMs[0].State != "stopped" {
		t.Fatal("new sequenced sample rejected after host clock correction")
	}
	startup := &protocol.Inventory{Checks: []protocol.Check{{Name: "inventory", Status: "unknown"}, {Name: "libvirt", Status: "unknown"}}}
	restarted := mergeInventory(got, startup)
	if restarted.CPUCount != 2 || len(restarted.VMs) != 1 || restarted.VMs[0].State != "stopped" || restarted.Checks[1].Status != "unknown" {
		t.Fatalf("startup erased retained observations: %+v", restarted)
	}
	c := &Controller{cfg: Config{StaleAfter: time.Second}, observed: map[string]observationReceipt{"h/inventory": {sample: now, received: now.Add(-2 * time.Second)}}}
	if c.observationFreshness("h/inventory") != "stale" || c.observationFreshness("h/libvirt") != "unknown" {
		t.Fatal("old samples marked fresh")
	}
	// Checks a host stops emitting (e.g. master-only checks after joining a cluster or a cleared
	// management-network rollback) must be dropped instead of lingering until stale.
	withRetired := &protocol.Inventory{
		ObservedAt: now,
		Checks: []protocol.Check{
			{Name: "inventory", Status: "healthy", ObservedAt: now},
			{Name: "cluster-bonds", Status: "healthy", ObservedAt: now},
			{Name: "management-network", Status: "failed", Error: "the change was not confirmed before the rollback deadline", ObservedAt: now},
		},
	}
	afterDemote := mergeInventory(withRetired, &protocol.Inventory{
		ObservedAt: now.Add(time.Second),
		Checks:     []protocol.Check{{Name: "inventory", Status: "healthy", ObservedAt: now.Add(time.Second)}},
	})
	if len(afterDemote.Checks) != 1 || afterDemote.Checks[0].Name != "inventory" {
		t.Fatalf("retired checks were not dropped: %+v", afterDemote.Checks)
	}
	// An empty incoming Checks slice retains the previous checks (partial/minimal inventory).
	afterEmpty := mergeInventory(withRetired, &protocol.Inventory{ObservedAt: now.Add(2 * time.Second)})
	if len(afterEmpty.Checks) != 3 {
		t.Fatalf("empty incoming checks wiped retained checks: %+v", afterEmpty.Checks)
	}
}

func TestRetiredChecksClearedFromObservedFreshness(t *testing.T) {
	l := newNetworkLab(t)
	now := time.Now().UTC()
	l.member.inv.Checks = []protocol.Check{
		{Name: "inventory", Status: "healthy", ObservedAt: now},
		{Name: "cluster-bonds", Status: "healthy", ObservedAt: now},
	}
	l.send(&l.member, nil)
	l.a.c.mu.Lock()
	before := l.a.c.observationFreshness(l.member.id + "/cluster-bonds")
	l.a.c.mu.Unlock()
	if before != "fresh" {
		t.Fatalf("expected cluster-bonds fresh before retirement, got %q", before)
	}
	l.member.inv.Checks = []protocol.Check{
		{Name: "inventory", Status: "healthy", ObservedAt: now.Add(time.Second)},
	}
	l.send(&l.member, nil)
	l.a.c.mu.Lock()
	after := l.a.c.observationFreshness(l.member.id + "/cluster-bonds")
	invAfter := l.a.c.observationFreshness(l.member.id + "/inventory")
	l.a.c.mu.Unlock()
	if after != "unknown" {
		t.Fatalf("expected retired cluster-bonds removed from c.observed (unknown), got %q", after)
	}
	if invAfter != "fresh" {
		t.Fatalf("expected inventory still fresh, got %q", invAfter)
	}
}
func TestHealthDebounceAndDurability(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	c, err := Open(Config{DataDir: dir, Username: "root", Password: "long-test-password", AlertDebounce: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.db.Exec("INSERT INTO sites VALUES('s','Site'); INSERT INTO clusters(id,site_id,name,master_host_id) VALUES('p','s','Cluster','h'); INSERT INTO hosts(id,cluster_id,hostname) VALUES('h','p','Host')")
	if err != nil {
		t.Fatal(err)
	}
	pending := map[string]pendingHealth{}
	c.healthTick(pending)
	var count int
	c.db.QueryRow("SELECT count(*) FROM audit WHERE action='health.stale'").Scan(&count)
	if count != 0 {
		t.Fatal("alert emitted without debounce")
	}
	state := pending["h/connection"]
	state.since = time.Now().Add(-2 * time.Second)
	pending["h/connection"] = state
	c.healthTick(pending)
	c.healthTick(pending)
	c.db.QueryRow("SELECT count(*) FROM audit WHERE action='health.stale'").Scan(&count)
	if count != 1 {
		t.Fatalf("expected one durable transition, got %d", count)
	}
	c.mu.Lock()
	c.seen["h"] = time.Now()
	c.mu.Unlock()
	c.healthTick(pending)
	state = pending["h/connection"]
	state.since = time.Now().Add(-2 * time.Second)
	pending["h/connection"] = state
	c.healthTick(pending)
	c.db.QueryRow("SELECT count(*) FROM audit WHERE action='health.healthy'").Scan(&count)
	if count != 1 {
		t.Fatal("recovery transition missing")
	}
}
func TestPrivateStateAndSingleWriter(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	c, err := Open(Config{DataDir: dir, Username: "root", Password: "long-test-password"})
	if err != nil {
		t.Fatal(err)
	}
	if other, err := Open(Config{DataDir: dir}); err == nil {
		other.Close()
		t.Fatal("two controllers opened authoritative database")
	}
	c.Close()
}

func TestHealthTickSkipsAnUnreadableInventory(t *testing.T) {
	c := newClient(t).c
	if _, err := c.db.Exec(`INSERT INTO sites VALUES('s','Site');
		INSERT INTO clusters(id,site_id,name,master_host_id) VALUES('p','s','Cluster','good');
		INSERT INTO hosts(id,cluster_id,hostname,inventory) VALUES('good','p','Good','{"hostname":"good","checks":[{"name":"libvirt","status":"healthy"}]}'),('bad','p','Bad','not-json')`); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.seen["good"] = time.Now()
	c.mu.Unlock()
	pending := map[string]pendingHealth{}
	c.healthTick(pending)
	if _, ok := pending["good/libvirt"]; !ok {
		t.Fatalf("checks not read beside an unreadable inventory: %+v", pending)
	}
	if _, ok := pending["bad/connection"]; !ok {
		t.Fatalf("unreadable host lost its connection state: %+v", pending)
	}
}

// A host that stops reporting turned every check stale at once, one event each.
func TestHealthTickWritesOneEventForAnOfflineHost(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	c, err := Open(Config{DataDir: dir, Username: "root", Password: "long-test-password", AlertDebounce: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.db.Exec(`INSERT INTO sites VALUES('s','Site');
		INSERT INTO clusters(id,site_id,name,master_host_id) VALUES('p','s','Cluster','h');
		INSERT INTO hosts(id,cluster_id,hostname,inventory) VALUES('h','p','Host','{"hostname":"h","checks":[{"name":"libvirt","status":"healthy"},{"name":"kvm","status":"healthy"},{"name":"web","status":"healthy"}]}')`)
	if err != nil {
		t.Fatal(err)
	}
	pending := map[string]pendingHealth{}
	c.healthTick(pending)
	for key, state := range pending {
		state.since = time.Now().Add(-2 * time.Second)
		pending[key] = state
	}
	c.healthTick(pending)
	var count int
	c.db.QueryRow("SELECT count(*) FROM audit WHERE action LIKE 'health.%'").Scan(&count)
	if count != 1 {
		t.Fatalf("expected one event for the offline host, got %d", count)
	}
}
