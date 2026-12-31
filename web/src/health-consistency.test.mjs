// SPDX-License-Identifier: AGPL-3.0-only
// Cluster health state, Needs-attention list, and storage access read one host health model, so a
// failed or stale host is never green. Also the own backup summary comes from Core, not the listed total.
// run with: node src/health-consistency.test.mjs
import assert from "node:assert/strict";
import { bundleTestModule } from "./test-helpers.mjs";

const { clusterState, hostHealth } = await import(bundleTestModule(new URL("./host-model.ts", import.meta.url), "health-host-model"));
const { attentionItems } = await import(bundleTestModule(new URL("./overview-model.ts", import.meta.url), "health-model", true));
const { storageAccess } = await import(bundleTestModule(new URL("./storage-model.ts", import.meta.url), "health-storage-model", true));

const check = (name, status) => ({ name, status, freshness: "fresh" });
const host = (id, over = {}) => ({ id, hostname: id, cluster_id: "c1", connection: "fresh", inventory: { checks: [check("libvirt", "healthy")] }, ...over });
const cluster = { id: "c1", name: "cluster-a", site_id: "s1", master_host_id: "h1" };
const mk = hosts => ({ sites: [{ id: "s1", name: "Site" }], clusters: [cluster], hosts, vms: [], storage: [], networks: [], operations: [], audit: [], media: [] });

const failedHost = host("h1", { inventory: { checks: [{ ...check("libvirt", "failed"), error: "libvirtd is down" }] } });
const data = mk([failedHost, host("h2", { connection: "stale" }), host("h3")]);
assert.equal(hostHealth(failedHost).status, "failed", "a fresh host with a failed check is not shown healthy");
assert.equal(hostHealth(data.hosts[1]).status, "stale");
assert.equal(hostHealth(data.hosts[2]).status, "healthy");
assert.notEqual(clusterState(data.hosts, false).dot, "ok", "the cluster is not green while a host failed");
assert.equal(clusterState(data.hosts, false).dot, "bad");
assert.match(clusterState(data.hosts, false).label, /A host needs attention|A host is not reporting/);

// The Needs-attention list names the same hosts.
const listed = attentionItems(data, data.hosts, [], []).filter(a => a.href.startsWith("#/hosts/")).map(a => a.href);
assert.deepEqual(listed.sort(), ["#/hosts/h1", "#/hosts/h2"]);
// Each condition names its check, so several on one host read apart instead of running together.
{
  const two = host("h4", { inventory: { checks: [{ ...check("libvirt", "failed"), error: "libvirtd is down" }, { ...check("bond-members", "unknown"), error: "Bond member choices could not be read." }] } });
  const [item] = attentionItems(mk([two]), [two], [], []);
  assert.equal(item.detail, "libvirt: libvirtd is down · Bond members: Bond member choices could not be read.");
}
// A stale check with no error reports staleness instead of "No reason reported by Nex Core.",
// and a fresh host with stale checks is distinguished from an offline host.
{
  const staleCheckHost = host("h5", { inventory: { checks: [{ name: "libvirt", status: "healthy", freshness: "stale" }] } });
  const [item] = attentionItems(mk([staleCheckHost]), [staleCheckHost], [], []);
  assert.equal(item.title, "h5 has stale checks");
  assert.equal(item.detail, "libvirt: No recent update from Nex Core.");

  const unknownCheckHost = host("h6", { inventory: { checks: [{ name: "libvirt", status: "unknown", freshness: "fresh" }] } });
  const [unkItem] = attentionItems(mk([unknownCheckHost]), [unknownCheckHost], [], []);
  assert.equal(unkItem.title, "h6 health unknown");
  assert.equal(unkItem.detail, "libvirt: Not yet observed by Nex Core.");

  const unsupportedHost = host("h7", { inventory: { checks: [{ name: "libvirt", status: "unsupported", freshness: "fresh" }] } });
  assert.equal(hostHealth(unsupportedHost).issues[0].reason, "Not supported on this host.");
}

// Healthy cluster is green; a stale-only cluster says not reporting.
const healthy = mk([host("h1"), host("h2")]);
assert.equal(clusterState(healthy.hosts, false).label, "All hosts online");
assert.equal(clusterState(healthy.hosts, false).dot, "ok");
assert.equal(clusterState([host("h1"), host("h2", { connection: "stale" })], false).label, "A host is not reporting");
// A fresh host with no health checks is Unknown, not green, as the attention list says.
assert.equal(hostHealth(host("h1", { inventory: { checks: [] } })).status, "unknown");

// A failed task is listed with a link to its own row in Tasks, and leaves the list once a later task for the same VM and action succeeded.
{
  const now = new Date().toISOString();
  const op = (id, status, updated_at) => ({ id, host_id: "h1", kind: "vm-power", vm_id: "vm-a", action: "shutdown", status, updated_at, error: "boom" });
  const failedTask = op("op-failed", "failed", now);
  const items = attentionItems({ ...healthy, operations: [failedTask] }, healthy.hosts, [], []).filter(a => a.href.startsWith("#/tasks"));
  assert.deepEqual(items.map(a => a.href), ["#/tasks/op-failed"]);
  const later = op("op-later", "succeeded", new Date(Date.now() + 1000).toISOString());
  assert.deepEqual(attentionItems({ ...healthy, operations: [failedTask, later] }, healthy.hosts, [], []).filter(a => a.href.startsWith("#/tasks")), [], "a later success clears it");
}

// Storage Core reports healthy but filled past the critical level becomes nearly_full.
const full = { id: "s1", cluster_id: "c1", host_id: "h1", name: "fast", status: "succeeded", access: { status: "healthy", total_bytes: 100, available_bytes: 2, observed_at: new Date().toISOString() } };
assert.equal(storageAccess(full), "nearly_full");
assert.equal(storageAccess({ ...full, access: { ...full.access, available_bytes: 50 } }), "healthy");

// A pool stays ONLINE when a scrub finds damage, so storage follows Core's own verdict on every host's pool.
{
  const pool = (over = {}) => ({ state: "ONLINE", needs_attention: false, data_errors: "0", ...over });
  const store = (...pools) => ({
    ...full, kind: "zfs", access: { ...full.access, available_bytes: 50, zfs_pool: pools[0] },
    zfs_host_access: pools.map((p, i) => ({ host_id: `h${i + 1}`, readable: true, writable: true, pool: p })),
  });
  const listed = s => attentionItems(healthy, healthy.hosts, [], [s]).map(a => [a.title, a.detail]);
  const damaged = pool({ needs_attention: true, data_errors: "3" });
  assert.equal(storageAccess(store(pool(), pool())), "healthy");
  assert.deepEqual(listed(store(pool(), pool())), []);
  assert.equal(storageAccess(store(pool(), damaged)), "needs_attention", "a damaged pool on another host is not healthy");
  assert.deepEqual(listed(store(pool(), damaged)), [["Storage fast needs attention", "h2 has damaged data that ZFS could not repair. Restore the affected VMs from a backup."]]);
  assert.deepEqual([damaged, pool({ needs_attention: true })].map(p => attentionItems(healthy, healthy.hosts, [], [store(p)])[0].tone), ["bad", "warn"], "damaged data is critical");
  const dash = pool({ needs_attention: true, data_errors: "-" });
  assert.equal(attentionItems(healthy, healthy.hosts, [], [store(dash)])[0].tone, "warn", "OpenZFS '-' data_errors sentinel is not damaged data");
  assert.match(listed(store(dash))[0][1], /^A disk on h1 reported errors\./);
  assert.match(listed(store(pool({ needs_attention: true }), damaged))[0][1], /^A disk on h1 reported errors\..* h2 has damaged data/, "every host's problem is named");
  assert.equal(storageAccess(store(pool(), pool({ state: "DEGRADED", needs_attention: true }))), "degraded");
  // Storage registered from an existing pool reports it on the storage itself.
  const { zfs_host_access: _, ...registered } = store(damaged);
  assert.equal(storageAccess(registered), "needs_attention");
  assert.match(listed(registered)[0][1], /^h1 has damaged data/);
}
console.log("health-consistency ok");
