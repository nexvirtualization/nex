// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { bundleTestModule } from "./test-helpers.mjs";

const {
  appWorkload,
  clusterStatus,
  clusterTotals,
  gaugeLevel,
  gaugePercent,
  hostReading,
  hostStateNote,
  hostUpdateState,
  localDisksByHost,
  vmWorkload,
} = await import(
  bundleTestModule(
    new URL("./controller-ui/pages/hosts/hosts-summary.ts", import.meta.url),
    "hosts-summary",
    true,
  )
);

const GiB = 1024 ** 3;
const now = Date.parse("2026-12-30T12:00:00Z");
const host = (id, { usage, inventory, ...overrides } = {}) => ({
  id,
  hostname: `nex-node-${id}`,
  cluster_id: "c-1",
  connection: "fresh",
  revoked: false,
  inventory: {
    cpu_count: 10,
    memory_bytes: 100 * GiB,
    checks: [{ name: "libvirt", status: "healthy", freshness: "fresh" }],
    current_usage: {
      observed_at: "2026-12-30T11:59:50Z",
      cpu_percent: 20,
      memory_used_bytes: 40 * GiB,
      ...usage,
    },
    ...inventory,
  },
  ...overrides,
});
const storage = (id, hostID, free, total, overrides = {}) => ({
  id,
  name: id,
  host_id: hostID,
  kind: "local",
  status: "succeeded",
  access: { observed_at: new Date(now).toISOString(), readable: true, available_bytes: free * GiB, total_bytes: total * GiB },
  ...overrides,
});
const onFilesystem = (id) => ({ identity: { local: { filesystem_id: id } } });
const read = (h, disks = [], hosts = [h]) => hostReading(h, localDisksByHost(disks, hosts).get(h.id), false, now);
const totalsOf = (hosts, readings, workloads = [], apps = "all") =>
  clusterTotals(hosts, readings, workloads, apps, false);
const nothing = { cpu: null, memory: null, disk: null };

// Missing or stale readings are null. Zero is a valid measurement.
{
  const current = read(host("1"), [storage("s", "1", 75, 100)]);
  assert.deepEqual(current.cpu, { used: 2, total: 10 });
  assert.deepEqual(current.memory, { used: 40 * GiB, total: 100 * GiB });
  assert.deepEqual(current.disk, { used: 25 * GiB, total: 100 * GiB });

  assert.deepEqual(read(host("1", { usage: { observed_at: "2026-12-30T11:00:00Z" } })), nothing, "an old sample");
  assert.deepEqual(read(host("1", { usage: { cpu_percent: undefined } })).cpu, null, "no processor sample");
  assert.deepEqual(read(host("1", { usage: { cpu_percent: 0 } })).cpu, { used: 0, total: 10 }, "an idle host is a reading");
  assert.deepEqual(read(host("1", { inventory: { memory_bytes: 0 } })).memory, null, "no memory size");
  for (const silent of [{ connection: "stale" }, { connection: "unreachable" }, { revoked: true }]) {
    const h = host("1", silent);
    assert.deepEqual(read(h, [storage("s", "1", 75, 100)]), nothing, JSON.stringify(silent));
  }
  assert.deepEqual(hostReading(host("1"), undefined, true, now), nothing, "Controller unreachable");
}

// Local disk totals count each filesystem once and exclude network storage.
{
  const h = host("1");
  const disk = (...items) => read(h, items).disk;
  const shared = onFilesystem("fs-1");
  assert.deepEqual(disk(storage("a", "1", 60, 100, shared), storage("b", "1", 60, 100, shared)), { used: 40 * GiB, total: 100 * GiB });
  assert.deepEqual(disk(storage("a", "1", 60, 100), storage("b", "1", 60, 100)), { used: 40 * GiB, total: 100 * GiB }, "equal sizes stand in for a missing identity");
  assert.deepEqual(
    disk(storage("a", "1", 60, 100, shared), storage("b", "1", 60, 100, onFilesystem("fs-2"))),
    { used: 80 * GiB, total: 200 * GiB },
    "two filesystems of the same size",
  );
  for (const kind of ["nfs", "smb", "iscsi"]) {
    assert.equal(disk(storage("a", "1", 60, 100, { kind })), null, kind);
  }
  assert.equal(disk(storage("a", "2", 60, 100)), null, "another host's disk");
  assert.equal(disk(storage("a", "1", 60, 100, { access: { total_bytes: 100 * GiB } })), null, "no free space reported");
  const local = storage("a", "1", 60, 100);
  const timedOut = { ...local.access, readable: false, error: "the storage check timed out" };
  assert.equal(disk({ ...local, access: timedOut }), null, "a timed-out probe can retain old sizes");
  const zfs = { ...local, kind: "zfs", zfs_provisioned: true };
  assert.equal(disk(zfs), null, "the master's registration is not a pool observation");
  const pool = { ...local.access, host_id: "2", pool_guid: "pool-1" };
  const member = host("2");
  const repo = { ...zfs, zfs_host_access: [pool] };
  assert.equal(disk(repo), null, "a pool on the member does not add capacity to its master");
  assert.equal(read(member, [repo], [host("1", { connection: "stale" }), member]).disk, null, "the master must be reporting");
  const sample = (access) => read(member, [{ ...zfs, zfs_host_access: [access] }], [h, member]).disk;
  assert.equal(sample({ ...pool, observed_at: new Date(now - 30_001).toISOString() }), null, "expired pool access");
  assert.equal(sample({ ...pool, error: "not reachable" }), null);
  const larger = { ...repo, zfs_host_access: [{ ...pool, total_bytes: 120 * GiB }] };
  const indexed = localDisksByHost([repo, larger], [h, member]).get(member.id);
  assert.deepEqual(hostReading(member, indexed, false, now).disk, { used: 60 * GiB, total: 120 * GiB }, "one pool, two datasets");
  assert.equal(hostReading(member, indexed, false, now + 30_001).disk, null, "an indexed observation can expire");
}

// Partial totals show how many hosts supplied readings.
{
  const hosts = [host("1"), host("2"), host("3", { connection: "stale" })];
  const disks = [storage("a", "1", 60, 100), storage("b", "3", 60, 100)];
  const all = totalsOf(hosts.slice(0, 2), hosts.slice(0, 2).map((h) => read(h, disks, hosts)));
  assert.deepEqual(all.slice(0, 3), [
    { value: "2 of 2", label: "hosts online" },
    { value: "16 cores", label: "free of 20" },
    { value: "120 GiB", label: "memory free of 200 GiB" },
  ]);
  const some = totalsOf(hosts, hosts.map((h) => read(h, disks, hosts)));
  assert.deepEqual(some.slice(0, 4), [
    { value: "2 of 3", label: "hosts online" },
    { value: "16 cores", label: "free of 20 on 2 hosts" },
    { value: "120 GiB", label: "memory free of 200 GiB on 2 hosts" },
    { value: "60 GiB", label: "local disk free of 100 GiB on 1 host" },
  ]);
  const revoked = host("4", { revoked: true });
  assert.equal(totalsOf([hosts[0], revoked], [read(hosts[0]), read(revoked)])[0].value, "1 of 2", "a revoked host is not online");
  const none = totalsOf([hosts[2]], [nothing]);
  assert.deepEqual(none.map((total) => total.value), ["0 of 1", "Unknown", "Unknown", "Unknown", "Unknown"]);
}

// Ring thresholds
{
  const levels = (kind, ...percents) => percents.map((percent) => gaugeLevel(kind, percent));
  assert.deepEqual(levels("cpu", 74, 75, 89, 90), [undefined, "warn", "warn", "bad"]);
  assert.deepEqual(levels("memory", 79, 80, 91, 92), [undefined, "warn", "warn", "bad"]);
  assert.deepEqual(levels("disk", 74, 75, 89, 90), [undefined, "warn", "warn", "bad"]);
  assert.equal(gaugePercent({ used: 120, total: 100 }), 100);
}

// Workloads on silent hosts count separately because their power state is unknown.
{
  const vm = (state, overrides = {}) => ({ id: `vm-${state}`, name: state, host_id: "1", state, freshness: "fresh", ...overrides });
  const running = vmWorkload(vm("running"), true);
  assert.deepEqual([running.running, running.idle], [true, false]);
  const stopped = vmWorkload(vm("shut off"), true);
  assert.deepEqual([stopped.known, stopped.running, stopped.idle], [true, false, true]);
  const silent = vmWorkload(vm("running"), false);
  assert.deepEqual([silent.known, silent.running, silent.state], [false, false, "State unknown"]);
  assert.equal(vmWorkload(vm("running", { freshness: "stale" }), true).known, false);

  const app = { application: { id: "a-1", settings: { name: "wiki" } }, state: "running", running: 1, wanted: 1 };
  assert.equal(appWorkload(app, {}, true, false).running, true);
  assert.equal(appWorkload(app, { stale: true }, true, false).known, false);
  assert.equal(appWorkload(app, {}, false, false).known, false);
  const partly = appWorkload({ ...app, state: "degraded", running: 1, wanted: 2 }, {}, true, false);
  assert.deepEqual([partly.known, partly.running, partly.idle], [true, true, false], "some copies run");
  const down = appWorkload({ ...app, state: "degraded", running: 0, wanted: 2 }, {}, true, false);
  assert.deepEqual([down.known, down.running], [true, false], "no copy runs");
  assert.equal(appWorkload({ ...app, state: "degraded" }, { stale: true }, true, false).running, false, "an old report");

  const last = (workloads, apps) => totalsOf([host("1")], [nothing], workloads, apps).at(-1);
  assert.deepEqual(last([running, stopped]), { value: "1 of 2", label: "apps and VMs running" });
  assert.deepEqual(last([running, silent]), { value: "1 of 1", label: "apps and VMs running, 1 unknown" });
  assert.deepEqual(last([silent]), { value: "Unknown", label: "apps and VMs running" });
  assert.deepEqual(last([]), { value: "0", label: "apps and VMs running" });
  assert.equal(last([], "some").value, "Unknown", "missing reports cannot establish zero workloads");
  assert.deepEqual(last([running], "none"), { value: "1 of 1", label: "VMs running" });
}

// The most serious state takes priority on the host's second line.
{
  const report = (member) => ({ authoritative: true, generation: 1, members: [{ host_id: "1", name: "nex-node-1", status: "current", ...member }] });
  const label = (h, member, isMaster = false) => hostStateNote(h, isMaster, report(member), false)?.label;
  const degraded = { inventory: { checks: [{ name: "libvirt", status: "degraded", freshness: "fresh" }] } };
  assert.equal(label(host("1"), {}), undefined);
  assert.equal(label(host("1"), { maintenance: true }), "Maintenance");
  assert.equal(label(host("1"), { maintenance: true, restricted: true }), "Restricted");
  assert.equal(label(host("1"), { replica: { state: "behind" } }), "Sync behind");
  assert.equal(label(host("1"), { replica: { state: "behind" } }, true), undefined, "the master has no copy to be behind");
  assert.equal(label(host("1"), { replica: { state: "refused" }, maintenance: true }), "Sync refused");
  assert.equal(label(host("1", degraded), { maintenance: true }), "Degraded");
  assert.equal(label(host("1", { ...degraded, connection: "stale" }), {}), undefined, "an old health report says nothing now");
  assert.equal(label(host("1", { inventory: { checks: [] } }), {}), "Unknown", "no health report");
  assert.equal(hostStateNote(host("1"), false, undefined, false), undefined, "the first read is still running");

  const unread = (h, membership) => hostStateNote(h, false, membership, false);
  assert.deepEqual(unread(host("1"), "unknown"), { label: "Membership unknown", tone: "neutral" });
  assert.equal(unread(host("1"), { ...report({}), authoritative: false })?.label, "Membership unknown", "the master does not answer");
  assert.equal(unread(host("1", degraded), "unknown")?.label, "Degraded", "its health is known and worse");
  assert.equal(unread(host("1", { connection: "stale" }), "unknown"), undefined, "a silent host says so itself");
  assert.equal(unread(host("1", { revoked: true }), "unknown"), undefined, "a revoked host has no membership");
}

// Update states that require operator action
{
  const image = (overrides) => ({ booted: { label: "1.0.0", sequence: 10, slot: "a" }, phase: "committed", ...overrides });
  const state = (overrides, reporting = true) => {
    const { label, waiting } = hostUpdateState(overrides && image(overrides), reporting);
    return [label, waiting];
  };
  const newer = { label: "1.1.0", sequence: 11 };
  assert.deepEqual(state({}), ["Unknown", false], "the channel has not been checked");
  assert.deepEqual(state({ controller: { status: "unknown" } }), ["Unknown", false], "a source change or failed check clears the previous result");
  assert.deepEqual(state({ controller: { status: "unknown", checked_at: new Date(now).toISOString() } }), ["Up to date", false], "the channel was checked even without a Controller appliance");
  assert.deepEqual(state({ available: { label: "1.0.0", sequence: 10 } }), ["Up to date", false]);
  assert.deepEqual(state({ available: newer }), ["Update available", true]);
  assert.deepEqual(state({ phase: "staged", staged: newer, available: newer }), ["Staged", true]);
  assert.deepEqual(state({ phase: "armed", staged: newer }), ["Reboot pending", true]);
  assert.deepEqual(state({ phase: "booted", staged: newer }), ["Checking health", false], "Core still reports the release as staged");
  const failure = { code: "boot_failed", message: "The new version did not start." };
  assert.deepEqual(state({ phase: "rolled_back", failure }), ["Update failed", true]);
  assert.deepEqual(state({ phase: "armed", staged: newer, failure }), ["Update failed", true], "ahead of a pending reboot");
  assert.deepEqual(state({ phase: "staged", staged: newer, available: newer, failure }), ["Update failed", true], "ahead of what is ready to install");
  assert.deepEqual(state({ available: newer, failure, operation: { phase: "downloading" } }), ["Downloading", false], "the next try is running");
  assert.equal(hostUpdateState(image({ failure }), true).tone, "bad");
  assert.deepEqual(state({ available: newer }, false), ["Unknown", false], "a silent host");
  assert.deepEqual(state(undefined), ["Unknown", false], "no image report");
}

// The status line lists problems by severity and stays empty when all is well.
{
  const hosts = [host("1"), host("2"), host("3")];
  const status = (overrides = {}) =>
    clusterStatus({ hosts, masterIDs: new Set(["1"]), masterSilent: false, maintenance: [], unavailable: false, ...overrides })
      .map((note) => note.label);
  const rollout = { state: "running", hosts: [{ stage: "done" }, { stage: "boot" }, { stage: "pending" }] };
  assert.deepEqual(status(), []);
  assert.deepEqual(status({ rollout: { ...rollout, state: "completed" } }), []);
  assert.deepEqual(
    status({ hosts: [host("1"), host("2", { connection: "stale" }), host("3")], rollout, maintenance: [hosts[2]] }),
    ["nex-node-2 is not reporting", "Rolling update running, 1 of 3 hosts done", "nex-node-3 is in maintenance"],
  );
  assert.deepEqual(
    status({ hosts: [host("1", { connection: "stale" }), host("2", { connection: "stale" }), hosts[2]] }),
    ["2 hosts are not reporting, including the cluster master"],
  );
  const silent = (id) => host(id, { connection: "stale" });
  assert.deepEqual(status({ hosts: [silent("1"), host("2")], masterSilent: true }), ["nex-node-1, the cluster master, is not reporting"], "said once");
  assert.deepEqual(status({ masterSilent: true }), ["The cluster master is not reporting"], "only the report says so");
  const twoClusters = { masterIDs: new Set(["1", "3"]) };
  assert.deepEqual(status({ ...twoClusters, hosts: [silent("1"), host("2"), host("3")] }), ["nex-node-1, a cluster master, is not reporting"]);
  assert.deepEqual(status({ ...twoClusters, hosts: [silent("1"), silent("2"), silent("3")] }), ["3 hosts are not reporting, including 2 cluster masters"]);
  assert.deepEqual(status({ hosts: [host("1"), host("2", { revoked: true, connection: "stale" })] }), [], "a revoked host is not expected to report");
}

console.log("hosts-summary tests passed");
