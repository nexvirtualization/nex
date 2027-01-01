// SPDX-License-Identifier: AGPL-3.0-only
// Unit tests for the dense Workloads list model: natural sorting, status lights,
// 120s Moving/restarting window, app primary_address, container usage aggregation,
// tag grouping, scale defaults, highlighting, and localStorage persistence.
import assert from "node:assert/strict";
import { bundleTestModule } from "./test-helpers.mjs";

const modelURL = bundleTestModule(
  new URL("./controller-ui/pages/workloads/workloads-model.ts", import.meta.url),
  "workloads-model",
  true, // it imports VMModals, which brings the Create VM wizard's stylesheet
);
const fixtureURL = bundleTestModule(
  new URL("./controller-ui/pages/workloads/scale-fixture.ts", import.meta.url),
  "workloads-scale-fixture",
);

const {
  LARGE_CLUSTER_THRESHOLD,
  UNPLACED_GROUP_KEY,
  UNTAGGED_GROUP_KEY,
  UNTAGGED_GROUP_LABEL,
  appContainerTotals,
  appPrimaryAddress,
  appStatusInfo,
  compareGroups,
  effectiveHideEmpty,
  formatCpuPercent,
  formatMemoryAmount,
  groupActionTargets,
  hostStatusInfo,
  isAppHostUnknown,
  isAppNeverStarted,
  isGroupOpenByDefault,
  loadWorkloadsPrefs,
  naturalCompare,
  resolveAppPlacementHostIDs,
  resolveGroupOpen,
  saveWorkloadsPrefs,
  splitHighlight,
  hostnameParts,
  tagStatusTone,
  visibleTagChips,
  vmStatusInfo,
} = await import(modelURL);

const { buildScaleFixture } = await import(fixtureURL);
const { appChangeBlock, appsReportBlock } = await import(
  bundleTestModule(new URL("./apps-model.ts", import.meta.url), "workloads-apps-model"),
);

const NOW = Date.parse("2026-12-04T12:00:00Z");
const GiB = 1024 ** 3;

// Natural sorting puts node2 before node10.
{
  const names = ["node10", "node2", "node1", "node20", "node3"];
  names.sort(naturalCompare);
  assert.deepEqual(names, ["node1", "node2", "node3", "node10", "node20"]);
}

// Untagged stays last in every group sort order.
{
  const groups = [
    { id: "h10", name: "node10", workloadCount: 2, cpuPct: 12, memPct: 40, memUsedBytes: 40 * GiB, memFreeBytes: 60 * GiB },
    { id: "h2", name: "node2", workloadCount: 5, cpuPct: 50, memPct: 90, memUsedBytes: 90 * GiB, memFreeBytes: 10 * GiB },
    { id: "h1", name: "node1", workloadCount: 5, cpuPct: 20, memPct: 50, memUsedBytes: 50 * GiB, memFreeBytes: 200 * GiB },
    { id: UNTAGGED_GROUP_KEY, name: UNTAGGED_GROUP_LABEL, isUntagged: true, workloadCount: 99, cpuPct: 99, memPct: 99, memUsedBytes: 999 * GiB, memFreeBytes: 999 * GiB },
  ];

  const byName = groups.slice().sort((a, b) => compareGroups(a, b, "name")).map((g) => g.name);
  assert.deepEqual(byName, ["node1", "node2", "node10", "Untagged"]);

  const byWorkloads = groups.slice().sort((a, b) => compareGroups(a, b, "workloads")).map((g) => g.name);
  assert.deepEqual(byWorkloads, ["node1", "node2", "node10", "Untagged"], "tie breaks by natural name");

  const byCpu = groups.slice().sort((a, b) => compareGroups(a, b, "cpu")).map((g) => g.name);
  assert.deepEqual(byCpu, ["node2", "node1", "node10", "Untagged"]);

  const byRamPressure = groups.slice().sort((a, b) => compareGroups(a, b, "ram-pressure")).map((g) => g.name);
  assert.deepEqual(byRamPressure, ["node2", "node1", "node10", "Untagged"]);

  const byFreeRam = groups.slice().sort((a, b) => compareGroups(a, b, "free-ram")).map((g) => g.name);
  assert.deepEqual(byFreeRam, ["node1", "node10", "node2", "Untagged"]);
}

// CPU and memory formatting
{
  assert.equal(formatCpuPercent(null), "—");
  assert.equal(formatCpuPercent(2.44), "2.4%");
  assert.equal(formatCpuPercent(0.3), "0.3%");
  assert.equal(formatCpuPercent(9.94), "9.9%");
  assert.equal(formatCpuPercent(49.2), "49%");

  assert.equal(formatMemoryAmount(6.1 * GiB), "6.1 GiB");
  assert.equal(formatMemoryAmount(250.3 * GiB), "250.3 GiB");
  assert.equal(formatMemoryAmount(512 * 1024 ** 2), "512 MiB");
  assert.equal(formatMemoryAmount(null), "—");
}

// Status lights include the 120-second window for moving or restarting apps.
{
  const freshHost = {
    id: "h1",
    cluster_id: "c1",
    hostname: "node1",
    connection: "fresh",
    revoked: false,
    inventory: { observed_at: new Date(NOW - 5_000).toISOString(), cpu_count: 16, memory_bytes: 64 * GiB },
  };
  const staleHost = {
    ...freshHost,
    id: "h2",
    hostname: "node2",
    connection: "stale",
    inventory: { observed_at: new Date(NOW - 4 * 60_000).toISOString(), cpu_count: 16, memory_bytes: 64 * GiB },
  };

  assert.deepEqual(hostStatusInfo(freshHost, false, NOW), { tone: "green", staleText: "" });
  assert.deepEqual(hostStatusInfo(staleHost, false, NOW), { tone: "red", staleText: "Stale 4m" });

  const baseVM = {
    id: "vm-1",
    cluster_id: "c1",
    host_id: "h1",
    name: "web-01",
    operation_id: "op-0",
    status: "succeeded",
    state: "running",
    freshness: "fresh",
    role: "guest",
    protected: false,
  };

  const runningVM = vmStatusInfo(baseVM, freshHost, [], false, NOW);
  assert.equal(runningVM.tone, "green");
  assert.equal(runningVM.text, "");
  assert.equal(runningVM.filterBucket, "running");

  const stoppedVM = vmStatusInfo({ ...baseVM, state: "shut off" }, freshHost, [], false, NOW);
  assert.equal(stoppedVM.tone, "grey");
  assert.equal(stoppedVM.text, "Stopped");
  assert.equal(stoppedVM.filterBucket, "stopped");

  const backingUpVM = vmStatusInfo(
    baseVM,
    freshHost,
    [{ id: "op-b", kind: "backup-now", status: "running", vm_id: "vm-1", created_at: new Date(NOW).toISOString(), updated_at: new Date(NOW).toISOString() }],
    false,
    NOW,
  );
  assert.equal(backingUpVM.tone, "yellow");
  assert.equal(backingUpVM.text, "Backing up");
  assert.equal(backingUpVM.filterBucket, "running");

  const migratingVM = vmStatusInfo(
    { ...baseVM, pending_migration: { operation_id: "op-m", source_host_id: "h1", target_host_id: "h2", live: true, stage: "copying" } },
    freshHost,
    [],
    false,
    NOW,
  );
  assert.equal(migratingVM.tone, "yellow");
  assert.equal(migratingVM.text, "Migrating");
  assert.equal(migratingVM.filterBucket, "running");
  assert.equal(migratingVM.migrating, true);

  const handover = { operation_id: "recovery-move", source_host_id: "h2", target_host_id: "h1", live: false, stage: "release-source" };
  const recovered = { ...baseVM, pending_migration: handover, migration: { id: "earlier-move", status: "succeeded" } };
  const running = vmStatusInfo(recovered, freshHost, [], false, NOW);
  assert.equal(running.text, "Running · Cleanup pending");
  assert.equal(running.tone, "yellow");
  assert.equal(running.migrating, false);
  const stopped = vmStatusInfo({ ...recovered, state: "shut off" }, freshHost, [], false, NOW);
  assert.equal(stopped.text, "Stopped · Cleanup pending");
  assert.equal(stopped.filterBucket, "stopped");
  assert.equal(vmStatusInfo({ ...recovered, freshness: "stale" }, freshHost, [], false, NOW).tone, "red");
  assert.equal(vmStatusInfo({ ...recovered, pending_migration: { ...handover, live: true } }, freshHost, [], false, NOW).text, "Migrating");
  assert.equal(vmStatusInfo({ ...recovered, pending_migration: { ...handover, target_host_id: "h3" } }, freshHost, [], false, NOW).text, "Migrating");

  const diskTask = { id: "op-d", kind: "vm-disk-migrate", status: "dispatched", vm_id: baseVM.id };
  const diskVM = { ...baseVM, state: "shut off" };
  const copying = vmStatusInfo(diskVM, freshHost, [diskTask], false, NOW);
  assert.equal(copying.text, "Migrating");
  assert.equal(copying.tone, "yellow");
  assert.equal(copying.filterBucket, "stopped");
  assert.equal(vmStatusInfo(diskVM, staleHost, [diskTask], false, NOW).tone, "red");
  const withSample = { ...freshHost, inventory: { managed: { disk_migrations: [{ operation_id: "op-d", vm_id: baseVM.id }] } } };
  assert.equal(vmStatusInfo(diskVM, withSample, [], false, NOW).text, "Migrating");
  assert.equal(vmStatusInfo(diskVM, withSample, [{ ...diskTask, status: "succeeded" }], false, NOW).text, "Stopped");

  const abortingStoppedVM = vmStatusInfo(
    { ...baseVM, state: "shut off", pending_migration: { operation_id: "op-a", source_host_id: "h1", target_host_id: "h2", live: false, stage: "abort-target" } },
    freshHost,
    [],
    false,
    NOW,
  );
  assert.equal(abortingStoppedVM.tone, "yellow");
  assert.equal(abortingStoppedVM.text, "Undoing failed move");
  assert.equal(abortingStoppedVM.filterBucket, "stopped");
  assert.equal(abortingStoppedVM.migrating, false);

  const abortingRunningVM = vmStatusInfo(
    { ...baseVM, state: "running", pending_migration: { operation_id: "op-a", source_host_id: "h1", target_host_id: "h2", live: true, stage: "abort-target" } },
    freshHost,
    [],
    false,
    NOW,
  );
  assert.equal(abortingRunningVM.tone, "yellow");
  assert.equal(abortingRunningVM.text, "Undoing failed move");
  assert.equal(abortingRunningVM.filterBucket, "running");
  assert.equal(abortingRunningVM.migrating, false);

  const staleVM = vmStatusInfo({ ...baseVM, host_id: "h2", freshness: "stale" }, staleHost, [], false, NOW);
  assert.equal(staleVM.tone, "red");
  assert.equal(staleVM.text, "Stale 4m");
  assert.equal(staleVM.filterBucket, "unknown");

  // App Moving / restarting rule (<120s yellow, >=120s red)
  const report = { cluster_id: "c1", connection: "fresh", supported: true, stale: false, generation: 1, hosts: [], managers: 1, orchestration: true, applications: [] };
  const baseApp = {
    application: {
      id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
      source: { kind: "custom" },
      compose: "",
      settings: { name: "Enshrouded", copies: 1 },
      desired: "running",
      revision: 1,
      created_at: new Date(NOW).toISOString(),
      updated_at: new Date(NOW).toISOString(),
    },
    state: "degraded",
    running: 0,
    wanted: 1,
    hosts: ["h1"],
    copies: [{ task: "t1", service: "app", host_id: "h1", network: { primary_address: "198.51.100.106", addresses: [] } }],
    events: [{ at: new Date(NOW - 45_000).toISOString(), kind: "exited", host_id: "h2" }],
  };

  const movingApp = appStatusInfo(baseApp, report, freshHost, false, NOW);
  assert.equal(movingApp.tone, "yellow");
  assert.equal(movingApp.text, "Moving / restarting");
  assert.equal(appStatusInfo({ ...baseApp, state: "unknown" }, report, freshHost, false, NOW).text, "Unknown", "Core could not look");
  assert.equal(movingApp.filterBucket, "running");

  const oldEventApp = {
    ...baseApp,
    events: [{ at: new Date(NOW - 125_000).toISOString(), kind: "exited", host_id: "h2" }],
  };
  const degradedApp = appStatusInfo(oldEventApp, report, freshHost, false, NOW);
  assert.equal(degradedApp.tone, "red");
  assert.equal(degradedApp.text, "Degraded");
  assert.equal(degradedApp.filterBucket, "unknown");

  assert.equal(appPrimaryAddress(baseApp), "198.51.100.106");

  // Swarm overlay app with published host ports prefers hostIP:port for the matching host
  const publishedSwarmApp = {
    ...baseApp,
    primary_service: "jellyfin",
    copies: [{ task: "t-1", service: "jellyfin", host_id: "h1", network: { primary_address: "172.30.1.3" } }],
    published_ports: [
      { service: "jellyfin", host_id: "h2", address: "172.16.0.31", published: 8096, target: 8096, protocol: "tcp", mode: "ingress" },
      { service: "jellyfin", host_id: "h1", address: "172.16.0.30", published: 8096, target: 8096, protocol: "tcp", mode: "ingress" },
    ],
  };
  assert.equal(appPrimaryAddress(publishedSwarmApp, "h1"), "172.16.0.30:8096");
  assert.equal(appPrimaryAddress(publishedSwarmApp, "h2"), "172.16.0.31:8096");

  // Dedicated cluster network app still shows its dedicated IP rather than host port
  const vlanApp = {
    ...publishedSwarmApp,
    networks: [{ network_id: "vlan4", address: "172.16.4.106/24" }],
    copies: [{ task: "t-1", service: "jellyfin", host_id: "h1", network: { primary_address: "172.16.4.106" } }],
  };
  assert.equal(appPrimaryAddress(vlanApp, "h1"), "172.16.4.106");

  // Tag dot precedence: red > yellow > green
  assert.equal(tagStatusTone(["green", "grey"]), "green");
  assert.equal(tagStatusTone(["green", "yellow"]), "yellow");
  assert.equal(tagStatusTone(["green", "yellow", "red"]), "red");
}

// Stack names use nex- and the first 12 characters of the app ID without hyphens.
{
  const appId = "12345678-9abc-4def-8012-3456789abcde";
  const stack = "nex-123456789abc";
  const app = {
    application: {
      id: appId,
      source: { kind: "custom" },
      compose: "",
      settings: {
        name: "Jellyfin",
        copies: 2,
        redundancy: { resources: [{ service: "app", memory_mib: 4096 }] },
      },
      desired: "running",
      revision: 1,
      created_at: "",
      updated_at: "",
    },
    state: "running",
    running: 2,
    wanted: 2,
  };
  const totals = appContainerTotals(app, {
    h1: {
      usage: {
        observed_at: "",
        containers: [
          { stack, service: "app", cpu_percent: 12.5, memory_used_bytes: 1.5 * GiB, net_rx_bytes_per_second: 100, net_tx_bytes_per_second: 50 },
          { stack: "nex-other0000000", service: "app", cpu_percent: 80, memory_used_bytes: 9 * GiB },
        ],
        volumes: [],
      },
    },
    h2: {
      usage: {
        observed_at: "",
        containers: [
          { stack, service: "app", cpu_percent: 7.5, memory_used_bytes: 2.0 * GiB, net_rx_bytes_per_second: 200, net_tx_bytes_per_second: 75 },
        ],
        volumes: [],
      },
    },
  });
  assert.equal(totals.cpu, 20);
  assert.equal(totals.memory, 3.5 * GiB);
  assert.equal(totals.reservedMemory, 4 * GiB);
  assert.equal(totals.netRx, 300);
  assert.equal(totals.netTx, 125);
}

// Search highlights
{
  assert.deepEqual(splitHighlight("Enshrouded", "shrou"), [
    { text: "En", match: false },
    { text: "shrou", match: true },
    { text: "ded", match: false },
  ]);
  assert.deepEqual(splitHighlight("198.51.100.106", "100"), [
    { text: "198.51.", match: false },
    { text: "100", match: true },
    { text: ".106", match: false },
  ]);
  // Host group titles show the short name brighter than the domain; addresses and bare names stay whole.
  assert.deepEqual(hostnameParts("cluster-harbor-01.example.test"), ["cluster-harbor-01", ".example.test"]);
  assert.deepEqual(hostnameParts("atlas"), ["atlas", ""]);
  assert.deepEqual(hostnameParts("198.51.100.106"), ["198.51.100.106", ""]);
  assert.deepEqual(hostnameParts("2001:db8::10"), ["2001:db8::10", ""]);
  assert.deepEqual(hostnameParts("fe80::1%eth0.5"), ["fe80::1%eth0.5", ""]);
  assert.deepEqual(hostnameParts(".hidden"), [".hidden", ""]);
  assert.deepEqual(hostnameParts("trailing."), ["trailing.", ""]);
}

// Large inventory defaults and saved preferences
{
  assert.equal(LARGE_CLUSTER_THRESHOLD, 12);
  assert.equal(isGroupOpenByDefault(3), true);
  assert.equal(isGroupOpenByDefault(12), true);
  assert.equal(isGroupOpenByDefault(13), false);

  assert.equal(effectiveHideEmpty("auto", 3), false);
  assert.equal(effectiveHideEmpty("auto", 120), true);
  assert.equal(effectiveHideEmpty("off", 120), false);
  assert.equal(effectiveHideEmpty("on", 3), true);

  // Remembered open override + filter auto-expand
  assert.equal(resolveGroupOpen("h1", { h1: true }, 120, false), true);
  assert.equal(resolveGroupOpen("h2", { h1: true }, 120, false), false);
  assert.equal(resolveGroupOpen("h2", { h2: false }, 120, true), true, "filtering auto-expands without overwriting prefs");

  const memStore = new Map();
  const fakeStorage = {
    getItem: (k) => memStore.get(k) ?? null,
    setItem: (k, v) => memStore.set(k, v),
  };
  saveWorkloadsPrefs("admin", {
    groupMode: "tag",
    sortBy: "ram-pressure",
    hideEmpty: "off",
    openGroups: { h1: false, "tag:prod": true },
  }, fakeStorage);
  const loaded = loadWorkloadsPrefs("admin", fakeStorage);
  assert.deepEqual(loaded, {
    groupMode: "tag",
    sortBy: "ram-pressure",
    hideEmpty: "off",
    openGroups: { h1: false, "tag:prod": true },
  });
  // Corrupt storage safely falls back
  memStore.set("nex.workloads.list.prefs.v1:broken", "{not-json");
  assert.equal(loadWorkloadsPrefs("broken", fakeStorage).groupMode, "host");
}

// Development fixture with 120 hosts
{
  const fx = buildScaleFixture(NOW);
  assert.equal(fx.hosts.length, 120);
  const populatedHostIds = new Set([
    ...fx.vms.map((v) => v.host_id),
    ...fx.appsReport.applications.flatMap((a) => a.hosts ?? []),
  ]);
  const emptyCount = fx.hosts.filter((h) => !populatedHostIds.has(h.id)).length;
  assert.equal(emptyCount, 84, "70% of 120 hosts are empty");
  assert.ok(fx.hosts.some((h) => h.connection === "stale"), "has stale hosts");
  assert.ok(
    fx.hosts.some((h) => {
      const pct = ((h.inventory?.current_usage?.memory_used_bytes ?? 0) / (h.inventory?.memory_bytes ?? 1)) * 100;
      return pct >= 85 && pct <= 98;
    }),
    "has high-RAM (85-97%) hosts",
  );
  assert.ok(fx.operations.some((o) => o.kind === "backup-now"), "has backing-up VMs");
  assert.ok(fx.vms.some((v) => Boolean(v.pending_migration)), "has migrating VMs");
}

// Row tags and group actions
{
  assert.deepEqual(visibleTagChips(["a", "b", "c", "d", "e"]), { shown: ["a", "b", "c"], more: ["d", "e"] });
  assert.deepEqual(visibleTagChips(["a", "b", "c"]), { shown: ["a", "b", "c"], more: [] });
  assert.deepEqual(visibleTagChips(["a"]), { shown: ["a"], more: [] });
  assert.deepEqual(visibleTagChips([]), { shown: [], more: [] });

  const items = [
    { kind: "vm", name: "a", ok: true },
    { kind: "app", name: "b", ok: false },
    { kind: "vm", name: "c", ok: false },
    { kind: "app", name: "d", ok: true },
    { kind: "vm", name: "e", ok: true },
  ];
  const split = groupActionTargets(items, (item) => item.ok);
  assert.deepEqual(split.targets.map((i) => i.name), ["a", "d", "e"]);
  assert.deepEqual(split.leftOut.map((i) => i.name), ["b", "c"]);
  assert.deepEqual(groupActionTargets([], () => true), { targets: [], leftOut: [] });
}

// Live placement wins. Stopped apps can fall back to last_host_ids before Unplaced.
{
  const active = new Set(["h1", "h2"]);
  const mkApp = (overrides = {}, appOverrides = {}) => ({
    application: {
      id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
      source: { kind: "custom" },
      compose: "",
      settings: { name: "Jellyfin", copies: 1 },
      desired: "stopped",
      revision: 1,
      created_at: "",
      updated_at: "",
      ...appOverrides,
    },
    state: "stopped",
    running: 0,
    wanted: 0,
    ...overrides,
  });

  // Never started: stays unplaced even with a single pinned host when never deployed
  const neverStarted = mkApp({}, { settings: { name: "Enshrouded2", copies: 1, host_ids: ["h1"] } });
  assert.deepEqual(resolveAppPlacementHostIDs(neverStarted, active), []);
  assert.equal(isAppNeverStarted(neverStarted), true);

  // Stopped with Core-persisted last_host_ids: stays under last host
  const stoppedWithLast = mkApp({}, { deployed_revision: 1, last_host_ids: ["h2"] });
  assert.deepEqual(resolveAppPlacementHostIDs(stoppedWithLast, active), ["h2"]);
  assert.equal(isAppNeverStarted(stoppedWithLast), false);

  // Stopped whose last host was removed from cluster: falls back to Unplaced
  const stoppedRemovedHost = mkApp({}, { deployed_revision: 1, last_host_ids: ["h-removed"] });
  assert.deepEqual(resolveAppPlacementHostIDs(stoppedRemovedHost, active), []);
  assert.equal(isAppNeverStarted(stoppedRemovedHost), false);

  // Running app with live copies prefers live host over older last_host_ids
  const runningMoved = mkApp(
    { state: "running", running: 1, wanted: 1, hosts: ["h2"], copies: [{ task: "t1", service: "web", host_id: "h2" }] },
    { desired: "running", deployed_revision: 2, last_host_ids: ["h1"] },
  );
  assert.deepEqual(resolveAppPlacementHostIDs(runningMoved, active), ["h2"]);
  assert.equal(isAppNeverStarted(runningMoved), false);

  // Pending/starting app that wants to run but has no active copy stays Unplaced (not falsely placed on last_host_ids)
  const pendingApp = mkApp(
    { state: "starting", running: 0, wanted: 1 },
    { desired: "running", deployed_revision: 1, last_host_ids: ["h1"] },
  );
  assert.deepEqual(resolveAppPlacementHostIDs(pendingApp, active), []);
  assert.equal(isAppNeverStarted(pendingApp), false);

  // No known host is only "unplaced" once Core has looked: a report from before, or an app it could not read, is unknown
  const fresh = { stale: false };
  assert.equal(isAppHostUnknown(neverStarted, fresh), false);
  assert.equal(isAppHostUnknown(pendingApp, fresh), false);
  assert.equal(isAppHostUnknown(pendingApp, { stale: true }), true);
  assert.equal(isAppHostUnknown(neverStarted, { stale: false, unobserved: true }), true);
  assert.equal(isAppHostUnknown(mkApp({ state: "unknown" }, { desired: "running" }), fresh), true);

  // Just after Core starts the master reports, but has not looked: unknown, with its own reason and nothing to change
  const started = { stale: false, unobserved: true, orchestration: false, detail: "" };
  assert.equal(appStatusInfo(stoppedWithLast, started, { inventory: { observed_at: new Date(0).toISOString() } }, true, 9e6).text, "Unknown");
  const looking = "Nex Core has just started and has not looked at its applications yet.";
  assert.equal(appChangeBlock(runningMoved, started, false), looking);
  assert.equal(appsReportBlock(started, false), looking);
  assert.equal(appsReportBlock({ ...started, stale: true }, false), "The cluster master is not reporting now.");
  assert.equal(appsReportBlock(started, true), "The cluster master is not reporting now.");
  assert.equal(appsReportBlock({ stale: false }, false), "");

  // Unplaced eye hide/show preference persists through WorkloadsPrefs.openGroups[UNPLACED_GROUP_KEY]
  const store = new Map();
  const storage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v) };
  saveWorkloadsPrefs("admin", { groupMode: "host", sortBy: "name", hideEmpty: "auto", openGroups: { [UNPLACED_GROUP_KEY]: false } }, storage);
  assert.equal(loadWorkloadsPrefs("admin", storage).openGroups[UNPLACED_GROUP_KEY], false);
}

console.log("workloads-model.test.mjs: ok");
