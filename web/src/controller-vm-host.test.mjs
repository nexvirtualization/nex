// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { bundleTestModule, fullAccess } from "./test-helpers.mjs";

const load = (path, name) => import(bundleTestModule(new URL(path, import.meta.url), name));
const {
  isPendingMoveActive, pendingMigrationBlocksPower,
  migrationPowerOffHosts, migrateRequest, migrateBlocker, moveLabel,
} = await load("./vm-migrate-model.ts", "controller-vm-migration");
const { bulkPowerBlocker, submitBulkPower } = await load("./vm-operations.ts", "controller-vm-power");
const {
  countPendingChanges, diffRows, editSeed, invalidDNSEntries, networkReviewKey, nextRowMode,
  parseIPv4, parseIPv4CIDR, reportedRollbackSeconds, rowsFromHost, specFromRows, suggestGateway,
  validateRow, windowError,
} = await load("./controller-ui/pages/hosts/management-network.ts", "controller-management-network");
const { buildChartRows, lastNonNull, memoryMarks } = await load("./controller-ui/vm-telemetry.ts", "controller-vm-telemetry");

// Memory marks are round binary sizes, and full is never below the peak.
const GiB = 1024 ** 3;
for (const [peak, full] of [[16, 16], [16.3, 20], [5, 5], [1.4, 1.5], [0.5, 0.5]])
  assert.deepEqual(memoryMarks(peak * GiB), [0, full * GiB / 2, full * GiB]);
assert.ok(memoryMarks(0)[2] > 0, "an idle chart still has a scale");
const { mergeSummaryHosts } = await load("./inventory-data.ts", "controller-inventory-data");

const vm = { id: "vm1", name: "VM 1", cluster_id: "c1", host_id: "source", state: "running", freshness: "fresh" };
const host = (id, connection = "fresh") => ({ id, cluster_id: "c1", connection });
const data = {
  clusters: [{ id: "c1", master_host_id: "master" }],
  hosts: [host("master"), host("source"), host("target", "stale"), host("spare")],
  vms: [vm],
};
const migrating = {
  ...vm,
  pending_migration: { operation_id: "move-1", source_host_id: "source", target_host_id: "target", stage: "migrating" },
};
assert.deepEqual(migrationPowerOffHosts(migrating, data), ["target"]);
assert.equal(migrateRequest(migrating, data, "target", []), null);
assert.deepEqual(migrateRequest(vm, data, "spare", []), { target_host_id: "spare" });
assert.deepEqual(migrateRequest(migrating, data, "target", ["target"]), {
  target_host_id: "target", confirm_powered_off: { operation_id: "move-1", host_ids: ["target"] },
});
data.hosts[1] = host("source", "stale");
assert.deepEqual(migrationPowerOffHosts(migrating, data), ["source", "target"]);
assert.deepEqual(migrateRequest(migrating, data, "target", ["target"]), {
  target_host_id: "target", confirm_powered_off: { operation_id: "move-1", host_ids: ["target"] },
});
assert.equal(migrateRequest(migrating, data, "target", ["spare"]), null);
assert.deepEqual(migrationPowerOffHosts(vm, data), ["source"]);
assert.deepEqual(migrateRequest(vm, data, "spare", ["source"]), { target_host_id: "spare", source_powered_off: true });
assert.deepEqual(migrationPowerOffHosts({ ...migrating, pending_migration: { ...migrating.pending_migration, retargetable: true } }, data), []);
assert.deepEqual(migrationPowerOffHosts({ ...migrating, pending_migration: { ...migrating.pending_migration, stage: "release-source" } }, data), []);
const copying = { ...migrating, pending_migration: { ...migrating.pending_migration, stage: "copy-disks" } };
assert.deepEqual(migrationPowerOffHosts(copying, data), []);
assert.equal(migrateRequest(copying, data, "target", ["target"]), null);
assert.match(migrateBlocker(copying, data), /Both hosts must be online/);

// abort-target: only a silent member source host (not already undone) can be confirmed powered off.
const aborting = { ...migrating, pending_migration: { ...migrating.pending_migration, stage: "abort-target" } };
const freshSourceData = { ...data, hosts: [data.hosts[0], host("source"), host("target", "stale"), host("spare")] };
assert.deepEqual(migrationPowerOffHosts(aborting, freshSourceData), [], "abort-target with fresh source offers no power-off hosts even when target is silent");
assert.match(migrateBlocker(aborting, freshSourceData), /move failed/);
assert.equal(migrateRequest(aborting, freshSourceData, "target", ["source"]), null);
assert.equal(migrateRequest(aborting, freshSourceData, "target", ["target"]), null);

// Both source and target silent at abort-target: confirm ONLY source_host_id, never target_host_id.
assert.deepEqual(migrationPowerOffHosts(aborting, data), ["source"]);
assert.equal(moveLabel(aborting, data), "Confirm powered off");
assert.equal(migrateBlocker(aborting, data), "");
assert.equal(migrateRequest(aborting, data, "target", []), null);
assert.equal(migrateRequest(aborting, data, "target", ["target"]), null, "abort-target must never confirm target_host_id");
assert.deepEqual(migrateRequest(aborting, data, "target", ["source"]), {
  target_host_id: "target", confirm_powered_off: { operation_id: "move-1", host_ids: ["source"] },
});
assert.deepEqual(migrateRequest(aborting, data, "target", ["source", "target"]), {
  target_host_id: "target", confirm_powered_off: { operation_id: "move-1", host_ids: ["source"] },
}, "abort-target filters out target_host_id even if passed");

// Cluster master as source cannot be confirmed powered off at abort-target.
const masterSourceAbort = { ...aborting, host_id: "master", pending_migration: { ...aborting.pending_migration, source_host_id: "master" } };
assert.deepEqual(migrationPowerOffHosts(masterSourceAbort, data), []);
assert.match(migrateBlocker(masterSourceAbort, data), /move failed/);

// An ejected or missing target_host_id still allows confirming silent source and submits move.target_host_id.
const ejectedTargetData = { ...data, hosts: [data.hosts[0], host("source", "stale"), host("spare")] };
const ejectedAbort = { ...aborting, pending_migration: { ...aborting.pending_migration, target_host_id: "ejected-target" } };
assert.deepEqual(migrationPowerOffHosts(ejectedAbort, ejectedTargetData), ["source"]);
assert.equal(moveLabel(ejectedAbort, ejectedTargetData), "Confirm powered off");
assert.equal(migrateBlocker(ejectedAbort, ejectedTargetData), "");
assert.deepEqual(migrateRequest(ejectedAbort, ejectedTargetData, "ejected-target", ["source"]), {
  target_host_id: "ejected-target", confirm_powered_off: { operation_id: "move-1", host_ids: ["source"] },
});
assert.equal(migrateRequest(ejectedAbort, ejectedTargetData, "spare", ["source"]), null, "confirmation must match the recorded move target_host_id");

// source_undone=true (if exposed by API) stays blocked even when source is silent.
const sourceUndoneAbort = { ...aborting, pending_migration: { ...aborting.pending_migration, source_undone: true } };
assert.deepEqual(migrationPowerOffHosts(sourceUndoneAbort, data), []);
assert.match(migrateBlocker(sourceUndoneAbort, data), /waiting for the target host/);
assert.equal(migrateRequest(sourceUndoneAbort, data, "target", ["source"]), null);

// abort-target is not an active migration and only blocks power while source disk-copy cleanup is unfinished.
assert.equal(isPendingMoveActive(migrating.pending_migration), true);
assert.equal(isPendingMoveActive(aborting.pending_migration), false);
assert.equal(pendingMigrationBlocksPower(migrating.pending_migration), true);
assert.equal(pendingMigrationBlocksPower(aborting.pending_migration), false);
assert.equal(pendingMigrationBlocksPower({
  ...aborting.pending_migration,
  copies: [{ index: 0, name: "disk0", bytes: 1024, source: { id: "s1", name: "src", kind: "local" }, target: { id: "t1", name: "dst", kind: "local" } }],
}), true);
assert.equal(pendingMigrationBlocksPower({
  ...aborting.pending_migration,
  source_undone: true,
  copies: [{ index: 0, name: "disk0", bytes: 1024, source: { id: "s1", name: "src", kind: "local" }, target: { id: "t1", name: "dst", kind: "local" } }],
}), false);

const sibling = { ...vm, id: "vm2", name: "VM 2" };
const attempt = new Map();
const first = await submitBulkPower("operator", "reboot", [vm, sibling], async (target, requestID) => {
  attempt.set(target.id, requestID);
  if (target.id === sibling.id) throw new Error("lost reply");
});
assert.deepEqual(first.accepted, [vm.id]);
assert.deepEqual(first.errors, { [sibling.id]: "lost reply" });
data.vms = [vm, sibling];
assert.notEqual(bulkPowerBlocker(sibling, "reboot", data, false, fullAccess), "");
data.hosts[1] = host("source");
assert.equal(bulkPowerBlocker(sibling, "reboot", data, false, fullAccess), "");
assert.match(bulkPowerBlocker(sibling, "reboot", { ...data, vms: [{ ...sibling, protected: true }] }, false, fullAccess), /Controller appliance/);
assert.match(bulkPowerBlocker(sibling, "reboot", { ...data, vms: [{ ...sibling, cluster_id: "c2" }] }, false, fullAccess), /Target changed/);
const later = [];
await submitBulkPower("operator", "reboot", [vm], async (target, requestID) => { later.push([target.id, requestID]); });
assert.equal(later.length, 1, "a new selection can request an independent reboot while a former sibling is unresolved");
assert.notEqual(later[0][1], attempt.get(vm.id));
const retry = [];
await submitBulkPower("operator", "reboot", [sibling], async (target, requestID) => { retry.push([target.id, requestID]); });
assert.deepEqual(retry, [[sibling.id, attempt.get(sibling.id)]]);

const before = {
  interfaces: [{ name: "eth0", mac: "02:00:00:00:00:01", mode: "dhcp", management: true }],
  dns: ["192.0.2.53"],
};
const nics = [
  { name: "eth0", kind: "physical", mac: before.interfaces[0].mac },
  { name: "br0", kind: "bridge", addresses: ["192.0.2.20/24"] },
];
const rows = rowsFromHost(nics, before);
assert.deepEqual(rows.map(r => r.name), ["eth0"]);
const after = specFromRows([{ ...rows[0], mode: "static", address: "192.0.2.10/24", gateway: "192.0.2.1", vlan: "21" }], "eth0", "192.0.2.54");
assert.equal(after.interfaces[0].vlan, 21);
assert.deepEqual(after.dns, ["192.0.2.54"]);
const secondInterface = { ...rows[0], name: "eth1", mac: "02:00:00:00:00:02" };
const movedManagement = specFromRows([{ ...rows[0], mode: "static", gateway: "192.0.2.1" }, secondInterface], "eth1", "");
assert.equal(movedManagement.interfaces[0].gateway, undefined, "only the management interface may send a gateway");
assert.deepEqual(diffRows(nics, after, before), [{ name: "eth0", now: "DHCP · management", proposed: "192.0.2.10/24 · via 192.0.2.1 · VLAN 21 · management", changed: true }]);
assert.equal(windowError(10), "");
assert.notEqual(windowError(1.5), "");
const view = { host_id: "source", management_network: { operation_id: "net-a", revision: 2, spec: after, current: before, window_seconds: 600 } };
assert.equal(editSeed(view.management_network), before);
assert.notEqual(networkReviewKey({ ...view, host_id: "target" }), networkReviewKey(view));
assert.notEqual(networkReviewKey({ ...view, management_network: { ...view.management_network, revision: 3 } }), networkReviewKey(view));
const applied = { ...view, state: "applied", connection: "fresh" };
assert.equal(reportedRollbackSeconds(applied), 0, "Core omits seconds_remaining at expiration");
assert.equal(reportedRollbackSeconds({ ...applied, connection: "stale" }), null);
assert.equal(reportedRollbackSeconds({ ...applied, management_network: { ...view.management_network, seconds_remaining: 59 } }), 59);

// Smart table validation, gateway suggestion, mode cycling, DNS & pending-change count
const nicsWithState = [
  { name: "nex0", kind: "physical", mac: "02:00:00:00:00:01", state: "up" },
  { name: "nex1", kind: "physical", mac: "02:00:00:00:00:02", state: "down" },
];
const stateRows = rowsFromHost(nicsWithState, {
  interfaces: [{ name: "nex0", mac: "02:00:00:00:00:01", mode: "dhcp", management: true }],
  dns: ["192.0.2.53"],
});
assert.equal(stateRows[0].linkUp, true);
assert.equal(stateRows[1].linkUp, false);
assert.equal(parseIPv4("192.0.2.10"), 0xc000020a);
assert.equal(parseIPv4("01.2.3.4"), null);
assert.equal(parseIPv4("256.0.0.1"), null);
assert.deepEqual(parseIPv4CIDR(""), { error: "Required for static" });
assert.deepEqual(parseIPv4CIDR("not-an-ip"), { error: "Not a valid IPv4 address" });
assert.deepEqual(parseIPv4CIDR("192.0.2.10"), { error: "Add a prefix, e.g. /24" });
assert.deepEqual(parseIPv4CIDR("192.0.2.10/"), { error: "Add a prefix, e.g. /24" });
assert.deepEqual(parseIPv4CIDR("192.0.2.10/33"), { error: "Prefix must be 0–32" });
assert.equal(parseIPv4CIDR("10.0.5.10/24").networkCIDR, "10.0.5.0/24");
assert.equal(suggestGateway("10.0.5.10/24"), "10.0.5.1");
assert.equal(suggestGateway("10.0.5.1/24"), "", "do not suggest the interface's own IP");
assert.equal(suggestGateway("10.0.5.10/32"), "");
assert.deepEqual(validateRow({ mode: "static", address: "", gateway: "", vlan: "" }), {
  address: "Required for static",
  gateway: "",
  vlan: "",
});
assert.deepEqual(validateRow({ mode: "static", address: "10.0.5.10/24", gateway: "10.0.6.1", vlan: "4095" }), {
  address: "",
  gateway: "Not inside 10.0.5.0/24",
  vlan: "VLAN must be 1–4094",
});
assert.deepEqual(validateRow({ mode: "static", address: "10.0.5.10/24", gateway: "bad", vlan: "0" }), {
  address: "",
  gateway: "Not a valid IPv4 address",
  vlan: "VLAN must be 1–4094",
});
assert.deepEqual(validateRow({ mode: "static", address: "10.0.5.10/24", gateway: "10.0.5.1", vlan: "100" }), {
  address: "",
  gateway: "",
  vlan: "",
});
assert.deepEqual(validateRow({ mode: "dhcp", address: "", gateway: "bad", vlan: "" }), {
  address: "",
  gateway: "",
  vlan: "",
});
assert.deepEqual(validateRow({ mode: "static", address: "10.0.5.10/24", gateway: "10.0.6.1", vlan: "" }, false), {
  address: "",
  gateway: "",
  vlan: "",
}, "non-management rows ignore gateway validation since Core strips non-management gateways");
assert.deepEqual(invalidDNSEntries(["1.1.1.1", "999.1.1.1", "8.8.8.8", "bad"]), ["999.1.1.1", "bad"]);
assert.equal(nextRowMode("disabled"), "dhcp");
assert.equal(nextRowMode("disabled", true), "static");
assert.equal(nextRowMode("dhcp"), "static");
assert.equal(nextRowMode("static"), "disabled");
assert.equal(countPendingChanges(stateRows, stateRows, "nex0", "nex0", ["192.0.2.53"], ["192.0.2.53"], ""), 0);
assert.equal(
  countPendingChanges(
    stateRows,
    [stateRows[0], { ...stateRows[1], gateway: "192.0.2.1" }],
    "nex0",
    "nex0",
    ["192.0.2.53"],
    ["192.0.2.53"],
    "",
  ),
  0,
  "gateway on a non-management row does not count as a pending change",
);
const editedRows = [
  { ...stateRows[0], mode: "static", address: "192.0.2.10/24", gateway: "192.0.2.1" },
  stateRows[1],
];
assert.equal(countPendingChanges(stateRows, editedRows, "nex0", "nex0", ["192.0.2.53"], ["192.0.2.53", "192.0.2.54"], ""), 4);
const fromTagArray = specFromRows(editedRows, "nex0", ["192.0.2.53", "192.0.2.54"]);
assert.deepEqual(fromTagArray.dns, ["192.0.2.53", "192.0.2.54"]);

const at = Date.parse("2026-11-01T03:00:00Z");
const stats = { start: new Date(at).toISOString(), step_seconds: 10 };
const series = [{ key: "cpu", values: [1.234, null, Number.NaN] }, { key: "memory", values: [8, 9] }];
assert.deepEqual(buildChartRows(stats, series, ms => String((ms - at) / 1000)), [
  { label: "0", cpu: 1.23, memory: 8 }, { label: "10", cpu: null, memory: 9 }, { label: "20", cpu: null, memory: null },
]);
assert.equal(lastNonNull(series[0].values), 1.234);

// Summary host merges carry unconfirmed management-network status without dropping full detail,
// and clear the applied banner state once a summary poll reports it is no longer applied.
const fullHost = {
  id: "h1",
  inventory: {
    hostname: "node1",
    disks: [{ name: "sda", size_bytes: 100 }],
    managed: { disk_migrations: [{ operation_id: "move" }] },
    management_network: { operation_id: "mn-1", stage: "applied", seconds_remaining: 500, spec: after, current: before },
  },
};
const appliedSummary = {
  id: "h1",
  inventory: {
    hostname: "node1",
    management_network: { operation_id: "mn-1", stage: "applied", seconds_remaining: 420 },
  },
};
const mergedApplied = mergeSummaryHosts([appliedSummary], [fullHost]);
assert.equal(mergedApplied[0].inventory.disks.length, 1, "summary poll preserves loaded full detail");
assert.equal(mergedApplied[0].inventory.managed.disk_migrations, undefined, "finished disk migrations clear");
assert.equal(mergedApplied[0].inventory.management_network.seconds_remaining, 420);
assert.equal(mergedApplied[0].inventory.management_network.spec, after);
const clearedSummary = mergeSummaryHosts([{ id: "h1", inventory: { hostname: "node1" } }], mergedApplied);
assert.equal(clearedSummary[0].inventory.management_network, undefined, "cleared once no longer applied");
assert.equal(clearedSummary[0].inventory.disks.length, 1);

globalThis.document = { documentElement: {}, visibilityState: "visible" };
const { mountUI } = await import("./ui-state-test-helpers.mjs");
const { HostsPage } = await import(bundleTestModule(
  new URL("./controller-ui/pages/hosts/HostsPage.tsx", import.meta.url), "controller-hosts-page", true,
));
const calls = [];
const ctx = {
  access: fullAccess, session: { username: "operator" },
  data: { ...data, clusters: [{ id: "c1" }, { id: "c2" }], sites: [], operations: [],
    hosts: [host("master"), { ...host("other"), cluster_id: "c2" }] },
  api: async path => { calls.push(path); return {}; },
  ensureFullHosts: () => calls.push("full"),
};
const React = await import("react");
let refresh;
const page = mountUI(() => {
  const [version, setVersion] = React.useState(0);
  refresh = setVersion;
  return HostsPage({ ctx: { ...ctx, sseVersion: version }, clusterID: "*", searchQuery: "" });
});
await page.settle();
assert.ok(!calls.some(path => path.endsWith("/updates")), "host list uses current inventory without shadowing it with an older update report");
calls.length = 0;
refresh(1);
await page.settle();
assert.ok(calls.includes("clusters/c2/members"), "all-cluster view refreshes secondary memberships");
assert.ok(calls.includes("full"), "full details refresh after a host change");
page.unmount();

// While a host updates, a slow inventory read must finish before the watch starts another.
{
  const original = globalThis.window;
  let tick;
  globalThis.window = {
    setInterval(callback, delay) { if (delay === 3000) tick = callback; return 1; },
    clearInterval() {},
  };
  const pending = [];
  const updating = { ...host("master"), inventory: { image: { operation: { action: "apply", state: "running" } } } };
  const watch = mountUI(HostsPage, {
    ctx: {
      ...ctx, data: { ...ctx.data, hosts: [updating] },
      reload: () => new Promise(resolve => pending.push(resolve)),
    },
    clusterID: "*", searchQuery: "",
  });
  await watch.settle();
  tick();
  tick();
  assert.equal(pending.length, 1, "a tick waits for the read before it");
  pending[0]();
  await watch.settle();
  tick();
  assert.equal(pending.length, 2, "the watch goes on once the read finishes");
  watch.unmount();
  globalThis.window = original;
}
console.log("Controller VM and host workflows ok");
