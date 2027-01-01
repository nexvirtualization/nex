// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { useState } from "react";
import { bundleTestModule, fullAccess } from "./test-helpers.mjs";
import { mountUI, uiNodes } from "./ui-state-test-helpers.mjs";

globalThis.document = { documentElement: {}, addEventListener() {}, removeEventListener() {} };
globalThis.window = { setInterval: () => 0, clearInterval() {} };
const { ActivityPage } = await import(bundleTestModule(
  new URL("./controller-ui/pages/activity/ActivityPage.tsx", import.meta.url), "controller-activity-recovery", true,
));
const { emptyRecord, recoveryStorage, usableStorageIDs } = await import(bundleTestModule(
  new URL("./controller-ui/pages/activity/recovery-model.ts", import.meta.url), "controller-activity-recovery-model",
));
const { rememberDraft, takeDraft } = await import(bundleTestModule(
  new URL("./vm-draft.ts", import.meta.url), "controller-activity-draft",
));
const sessionItems = new Map();
globalThis.sessionStorage = {
  getItem: key => sessionItems.get(key) ?? null,
  setItem: (key, value) => { sessionItems.set(key, String(value)); },
  removeItem: key => { sessionItems.delete(key); },
};

const clusters = [
  { id: "a", name: "Cluster A", master_host_id: "a-master" },
  { id: "b", name: "Cluster B", master_host_id: "b-master" },
];
const hosts = clusters.map(cluster => ({ id: cluster.master_host_id, cluster_id: cluster.id, connection: "fresh" }));
// A cluster-scoped ZFS repository has one ID and a pool, with its own record, on each host.
const sharedPoolHosts = [
  { id: "pool-a", name: "Data pool", kind: "zfs", record: "stale", vms: 2, recorded_vms: 5, host_id: "a-member-2", host_name: "member-02" },
  { id: "pool-a", name: "Data pool", kind: "zfs", record: "unreachable", detail: "host member-03 does not answer", vms: 0, host_id: "a-member-3", host_name: "member-03" },
  { id: "lost-a", name: "Lost pool", kind: "zfs", record: "missing", detail: "no record on master-01", vms: 0, host_id: "a-master", host_name: "master-01" },
  { id: "lost-a", name: "Lost pool", kind: "zfs", record: "corrupt", detail: "damaged on member-02", vms: 0, host_id: "a-member-2", host_name: "member-02" },
];
const ownRecord = { id: "own-a", name: "Own share", kind: "nfs", record: "ok", vms: 0, recorded_vms: 3, own_record: true, detail: "It holds none to recover." };
assert.deepEqual(recoveryStorage(sharedPoolHosts).map(({ id, hosts, usableHosts }) => [id, hosts.map(host => host.host_id), usableHosts]), [
  ["pool-a", ["a-member-2", "a-member-3"], 1],
  ["lost-a", ["a-master", "a-member-2"], 0],
], "hosts are grouped under their repository and only usable ones are counted");
assert.deepEqual(usableStorageIDs([sharedPoolHosts[1], sharedPoolHosts[0], sharedPoolHosts[0]]), ["pool-a"], "an unusable host listed first does not hide a usable one");
assert.deepEqual(usableStorageIDs([]), []);
assert.equal(emptyRecord({ record: "ok", vms: 0 }), true, "a record an import has just written holds nothing to recover");
assert.equal(emptyRecord({ record: "ok", vms: 1 }), false);
assert.equal(emptyRecord({ record: "missing", vms: 0 }), false, "a missing record stays a problem");
const requests = [];
let recoveryJob;
const api = async (path, method, body, _progress, _register, signal) => {
  const [, cluster,, action] = path.split("/");
  requests.push({ path, body, signal });
  if (action === "preflight") return new Promise(resolve => { finishPreflight = resolve; });
  if (action === "discover") return body.storage_ids ? {
    discovery: { vms: [{ vm_id: `vm-${cluster}`, name: "Example VM", status: "ready", former_host: "master-01", former_host_same_machine: true, storage_ids: body.storage_ids }] },
  } : { discovery: { repositories: [
    { id: `share-${cluster}`, name: "Example share", kind: "nfs", record: "ok", vms: 1, ...(cluster === "a" ? { host_id: "a-master", host_name: "master-01" } : {}) },
    { id: `pool-${cluster}`, name: "Data pool", kind: "zfs", record: "ok", vms: 1, host_id: `${cluster}-member` },
    ...(cluster === "a" ? [...sharedPoolHosts, ownRecord] : []),
  ] } };
  if (method === "POST") return { operation: { id: "recovery-op", status: "queued" } };
  assert.equal(method, "GET");
  return { supported: true, connection: "fresh", cluster_id: cluster, ...(recoveryJob ? { recovery: recoveryJob } : {}) };
};
let finishPreflight;
const failed = {
  id: "failed-create", host_id: "b-master", kind: "vm-create", status: "failed",
  actor: "operator", updated_at: "2026-11-27T00:00:00Z",
};
const navigations = [];
const props = {
  clusterID: "a", searchQuery: "", routeParams: new URLSearchParams({ tab: "recovery" }),
  conditions: [], onNotify() {}, onClearConditions() {},
  onNavigate: (...args) => navigations.push(args),
  ctx: {
    api, access: fullAccess, session: { username: "operator" },
    data: { clusters, hosts, operations: [failed], sites: [], vms: [], storage: [], media: [], networks: [], audit: [] },
  },
};
let updateProps;
const activity = mountUI(() => {
  const [current, setCurrent] = useState(props);
  updateProps = setCurrent;
  return ActivityPage(current);
}, {});
const render = change => {
  Object.assign(props, change);
  updateProps({ ...props });
  activity.flush();
};
const selected = [];
props.onSelectCluster = clusterID => {
  selected.push(clusterID);
  render({ clusterID });
};
render({});
const picker = () => activity.nodes().find(node => node.props["aria-label"] === "Select cluster for guided recovery");
const panel = () => activity.nodes().find(node => node.props.cluster && "canRecover" in node.props);
const byText = (ui, label) => ui.nodes().find(node => node.props.children === label);
const text = node => [].concat(node.props.children ?? []).filter(part => typeof part === "string").join("");
// Checkbox labels hold the repository rows, so read inside them too.
const deepNodes = ui => ui.nodes().flatMap(node => [node, ...uiNodes(node.props.label)]);
const hasText = (ui, label) => deepNodes(ui).some(node => text(node) === label);

assert.equal(picker().props.value, "a");
const a = panel();
const recovery = mountUI(a.type, a.props);
await recovery.settle();
// Recovery covers any surviving storage, names each repository's host, and says what needs a backup.
assert.ok(recovery.nodes().some(node => node.props.label === "Storage" && node.props.description === "Pick repositories"));
assert.equal(deepNodes(recovery).some(node => /shared storage/i.test(text(node)) || /shared/i.test(String(node.props.label ?? "")) || /shared/i.test(String(node.props.title ?? ""))), false,
  "the recovery wording no longer limits itself to shared storage");
assert.ok(hasText(recovery, "On master-01"), "a repository shows the host it is attached to");
assert.ok(hasText(recovery, "On a-member"), "a repository without a host name falls back to its host ID");
assert.ok(recovery.nodes().some(node => /inside a machine that is gone/.test(text(node)) && /Restore it from Backups/.test(text(node))));
const rowKeys = recovery.nodes().map(node => node.key).filter(key => /^(share|pool|lost)-a/.test(key ?? ""));
assert.equal(new Set(rowKeys).size, rowKeys.length, "no two storage rows share a React key");
const choice = id => recovery.nodes().filter(node => node.props["aria-describedby"] === `recovery-storage-${id}`);
assert.deepEqual(["share-a", "pool-a", "lost-a"].map(id => choice(id).length), [1, 1, 1], "a repository is one choice however many hosts hold it");
for (const label of ["On a-member", "On member-02", "On member-03", "host member-03 does not answer", "no record on master-01", "damaged on member-02"]) {
  assert.ok(hasText(recovery, label), `every host keeps its own row: ${label}`);
}
const badges = recovery.nodes().filter(node => node.props.status && node.props.label).map(node => node.props.status);
assert.deepEqual(badges, ["ok", "ok", "stale", "unreachable", "missing", "corrupt", "neutral"], "every host keeps its own record status");
assert.ok(hasText(recovery, "2 to recover · 5 in the record"));
assert.ok(hasText(recovery, "0 to recover · 3 in the record"));
assert.ok(recovery.nodes().some(node => node.props.label === "This cluster's own record"));
assert.ok(hasText(recovery, ownRecord.detail));
assert.equal(deepNodes(recovery).some(node => /are not counted/.test(text(node))), false, "Core says what the record holds");
choice("own-a")[0].props.onChange();
recovery.flush();
assert.ok(hasText(recovery, "Selecting it includes every host below. 2 of 3 hosts can be used now."));
assert.ok(hasText(recovery, "0 of 2 hosts can be used now."));
assert.equal(choice("pool-a")[0].props.disabled, false, "one usable host keeps the repository selectable");
assert.equal(choice("pool-a")[0].props.checked, true);
assert.equal(choice("lost-a")[0].props.disabled, true, "a repository no host can use is not selectable");
assert.equal(choice("lost-a")[0].props.checked, false);
const findVMs = () => byText(recovery, "Find VMs");
const toggle = id => { choice(id)[0].props.onChange(); recovery.flush(); };
toggle("pool-a");
assert.equal(choice("pool-a")[0].props.checked, false);
assert.equal(findVMs().props.disabled, false);
toggle("share-a");
assert.equal(findVMs().props.disabled, true, "nothing is selected once each repository is cleared once");
toggle("share-a");
toggle("pool-a");
findVMs().props.onClick();
await recovery.settle();
byText(recovery, "Review plan").props.onClick();
recovery.flush();
const pending = requests.at(-1);
assert.equal(pending.path, "clusters/a/recovery/preflight");
assert.deepEqual(pending.body.vms, [{ vm_id: "vm-a" }]);
assert.deepEqual(requests.find(r => r.body?.storage_ids)?.body.storage_ids, ["share-a", "pool-a"], "repositories on any host are selectable");
assert.deepEqual(pending.body.storage_ids, ["share-a", "pool-a"], "preflight names each repository once");
assert.equal(pending.signal.aborted, false);

picker().props.onChange("b");
assert.deepEqual(selected, ["b"], "the picker uses shell scope selection");
assert.equal(picker().props.value, "b");
assert.notEqual(panel().key, a.key, "changing scope remounts the target's recovery workflow");
recovery.unmount();
assert.equal(pending.signal.aborted, true, "leaving a scope cancels its preflight query");
finishPreflight({ preflight: { vms: [], ready: true } });

// The recovery itself names each repository once too.
const executing = mountUI(a.type, a.props);
await executing.settle();
byText(executing, "Find VMs").props.onClick();
await executing.settle();
byText(executing, "Review plan").props.onClick();
executing.flush();
finishPreflight({ preflight: { vms: [{ vm_id: "vm-a", name: "Example VM", checks: [], ready: true }], powered_off_hosts: [], confirmation_required: false, ready: true } });
await executing.settle();
byText(executing, "Recover VMs…").props.onClick();
executing.flush();
executing.nodes().find(node => node.props.confirmLabel === "Recover VMs").props.onConfirm();
await executing.settle();
const submitted = requests.find(r => r.path === "clusters/a/recovery" && r.body);
assert.deepEqual(submitted.body.storage_ids, ["share-a", "pool-a", "own-a"], "the recovery names each repository once");
executing.unmount();

// A host to confirm that shares its name with one of this cluster is named as another installation; Core gets the plain names.
const confirming = mountUI(a.type, a.props);
await confirming.settle();
byText(confirming, "Find VMs").props.onClick();
await confirming.settle();
byText(confirming, "Review plan").props.onClick();
confirming.flush();
finishPreflight({ preflight: { vms: [{ vm_id: "vm-a", name: "Example VM", checks: [], ready: true }],
  powered_off_hosts: ["master-01", "old-node"], same_name_hosts: ["master-01"], confirmation_required: true, ready: true } });
await confirming.settle();
assert.ok(hasText(confirming, "was on master-01 (this machine, before it was reinstalled)"));
byText(confirming, "Recover VMs…").props.onClick();
confirming.flush();
confirming.nodes().find(node => node.props.label === "I confirm these hosts are powered off: another installation named master-01, old-node")
  .props.onChange({ currentTarget: { checked: true } });
confirming.flush();
confirming.nodes().find(node => node.props.confirmLabel === "Recover VMs").props.onConfirm();
await confirming.settle();
assert.deepEqual(requests.filter(r => r.path === "clusters/a/recovery" && r.body).at(-1).body.powered_off_hosts, ["master-01", "old-node"]);
confirming.unmount();
const b = panel();
const otherRecovery = mountUI(b.type, b.props);
await otherRecovery.settle();
assert.equal(requests.at(-1).path, "clusters/b/recovery/discover");
assert.ok(byText(otherRecovery, "Find VMs"));
assert.equal(byText(otherRecovery, "Recover VMs…"), undefined, "the former target's plan cannot confirm on the new scope");
otherRecovery.unmount();

const draft = { cluster_id: "b", name: "Retry VM" };
rememberDraft(failed.id, draft, "operator");
render({ routeParams: new URLSearchParams({ tab: "tasks", item: failed.id }) });
assert.ok(byText(activity, "Edit and try again"));
render({ ctx: { ...props.ctx, access: { full_access: false, access: [] } } });
assert.equal(byText(activity, "Edit and try again"), undefined);
render({ ctx: { ...props.ctx, access: fullAccess, session: { username: "other" } } });
assert.equal(byText(activity, "Edit and try again"), undefined);
render({ ctx: { ...props.ctx, session: { username: "operator" } } });
byText(activity, "Edit and try again").props.onClick();
assert.deepEqual(navigations.at(-1), ["vms", { cluster: "b", create: "1" }]);
assert.deepEqual(takeDraft("b", "operator"), draft);
activity.unmount();

// Core says whether cancelling would still end a VM; the page offers Cancel only then.
const cancelOffered = async change => {
  recoveryJob = {
    id: "job-a", cluster_id: "a", state: "running", plan: { storage_ids: ["share-a"] },
    vms: [{ vm_id: "vm-a", name: "Example VM", stage: "imported" }],
    created_at: "2026-11-27T00:00:00Z", updated_at: "2026-11-27T00:00:00Z", ...change,
  };
  const ui = mountUI(a.type, a.props);
  await ui.settle();
  const offered = Boolean(byText(ui, "Cancel recovery"));
  const said = deepNodes(ui).map(text).filter(Boolean);
  ui.unmount();
  return { offered, said };
};
assert.equal((await cancelOffered({ cancellable: true })).offered, true, "Core says a VM can still be ended");
const begun = await cancelOffered({});
assert.equal(begun.offered, false, "the page does not work out the answer from the stages");
assert.ok(begun.said.some(line => /can no longer be cancelled/.test(line)));
const cancelling = await cancelOffered({ cancel_requested: true });
assert.equal(cancelling.offered, false);
assert.ok(cancelling.said.some(line => /^Cancelling\./.test(line)));
