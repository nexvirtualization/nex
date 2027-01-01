// SPDX-License-Identifier: AGPL-3.0-only
// The Backups page follows the repository listing: Refresh, last listed, incomplete, missing and
// unrestorable points, no deletion of another cluster's backups, and a replace that names the
// snapshots it deletes.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import React from "react";
import { bundleExports, fullAccess } from "./test-helpers.mjs";
import { mountUI } from "./ui-state-test-helpers.mjs";

const { BackupsPage, RestoreModal, HoldButton, PointExplorerDrawer, DeletePointsModal, deletionTargets, WorkloadDetails, runNote, runResult, pointCondition } = await bundleExports(`
  export { BackupsPage } from "./controller-ui/pages/backups/BackupsPage";
  export { RestoreModal } from "./controller-ui/pages/backups/RestoreModal";
  export { HoldButton } from "./controller-ui/pages/backups/RestoreParts";
  export { PointExplorerDrawer, DeletePointsModal, deletionTargets } from "./controller-ui/pages/backups/BackupModals";
  export { WorkloadDetails, runNote, runResult } from "./controller-ui/pages/backups/BackupWorkloads";
  export { pointCondition } from "./backup-types";
`, "controller-backups-refresh");

globalThis.window = globalThis;
globalThis.document ??= { visibilityState: "hidden" };
const events = new EventTarget();
globalThis.addEventListener = events.addEventListener.bind(events);
globalThis.removeEventListener = events.removeEventListener.bind(events);
globalThis.matchMedia = (query) => ({ matches: query.includes("reduced-motion"), addEventListener() {}, removeEventListener() {} });

const cluster = { id: "cluster-a", name: "Alpha", master_host_id: "host-a" };
const host = { id: "host-a", hostname: "Host A", cluster_id: cluster.id, connection: "fresh" };
const vm = { id: "01234567-89ab-4def-8123-456789abcdef", name: "web", cluster_id: cluster.id, host_id: host.id, state: "shut off", freshness: "fresh" };
const storage = {
  id: "local-a", name: "Local", kind: "dir", cluster_id: cluster.id, host_id: host.id, status: "succeeded",
  access: { readable: true, writable: true, status: "healthy" }, capabilities: { thin: true, vm_disk: true },
};
const data = { sites: [], clusters: [cluster], hosts: [host], networks: [], storage: [storage], vms: [vm], operations: [], media: [], bonds: [] };
const context = { data, access: fullAccess, session: { username: "operator" }, reload: async () => {} };

const repo = { id: "repo-a", name: "Archive", cluster_id: cluster.id, kind: "nfs" };
const point = (id, extra = {}) => ({
  id, repository_id: repo.id, cluster_id: cluster.id, path: `Site/Alpha/vms/web/${id}`, source_vm_id: vm.id,
  source_vm_name: vm.name, captured_at: `2026-12-${id.slice(6, 8)}T02:00:00Z`, consistency: "stopped", manifest_sha256: "a".repeat(64), own: true, ...extra,
});
const points = [
  point("20261201T020000Z-aaaaaaaaaaaa"),
  point("20261202T020000Z-bbbbbbbbbbbb", { missing: true }),
  point("20261203T020000Z-cccccccccccc", { backup_type: "incremental", unrestorable: "parent missing" }),
  point("20261204T020000Z-dddddddddddd", { cluster_id: "cluster-b", own: false }),
];
const [ownPoint, missingPoint, unrestorablePoint, otherPoint] = points;

const previews = [];
function preview(body) {
  previews.push(body);
  const mapped = body.network_map?.["net-a"]?.network_id;
  return {
    vm_id: vm.id, name: body.new_vm_name || vm.name, original_id: true, original_name: body.new_vm_name === vm.name, source_cluster_id: cluster.id,
    mode: body.original_vm_id ? "replace" : "original", suggested_storage_id: "recorded",
    adapters: ["52:54:00:12:34:56", "52:54:00:12:34:57"].map((mac) => ({
      recorded: { network_id: "net-a", mac, model: "virtio" },
      network: { id: "net-a", name: "DMZ", choices: [{ id: "net-b", name: "Public" }] },
      match: mapped ? "mapped" : "unmatched", target_name: mapped && "Public",
      target_mac: mapped && mac.endsWith(":56") ? "52:54:00:aa:bb:cc" : undefined,
    })),
    advisories: [{ code: "media_missing", message: "The disc was left out. Attach it before starting." }],
  };
}

// The Backups page's summaries, answered empty.
const summary = (path) =>
  path.includes("/backup-workloads?") ? { items: [], offset: 0, total: 0, counts: { all: 0, failed: 0, unprotected: 0, never_tested: 0, paused: 0 }, cluster: { workloads: 0, points: 0 }, observed_at: "2026-12-09T00:00:00Z" }
  : path.includes("/backup-activity?") ? { from: "2026-12-08T00:00:00Z", to: "2026-12-09T12:00:00Z", now: "2026-12-09T00:00:00Z", workloads: 0, slots: [] }
  : [];
const text = (n) => [].concat(n.props.children ?? []).join("");
const find = (view, props) => {
  const found = view.nodes().find(({ props: actual }) => Object.entries(props).every(([k, v]) => Object.is(actual[k], v)));
  assert.ok(found, `Missing control ${JSON.stringify(props)}`);
  return found;
};
const none = (view, props, why) =>
  assert.equal(view.nodes().some(({ props: actual }) => Object.entries(props).every(([k, v]) => Object.is(actual[k], v))), false, why);
// The restore modal asks one thing per step: mode and name, host and storage, then the review.
const press = (view, label) => { view.nodes().find((n) => text(n) === label).props.onClick(); view.flush(); };
const restoreBlocked = (view) => view.nodes().find((n) => n.type === HoldButton).props.disabled;
const toReview = (view) => { press(view, "Continue"); press(view, "Continue"); };
const innerPage = (Page) => (props) => {
  const el = Page(props);
  return el.type(el.props);
};

// The repositories view and the restore points view.
const listingAPI = (requests, listings) => async (path, method, body) => {
  if (method === "POST") {
    requests.push({ path, body });
    return { operation: { id: "op-refresh" } };
  }
  if (path.endsWith("/backup-repositories")) return [repo];
  if (path.includes("/backup-catalog")) {
    return { items: points, total: points.length, generation: "g".repeat(64), own_total: 2, own_backup_times: [], listings };
  }
  if (path.includes("/backup-runs")) return { items: [], total: 0, generation: "g".repeat(64), attention_count: 0 };
  return summary(path);
};
const mountView = (tab, api, extra = {}) => mountUI(innerPage(BackupsPage), {
  ctx: { ...context, api, ...extra }, clusterID: cluster.id, routeParams: new URLSearchParams({ tab }),
  searchQuery: "", onNotify() {}, onNavigate() {},
});
{
  const requests = [];
  const reads = [];
  const listed = listingAPI(requests, [{ repository_id: repo.id, listed_at: "2026-12-08T10:00:00Z", incomplete: true }]);
  // The repositories answer arrives after the other reads, as it may over the network.
  const later = () => new Promise((resolve) => setTimeout(resolve, 5));
  const view = mountView("repositories", async (path, method, ...rest) => {
    if (method === "GET") reads.push(path);
    if (path.endsWith("/backup-repositories")) await later();
    return listed(path, method, ...rest);
  });
  const settle = async () => { await view.settle(); await later(); await later(); await view.settle(); };
  await settle();
  const count = (part) => reads.filter((path) => path.includes(part)).length;
  assert.equal(count("/backup-catalog?repository_id=repo-a"), 1, "each repository is counted once on mount");
  assert.equal(count("/backup-workloads?"), 1, "the workloads are read once on mount");
  find(view, { children: "Refresh", loading: false }).props.onClick();
  await settle();
  assert.equal(count("/backup-catalog?repository_id=repo-a"), 2, "a refresh counts each repository once more");
  assert.equal(count("/backup-workloads?"), 2, "a refresh reads the workloads once more");

  const refresh = find(view, { "aria-label": "Refresh Archive" });
  for (const old of ["Import / Rescan", "Rebuild catalog"]) none(view, { children: old }, `${old} is gone`);
  assert.ok(view.nodes().some((n) => String(n.props.title ?? "").startsWith("Backups last listed ")), "the row says when the repository was last listed");
  assert.ok(view.nodes().some((n) => text(n).includes("could not be read")), "an incomplete listing is shown as a warning");

  await refresh.props.onClick();
  await view.settle();
  assert.equal(requests.length, 1);
  assert.equal(requests[0].path, "clusters/cluster-a/backup-repositories/repo-a/refresh");
  assert.deepEqual(Object.keys(requests[0].body), ["request_id"]);
  view.unmount();
}
{
  const view = mountView("points", listingAPI([], []));
  await view.settle();
  assert.ok(view.nodes().some((n) => text(n).includes("missing")), "a missing backup says so");
  assert.ok(view.nodes().some((n) => text(n).includes("unrestorable: parent missing")));
  assert.ok(view.nodes().some((n) => text(n).includes("other cluster")));

  find(view, { "aria-label": `Delete ${ownPoint.id}` });
  find(view, { "aria-label": `Delete ${otherPoint.id}` });
  find(view, { "aria-label": `Select restore point ${otherPoint.id} in Archive` });
  find(view, { "aria-label": `Select restore point ${ownPoint.id} in Archive` });
  // Core refuses to delete or protect a backup the repository no longer holds.
  for (const label of [`Delete ${missingPoint.id}`, `Select restore point ${missingPoint.id} in Archive`]) {
    none(view, { "aria-label": label }, `a missing backup offers no ${label}`);
  }
  assert.equal(view.nodes().filter((n) => n.props["aria-label"] === "Protect point").length, 3, "protect on every available backup");

  // Select all takes all available backups.
  find(view, { "aria-label": "Select every restore point on this page" }).props.onChange({ currentTarget: { checked: true } });
  view.flush();
  assert.ok(view.nodes().some((n) => text(n) === "Delete 3 selected"), "select all leaves out the missing backup");

  // A missing or unrestorable backup cannot be restored; another cluster's backup can be restored as new.
  const restoreButtons = view.nodes().filter((n) => text(n) === "Restore…" && n.props.size === "compact-xs");
  assert.equal(restoreButtons.length, 4);
  assert.deepEqual(restoreButtons.map((b) => Boolean(b.props.disabled)), [false, true, true, false], "in Core's order: own, missing, unrestorable, other");
  // The reason sits on a wrapper, so it shows although the button is disabled.
  const reasons = view.nodes().filter((n) => n.props.label === "The repository no longer holds this backup." && n.props.children?.type === "span");
  assert.equal(reasons.length, 2, "Test restore and Restore wrap their disabled button in a span");
  view.unmount();
}

// A restored VM keeps its successful result and the inspector lists each heads-up.
{
  const base = listingAPI([], []);
  const run = {
    operation_id: "restore-1", kind: "backup-restore-as-new", status: "succeeded", repository_id: repo.id,
    new_vm_id: vm.id, updated_at: ownPoint.captured_at,
    advisories: [{ code: "device_missing", subject: "Camera", message: "Camera left out. Connect it later." }],
  };
  const view = mountView("runs", async (path) => path.endsWith("/backup-runs")
    ? { items: [run], total: 1, generation: "g".repeat(64), attention_count: 0 } : base(path));
  await view.settle();
  find(view, { children: "Succeeded", className: "bk-st bk-ok" });
  find(view, { children: "1 heads-up", className: "bk-st bk-warn" });
  find(view, { "aria-label": "Inspect run restore-1" }).props.onClick();
  view.flush();
  const alerts = find(view, { items: run.advisories });
  const details = mountUI(alerts.type, alerts.props);
  assert.ok(details.nodes().some((n) => text(n).includes(run.advisories[0].message)));
  details.unmount();
  view.unmount();
}

// A repository that has not been listed yet says so.
{
  const api = async (path) => {
    if (path.endsWith("/backup-repositories")) return [repo];
    if (path.includes("/backup-catalog")) return { items: [], total: 0, generation: "g".repeat(64), listings: [] };
    if (path.includes("/backup-runs")) return { items: [], total: 0, generation: "g".repeat(64), attention_count: 0 };
    return summary(path);
  };
  const view = mountView("repositories", api);
  await view.settle();
  assert.ok(view.nodes().some((n) => text(n) === " · not listed yet"));
  view.unmount();
}

// The replace confirmation lists the VM's snapshots and sends exactly those IDs.
{
  const snapshots = [
    { id: "snap-1", vm_id: vm.id, name: "Before upgrade", created_at: "2026-12-05T08:00:00Z", spec_revision: 1 },
    { id: "snap-2", vm_id: vm.id, name: "Nightly", created_at: "2026-12-06T08:00:00Z", spec_revision: 1, origin: "schedule" },
  ];
  const requests = [];
  const api = async (path, method, body) => {
    if (path === `vms/${vm.id}/snapshots`) return snapshots;
    if (path.endsWith("/backup-restore/preview")) return preview(body);
    if (path.includes("/files?")) return { repository_id: repo.id, path: "", kind: "nfs", entries: [] };
    requests.push({ path, body });
    return { operation: { id: "op-replace" } };
  };
  const view = mountUI(RestoreModal, {
    opened: true, onClose() {}, api, cluster, data, access: fullAccess, point: ownPoint, repos: [repo],
    busy: false, unavailable: false, onNotify() {}, onCompleted: async () => {},
  });
  await view.settle();
  find(view, { label: "Restore mode" }).props.onChange("replace");
  await view.settle();
  toReview(view);
  find(view, { label: "Network DMZ from the backup" }).props.onChange({ currentTarget: { value: "net-b" } });
  await view.settle();
  assert.equal(previews.at(-1).original_vm_id, vm.id);
  assert.equal(previews.at(-1).new_vm_id, undefined);
  const start = view.nodes().find((n) => text(n) === "Replace original VM…");
  assert.ok(start, "replace review button");
  assert.equal(start.props.disabled, false);
  start.props.onClick();
  await view.settle();
  const confirm = find(view, { title: "Replace web from backup?", opened: true });
  const listed = view.nodes().filter((n) => n.props.component === "li").map(text);
  assert.deepEqual(listed.map((line) => line.split(" · ")[0]), ["Before upgrade", "Nightly"], "the confirmation lists the snapshots it deletes");
  assert.ok(view.nodes().some((n) => text(n).startsWith("These snapshots will be deleted (2)")));
  await confirm.props.onConfirm();
  await view.settle();
  assert.equal(requests.length, 1);
  assert.equal(requests[0].path, "clusters/cluster-a/backup-restore-replace");
  assert.deepEqual(requests[0].body.snapshot_ids, ["snap-1", "snap-2"]);
  assert.equal(requests[0].body.host_id, undefined, "a replace runs on the VM's own host and names none");
  assert.equal(requests[0].body.confirm_replace, true);
  assert.equal(requests[0].body.request_id, previews.at(-1).request_id);
  assert.deepEqual(requests[0].body.network_map, { "net-a": { network_id: "net-b" } });
  view.unmount();
}

// Another cluster's backup can replace a matching VM.
{
  const api = async () => ({ repository_id: repo.id, path: "", kind: "nfs", entries: [] });
  const view = mountUI(RestoreModal, {
    opened: true, onClose() {}, api, cluster, data, access: fullAccess, point: otherPoint, repos: [repo],
    busy: false, unavailable: false, onNotify() {}, onCompleted: async () => {},
  });
  await view.settle();
  assert.deepEqual(find(view, { label: "Restore mode" }).props.options.map((o) => o.value), ["new", "replace"], "matching VM can be replaced from any cluster");
  view.unmount();
}

// A test restore can reclaim the original identity when the old VM has gone.
{
  const api = async (path, method, body) => path.endsWith("/backup-restore/preview")
    ? { ...preview(body), autostart: true, policies: ["Nightly"] }
    : { repository_id: repo.id, path: "", kind: "nfs", entries: [] };
  const view = mountUI(RestoreModal, {
    opened: true, onClose() {}, api, cluster, data: { ...data, vms: [] }, access: fullAccess, point: ownPoint, repos: [repo], verifyPreset: true,
    busy: false, unavailable: false, onNotify() {}, onCompleted: async () => {},
  });
  await view.settle();
  assert.deepEqual(find(view, { label: "Restore mode" }).props.options.map((o) => o.value), ["new"], "no replace option in a test restore");
  find(view, { copyNote: "restored, stopped" });
  assert.ok(view.nodes().some((n) => text(n).includes("Keeps its ID")));
  toReview(view);
  assert.ok(view.nodes().some((n) => text(n).includes("Autostart is on")));
  assert.ok(view.nodes().some((n) => text(n).includes("Nightly")));
  view.unmount();
}

// Switching to replace takes storage on the VM's own host, never one picked for another host, and
// a VM's host without storage asks for storage there, not for another host.
{
  const hostB = { ...host, id: "host-b", hostname: "Host B" };
  const storageB = { ...storage, id: "local-b", host_id: hostB.id };
  const mount = (storageList) => mountUI(RestoreModal, {
    opened: true, onClose() {}, api: async () => ({ repository_id: repo.id, path: "", kind: "nfs", entries: [] }), cluster,
    data: { ...data, hosts: [host, hostB], storage: storageList }, access: fullAccess, point: ownPoint, repos: [repo],
    busy: false, unavailable: false, onNotify() {}, onCompleted: async () => {},
  });
  let view = mount([storage, storageB]);
  await view.settle();
  press(view, "Continue");
  find(view, { label: "Target host" }).props.onChange(hostB.id);
  view.flush();
  assert.equal(find(view, { label: "Destination VM storage" }).props.value, storageB.id);
  press(view, "Back");
  find(view, { label: "Restore mode" }).props.onChange("replace");
  view.flush();
  press(view, "Continue");
  assert.equal(find(view, { label: "Destination VM storage" }).props.value, storage.id, "replace re-picks storage on the VM's host");
  view.unmount();

  view = mount([storageB]);
  await view.settle();
  find(view, { label: "Restore mode" }).props.onChange("replace");
  view.flush();
  press(view, "Continue");
  assert.equal(find(view, { label: "Destination VM storage" }).props.error, "No storage is ready for VM disks on this host. Register storage here.");
  view.unmount();
}

// The review shows the recorded identity, disks and adapters. Each network gets one answer.
{
  const manifest = {
    captured_spec: { cpu: { count: 2, sockets: 0, cores: 0, threads: 0 }, memory: { size_mib: 4096 }, disks: [{ size_gib: 40 }] },
    disks: [{ target: "vda", filename: "vda.nexidx", size: 192 * 1024 }],
  };
  const requests = [];
  const api = async (path, method, body) => {
    if (path.endsWith("/backup-restore/preview")) return preview(body);
    if (path.includes("/files?")) return { repository_id: repo.id, path: "", kind: "nfs", entries: [], content: JSON.stringify(manifest) };
    requests.push({ path, body });
    return { operation: { id: "op-new" } };
  };
  const notices = [];
  const view = mountUI(RestoreModal, {
    opened: true, onClose() {}, api, cluster, access: fullAccess, point: ownPoint, repos: [repo], runs: [],
    data: { ...data, storage: [storage, { ...storage, id: "recorded", name: "Recorded" }] },
    busy: false, unavailable: false, onNotify: (message) => notices.push(message), onCompleted: async () => {},
  });
  await view.settle();
  assert.equal(find(view, { label: "Restored VM name" }).props.value, vm.name);
  const count = previews.length;
  for (const value of ["web-c", "web-co", "web-copy"]) {
    find(view, { label: "Restored VM name" }).props.onChange({ currentTarget: { value } });
    view.flush();
  }
  assert.equal(previews.length, count, "typing does not scan the repository per keypress");
  press(view, "Continue");
  await view.settle();
  assert.equal(find(view, { label: "Destination VM storage" }).props.value, "recorded");
  press(view, "Continue");
  const questions = view.nodes().filter((n) => n.props.label === "Network DMZ from the backup");
  assert.equal(questions.length, 1, "the adapters share one question");
  assert.equal(view.nodes().find((n) => typeof n.props.onDone === "function").props.disabled, false);
  questions[0].props.onChange({ currentTarget: { value: "net-b" } });
  await view.settle();
  assert.equal(previews.at(-1).network_map["net-a"].network_id, "net-b");
  const shown = view.nodes().map(text);
  for (const line of ["web-copy", "on Host A", "vda", "40 GiB", "to Recorded", "52:54:00:aa:bb:cc", "Recorded MAC · 52:54:00:12:34:56", "52:54:00:12:34:57", "Public"]) {
    assert.ok(shown.includes(line), `the review shows ${line}`);
  }
  assert.ok(shown.some((line) => line.includes("2 vCPU · 4096 MiB RAM")), "the review shows the VM's size");
  const checks = view.nodes().find((n) => Array.isArray(n.props.checks)).props.checks;
  assert.deepEqual(checks.map((c) => [c.label, c.tone]), [
    ["Backup contents", "ok"], ["Backup repository", "warn"], ["Target host", "ok"], ["Destination storage", "ok"], ["Test restore", "info"],
  ]);
  await view.nodes().find((n) => typeof n.props.onDone === "function").props.onDone();
  await view.settle();
  assert.equal(requests[0].path, "clusters/cluster-a/backup-restore");
  const { request_id, new_vm_id, ...sent } = requests[0].body;
  assert.equal(request_id, previews.at(-1).request_id);
  assert.equal(new_vm_id, vm.id);
  assert.deepEqual(sent, { network_map: { "net-a": { network_id: "net-b" } }, repository_id: repo.id, recovery_point_id: ownPoint.id, storage_id: "recorded", host_id: host.id, new_vm_name: "web-copy" });
  assert.deepEqual(notices, ["web-copy: restore as new requested"]);
  assert.ok(view.nodes().some((n) => text(n) === "Restore requested"), "the accepted request is shown before the modal closes");
  view.unmount();
}

// A host with no usable storage holds the second step, and says why.
{
  const view = mountUI(RestoreModal, {
    opened: true, onClose() {}, api: async () => ({ repository_id: repo.id, path: "", kind: "nfs", entries: [] }), cluster,
    data: { ...data, storage: [] }, access: fullAccess, point: ownPoint, repos: [repo],
    busy: false, unavailable: false, onNotify() {}, onCompleted: async () => {},
  });
  await view.settle();
  const proceed = () => view.nodes().find((n) => text(n) === "Continue");
  const status = () => text(view.nodes().find((n) => n.props.role === "status"));
  assert.equal(proceed().props.disabled, false, "the first step does not ask for storage");
  assert.equal(status(), "");
  press(view, "Continue");
  assert.equal(proceed().props.disabled, true);
  assert.equal(status(), find(view, { label: "Destination VM storage" }).props.error);
  assert.ok(status(), "the step names what is missing");
  view.unmount();
}

// A restore whose reply was lost reopens on the review with only Retry restore, and the retry
// replays the same request.
{
  const requests = [];
  let lost = true;
  const api = async (path, method, body) => {
    if (path.endsWith("/backup-restore/preview")) return preview(body);
    if (method !== "POST") return { repository_id: repo.id, path: "", kind: "nfs", entries: [] };
    requests.push(body);
    if (lost) throw Object.assign(new Error("gateway timeout"), { status: 504 });
    return { operation: { id: "op-retry" } };
  };
  const mount = () => mountUI(RestoreModal, {
    opened: true, onClose() {}, api, cluster, data, access: fullAccess, point: ownPoint, repos: [repo],
    busy: false, unavailable: false, onNotify() {}, onCompleted: async () => {},
  });
  let view = mount();
  await view.settle();
  toReview(view);
  await view.nodes().find((n) => typeof n.props.onDone === "function").props.onDone();
  await view.settle();
  view.unmount();

  view = mount();
  await view.settle();
  const labels = view.nodes().map(text);
  assert.ok(labels.includes("Retry restore"), "the reopened restore is on the review");
  assert.ok(!labels.includes("Continue") && !labels.includes("Restore without holding"));
  none(view, { instant: true }, "no second way to send a new restore");
  assert.equal(view.nodes().find((n) => text(n) === "Cancel").props.disabled, true);
  lost = false;
  press(view, "Retry restore");
  await view.settle();
  assert.equal(requests.length, 2);
  assert.deepEqual(requests[1], requests[0], "the retry replays the held request");
  view.unmount();
}

// The hold button: a hold is dropped when the button is disabled under it, and a finished hold
// calls the handler of the latest render, once.
{
  const frames = new Map();
  let nextFrame = 1;
  globalThis.requestAnimationFrame = (callback) => { frames.set(nextFrame, callback); return nextFrame++; };
  globalThis.cancelAnimationFrame = (id) => frames.delete(id);
  const runFrame = (elapsed) => {
    const [[id, callback]] = frames;
    frames.delete(id);
    callback(performance.now() + elapsed);
  };
  const mountHold = (props) => {
    let rerender;
    const view = mountUI(() => { rerender = React.useState(0)[1]; return HoldButton(props); }, {});
    const button = () => view.nodes()[0];
    return { view, button, update(change) { Object.assign(props, change); rerender((n) => n + 1); view.flush(); } };
  };
  const fill = (hold) => hold.view.nodes().find((n) => n.props.className === "rw-hold-fill").props.style.transform;

  const calls = [];
  let hold = mountHold({ disabled: false, busy: false, instant: false, onDone: () => calls.push("first"), children: "Hold to restore" });
  hold.button().props.onPointerDown();
  runFrame(400);
  hold.view.flush();
  assert.notEqual(fill(hold), "scaleX(0)", "the hold is filling");
  hold.update({ disabled: true });
  assert.equal(frames.size, 0, "disabling the button stops the hold");
  assert.equal(fill(hold), "scaleX(0)");
  assert.deepEqual(calls, []);
  hold.view.unmount();

  hold = mountHold({ disabled: false, busy: false, instant: false, onDone: () => calls.push("first"), children: "Hold to restore" });
  hold.button().props.onPointerDown();
  runFrame(400);
  hold.update({ onDone: () => calls.push("latest") });
  runFrame(2000);
  hold.view.flush();
  assert.deepEqual(calls, ["latest"]);
  hold.button().props.onPointerUp();
  hold.button().props.onPointerDown();
  assert.equal(frames.size, 0, "a finished hold does not fire again");
  hold.update({ busy: true });
  hold.update({ busy: false });
  assert.equal(fill(hold), "scaleX(0)", "a refused request rearms the button");
  hold.button().props.onPointerDown();
  assert.equal(frames.size, 1);
  hold.view.unmount();
}

// The point drawer offers Delete and Protect only for a backup Core can change.
{
  const drawer = (point) => mountUI(PointExplorerDrawer, {
    opened: true, onClose() {}, api: async () => [], cluster, data, access: fullAccess, point, repos: [repo],
    onOpenRestore() {}, onRecreateApp() {}, onToggleProtect: async () => {}, onDeletePoint() {}, busy: false,
  });
  for (const [name, p, offered] of [["own", ownPoint, true], ["missing", missingPoint, false], ["other cluster", otherPoint, true]]) {
    const view = drawer(p);
    await view.settle();
    for (const label of ["Delete", "Protect"]) {
      assert.equal(view.nodes().some((n) => text(n) === label), offered, `${name} point: ${label} ${offered ? "offered" : "hidden"}`);
    }
    view.unmount();
  }
}

// The replace review refuses what Core would refuse and says what it could not read.
{
  const review = async (snapshotsReply) => {
    const requests = [];
    const api = async (path, method, body) => {
      if (path === `vms/${vm.id}/snapshots`) return snapshotsReply();
      if (path.endsWith("/backup-restore/preview")) return preview(body);
      if (path.includes("/files?")) return { repository_id: repo.id, path: "", kind: "nfs", entries: [] };
      requests.push({ path, body });
      return { operation: { id: "op-replace" } };
    };
    const view = mountUI(RestoreModal, {
      opened: true, onClose() {}, api, cluster, data, access: fullAccess, point: ownPoint, repos: [repo],
      busy: false, unavailable: false, onNotify() {}, onCompleted: async () => {},
    });
    await view.settle();
    find(view, { label: "Restore mode" }).props.onChange("replace");
    await view.settle();
    toReview(view);
    view.nodes().find((n) => text(n) === "Replace original VM…").props.onClick();
    await view.settle();
    return { view, requests };
  };
  const confirmOpen = (view) => view.nodes().some((n) => n.props.title === "Replace web from backup?" && n.props.opened === true);

  const many = Array.from({ length: 33 }, (_, i) => ({ id: `snap-${i}`, vm_id: vm.id, name: `s${i}`, created_at: "2026-12-05T08:00:00Z", spec_revision: 1 }));
  let r = await review(async () => many);
  assert.ok(r.view.nodes().some((n) => text(n) === "web has 33 snapshots. Delete all but 32, then replace."));
  assert.equal(confirmOpen(r.view), false, "more than 32 snapshots: no confirmation");
  r.view.unmount();

  r = await review(async () => { throw new Error("host unreachable"); });
  assert.ok(r.view.nodes().some((n) => text(n).startsWith("Could not read the VM's snapshots: ")), "a failed read is shown");
  assert.equal(confirmOpen(r.view), false, "a failed read: no confirmation");
  r.view.unmount();

  r = await review(async () => []);
  assert.ok(r.view.nodes().some((n) => text(n) === "This VM has no snapshots."));
  await r.view.nodes().find((n) => n.props.title === "Replace web from backup?").props.onConfirm();
  await r.view.settle();
  assert.deepEqual(r.requests[0].body.snapshot_ids, [], "an empty list is sent, so Core refuses snapshots made since");
  r.view.unmount();
}

// With the master offline, VM backups still start on the VM's host: Back up now stays enabled.
// Running a whole job and changing jobs still need the master.
{
  const offlineHost = { ...host, connection: "stale" };
  const policy = {
    id: "pol-a", schedule_id: "sch-a", cluster_id: cluster.id, name: "Nightly", enabled: true, repository_id: repo.id,
    capture_mode: "stopped", time_zone: "UTC", rule: { frequency: "daily", hour: 2, minute: 0 }, vm_ids: [vm.id],
    retention: { keep_latest: 7 }, revision: 1, run_requested_at: "2026-12-10T09:00:00Z",
  };
  const api = async (path) => {
    if (path.endsWith("/backup-repositories")) return [repo];
    if (path.endsWith("/backup-policies")) return [policy];
    if (path.includes("/backup-catalog")) return { items: [], total: 0, generation: "g".repeat(64), listings: [] };
    if (path.includes("/backup-runs")) return { items: [], total: 0, generation: "g".repeat(64), attention_count: 0 };
    return summary(path);
  };
  const view = mountView("policies", api, { data: { ...data, hosts: [offlineHost] } });
  await view.settle();
  assert.ok(view.nodes().some((n) => String(n.props.title ?? "").includes("is not reporting")), "the page shows the master offline");
  const button = (label) => view.nodes().filter((n) => text(n) === label && "disabled" in n.props);
  assert.ok(button("Back up now").length > 0 && button("Back up now").every((b) => !b.props.disabled), "Back up now stays enabled");
  const runNow = view.nodes().filter((n) => n.props["aria-label"] === "Run Nightly now");
  assert.ok(runNow.length > 0 && runNow.every((b) => b.props.disabled), "running a whole job still needs the master");
  assert.ok(button("New policy").length > 0 && button("New policy").every((b) => b.props.disabled), "a new job still needs the master");
  view.unmount();
}

// A preview that never got an answer says so plainly, drops the checks that passed, and can be
// run again from the review or by going back and forward.
{
  const answers = [];
  const api = async (path, method, body) => {
    if (!path.endsWith("/backup-restore/preview")) return { repository_id: repo.id, path: "", kind: "nfs", entries: [] };
    answers.push(body);
    if (answers.length === 3) throw new Error("This backup, or an earlier one it needs, is damaged or incomplete. Try another backup.");
    if (answers.length < 5) throw new TypeError("Failed to fetch");
    return preview(body);
  };
  const view = mountUI(RestoreModal, {
    opened: true, onClose() {}, api, cluster, data: { ...data, storage: [{ ...storage, id: "recorded" }] }, access: fullAccess, point: ownPoint, repos: [repo],
    busy: false, unavailable: false, onNotify() {}, onCompleted: async () => {},
  });
  await view.settle();
  assert.equal(answers.length, 1);
  const status = () => text(view.nodes().find((n) => n.props.role === "status"));
  const checks = () => view.nodes().find((n) => n.props.checks).props.checks;
  const offline = "Could not reach the Controller. Check your connection and try again.";
  press(view, "Continue");
  await view.settle();
  assert.equal(answers.length, 2, "moving on after a failed check checks again");
  view.nodes().find((n) => text(n) === "Continue").props.onClick();
  await view.settle();
  assert.equal(answers.length, 3);
  assert.equal(status(), "This backup, or an earlier one it needs, is damaged or incomplete. Try another backup.");
  assert.equal(restoreBlocked(view), true, "a refused restore cannot start");
  assert.equal(checks()[0].tone, "bad");
  assert.equal(checks().some((c) => c.tone === "ok"), false, "a refused restore shows nothing as passed");
  view.nodes().find((n) => text(n) === "Check again").props.onClick();
  await view.settle();
  assert.equal(status(), offline);
  view.nodes().find((n) => text(n) === "Check again").props.onClick();
  await view.settle();
  assert.equal(answers.length, 5);
  assert.equal(status(), "");
  assert.equal(restoreBlocked(view), false);
  assert.equal(checks().find((c) => c.label === "Backup contents").tone, "ok");
  view.unmount();
}

// A replace of a running VM says to shut it down, whatever else failed, and checks again once it stops.
{
  let state = "running";
  const api = async (path, method, body) => {
    if (!path.endsWith("/backup-restore/preview")) return { repository_id: repo.id, path: "", kind: "nfs", entries: [] };
    if (body.original_vm_id && state === "running") throw new TypeError("Failed to fetch");
    return preview(body);
  };
  let update;
  const view = mountUI(() => {
    const [current, set] = React.useState(state);
    update = (next) => { state = next; set(next); };
    return RestoreModal({
      opened: true, onClose() {}, api, cluster, data: { ...data, vms: [{ ...vm, state: current }] }, access: fullAccess, point: ownPoint, repos: [repo],
      busy: false, unavailable: false, onNotify() {}, onCompleted: async () => {},
    });
  }, {});
  await view.settle();
  find(view, { label: "Restore mode" }).props.onChange("replace");
  await view.settle();
  const status = () => text(view.nodes().find((n) => n.props.role === "status"));
  assert.equal(status(), "Shut down the original VM before replacing it.");
  assert.equal(view.nodes().find((n) => text(n) === "Continue").props.disabled, true);
  const before = previews.length;
  update("shut off");
  view.flush();
  await view.settle();
  assert.equal(previews.length, before + 1);
  assert.equal(status(), "", "the check runs again when the VM stops");
  toReview(view);
  assert.equal(view.nodes().find((n) => text(n) === "Replace original VM…").props.disabled, false);
  view.unmount();
}

// A full backup's reason is a plain note; only a real problem marks a successful run.
{
  const full = { operation_id: "op-full", kind: "backup-now", status: "succeeded", full_reason: "No earlier backup from this host to build on." };
  assert.equal(runNote(full), "Full backup: No earlier backup from this host to build on.");
  assert.ok(!JSON.stringify(runResult(full)).includes("Needs attention"));
  const degraded = { ...full, error: "retention could not remove every expired backup" };
  assert.equal(runNote(degraded), degraded.error);
  assert.ok(JSON.stringify(runResult(degraded)).includes("Needs attention"));
}

// A queued run says why it has not started. That is not an error.
{
  const waiting = { operation_id: "op-wait", kind: "app-backup-now", status: "pending", stage: "reserved", app_id: "app-1", host_id: "host-2",
    error: "waiting for free space on the host", created_at: "2026-12-24T10:00:00Z", updated_at: "2026-12-24T10:00:00Z" };
  assert.ok(JSON.stringify(runResult(waiting)).includes("Waiting"));
  assert.ok(JSON.stringify(runResult({ ...waiting, error: undefined })).includes("Running"));
  const listed = listingAPI([], []);
  const view = mountView("runs", async (path, ...rest) => path.includes("/backup-runs")
    ? { items: [waiting], total: 1, generation: "g".repeat(64), attention_count: 0 } : listed(path, ...rest));
  await view.settle();
  find(view, { "aria-label": "Inspect run op-wait" }).props.onClick();
  await view.settle();
  assert.equal(find(view, { title: "Waiting" }).props.tone, "info");
  none(view, { title: "Error" }, "a queued run is not shown as failed");
  view.unmount();
}

// A cancelled run keeps a neutral status, even if the run list redacts the reason.
{
  const run = { operation_id: "op-stopped", kind: "backup-scheduled", status: "failed", stage: "cancelled",
    vm_id: vm.id, repository_id: repo.id, updated_at: "2026-12-09T00:00:00Z" };
  const listed = listingAPI([], []);
  const view = mountView("runs", async (path, ...rest) => path.includes("/backup-runs")
    ? { items: [run], total: 1, generation: "g".repeat(64), attention_count: 0 } : listed(path, ...rest));
  await view.settle();
  assert.ok(view.nodes().some(n => text(n) === "Cancelled" && n.props.className === "bk-st bk-muted"));
  view.unmount();
}

// A workload's own restore points carry the same label as the restore points list.
{
  const label = "unrestorable: parent missing";
  assert.equal(pointCondition(unrestorablePoint), label);
  const view = mountUI(WorkloadDetails, {
    workload: { kind: "vm", id: vm.id, name: vm.name }, clusterID: cluster.id, tab: "points", onTab() {},
    detail: { points: [ownPoint, unrestorablePoint], pointsTotal: 2, runs: [], runsTotal: 0 }, canConfigure: true, canRestoreNew: true, canDelete: true,
  });
  assert.equal(view.nodes().filter((n) => n.props.className === "bk-warn" && text(n).includes(label)).length, 1);
  view.unmount();
}

// The delete confirmation names each backup, or each workload when there are many.
{
  const few = deletionTargets([ownPoint, unrestorablePoint]);
  assert.equal(few.length, 2);
  assert.ok(few[0].startsWith("web · ") && few[0].endsWith(ownPoint.id));
  const lots = Array.from({ length: 12 }, (_, i) => point(`202612${String(i + 1).padStart(2, "0")}T020000Z-aaaaaaaaaaaa`));
  const other = point("20261201T020000Z-eeeeeeeeeeee", { source_vm_id: "22222222-2222-4222-8222-222222222222", source_vm_name: "db" });
  const grouped = deletionTargets([...lots, other]);
  assert.equal(grouped.length, 2);
  assert.match(grouped[0], /^web \(.{8}\): 12 backups, .+ to .+$/);
  assert.match(grouped[1], /^db \(22222222\): 1 backup, /);
  const view = mountUI(DeletePointsModal, { opened: true, disabled: false, onClose() {}, api: async () => ({}), clusterID: cluster.id, points: [ownPoint, { ...unrestorablePoint, protected: true }], repos: [repo], onSettled: async () => {} });
  const listed = () => view.nodes().filter((n) => n.props.component === "li").map(text);
  assert.deepEqual(listed(), [few[0]], "a protected backup is listed only when it is included");
  view.unmount();
}

// Row actions stay on screen when a table is wider than the page.
{
  const css = readFileSync(new URL("./controller-ui/pages/backups/BackupsPage.css", import.meta.url), "utf8");
  assert.match(css, /\.bk-t td\.bk-actions, [^{]*\{ position: sticky; right: 0;/);
}

// Earlier backups that could not be checked in time are a warning; the restore checks them itself.
{
  const message = "Not all could be checked in time. The restore checks them before it writes anything.";
  const api = async (path, method, body) => path.endsWith("/backup-restore/preview")
    ? { ...preview(body), advisories: [{ code: "chain_unchecked", subject: "Earlier backups", message }] }
    : { repository_id: repo.id, path: "", kind: "nfs", entries: [] };
  const view = mountUI(RestoreModal, {
    opened: true, onClose() {}, api, cluster, data: { ...data, storage: [{ ...storage, id: "recorded" }] }, access: fullAccess, point: ownPoint, repos: [repo],
    busy: false, unavailable: false, onNotify() {}, onCompleted: async () => {},
  });
  await view.settle();
  toReview(view);
  const contents = view.nodes().find((n) => n.props.checks).props.checks.find((c) => c.label === "Backup contents");
  assert.equal(contents.tone, "warn");
  assert.equal(contents.detail, message);
  assert.equal(text(view.nodes().find((n) => n.props.role === "status")), "", "the restore can go ahead");
  assert.equal(restoreBlocked(view), false);
  view.unmount();
}

// A phase the host cannot measure, or one that moved all its bytes and is still working, shows no
// percentage and no full bar. A backup's own percentage stands through all of its steps.
{
  const run = { operation_id: "op-live", kind: "backup-now", status: "pending", stage: "reserved", vm_id: vm.id, repository_id: repo.id, updated_at: "2026-12-09T00:00:00Z" };
  for (const [total_bytes, percent, label, shown] of [[1000, undefined, "99%", true], [undefined, undefined, undefined, false],
    [1000, 45, "45%", true], [undefined, 45, "45%", true]]) {
    const base = listingAPI([], []);
    const view = mountView("runs", async (path, ...rest) => path.includes("/backup-runs")
      ? { items: [run], total: 1, generation: "g".repeat(64), attention_count: 0, progress: [{ operation_id: run.operation_id, phase: "verify", percent, done_bytes: 999, total_bytes, observed_at: "2026-12-09T00:00:00Z" }] }
      : base(path, ...rest));
    await view.settle();
    assert.ok(view.nodes().some((n) => text(n).startsWith("Verifying · 999 B")));
    assert.equal(view.nodes().map(text).find((t) => /^\d+%$/.test(t)), label);
    assert.equal(view.nodes().some((n) => n.type?.displayName?.includes("Progress") || n.props.value === (percent ?? 99) || n.props.value === 100), shown);
    view.unmount();
  }
  // A stale sample rate (>30 s old) hides speed and ETA, while a fresh sample shows them.
  {
    const base = listingAPI([], []);
    const staleAt = new Date(Date.now() - 120_000).toISOString();
    const freshAt = new Date(Date.now() - 2_000).toISOString();
    const mountRate = async (observed_at, extra = {}) => {
      const view = mountView("runs", async (path, ...rest) => path.includes("/backup-runs")
        ? { items: [run], total: 1, generation: "g".repeat(64), attention_count: 0, progress: [{
          operation_id: run.operation_id, phase: "upload", done_bytes: 500, total_bytes: 1000, bytes_per_second: 10 * 1024 * 1024,
          verifying: true, capture_seconds: 72, verify_seconds: 8, upload_seconds: 8, observed_at,
        }] }
        : base(path, ...rest), extra);
      await view.settle();
      const texts = view.nodes().map(text);
      view.unmount();
      return texts;
    };
    const staleTexts = await mountRate(staleAt);
    assert.equal(staleTexts.some((t) => t.includes("/s")), false, "stale rate is suppressed");
    const freshTexts = await mountRate(freshAt);
    assert.equal(freshTexts.some((t) => t.includes("/s")), true, "fresh rate is shown");
    assert.ok(freshTexts.some(t => t.startsWith("Uploading and verifying · 500 B")));
    assert.ok(freshTexts.includes("Capture 1 min 12 s · Verify 8 s · Upload 8 s"));
    const unavailableTexts = await mountRate(freshAt, { unavailable: true });
    assert.equal(unavailableTexts.some(t => t.includes("Capture 1 min")), false);
    assert.equal(unavailableTexts.some((t) => t.includes("/s") || t === "50%"), false, "unavailable suppresses live progress");
  }
}

// An accepted policy save can finish after the first read following the POST.
{
  const policy = {
    id: "pol-a", cluster_id: cluster.id, name: "Nightly", enabled: true, repository_id: repo.id,
    capture_mode: "stopped", time_zone: "UTC", rule: { frequency: "daily", hour: 2, minute: 0 },
    vm_ids: [vm.id], retention: { keep_latest: 7 }, revision: 1,
  };
  let policies = [], reads = 0, update;
  const listed = listingAPI([], []);
  const api = async (path, ...rest) => {
    if (!path.endsWith("/backup-policies")) return listed(path, ...rest);
    reads++;
    return policies;
  };
  const op = { id: "save", kind: "backup-policy-upsert", host_id: host.id, status: "queued" };
  const view = mountUI(() => {
    const [operations, set] = React.useState([op]);
    update = set;
    return innerPage(BackupsPage)({
      ctx: { ...context, api, data: { ...data, operations } }, clusterID: cluster.id,
      routeParams: new URLSearchParams({ tab: "policies" }), searchQuery: "", onNotify() {}, onNavigate() {},
    });
  }, {});
  await view.settle();
  none(view, { "aria-label": "Run Nightly now" }, "a queued policy is not yet saved");
  policies = [policy];
  update([{ ...op, status: "succeeded" }]);
  await view.settle();
  find(view, { "aria-label": "Run Nightly now" });
  update([{ ...op, status: "succeeded" }]);
  await view.settle();
  assert.equal(reads, 2, "unchanged operations do not restart reads");
  press(view, "Runs");
  await view.settle();
  policies = [{ ...policy, name: "Daily" }];
  press(view, "Policies");
  await view.settle();
  find(view, { "aria-label": "Run Daily now" });
  policies = [];
  document.visibilityState = "visible";
  events.dispatchEvent(new Event("visibilitychange"));
  await view.settle();
  none(view, { "aria-label": "Run Daily now" }, "a deletion while hidden is picked up on return");
  view.unmount();
}
