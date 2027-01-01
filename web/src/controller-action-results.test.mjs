// SPDX-License-Identifier: AGPL-3.0-only
// What an operator is told after acting: results stay above open drawers and dialogs, a refused power
// action says why, and Delete explains a VM that was never fully created.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { useState } from "react";
import { getDefaultZIndex, MantineContext } from "@mantine/core";
import { bundleExports, fullAccess } from "./test-helpers.mjs";
import { mountUI, uiNodes } from "./ui-state-test-helpers.mjs";

const { AppsPage, TaskNotifications, AppShellLayout, VMInspectorDrawer, DeleteVMModal, ActivityPage, OverviewPage, WorkloadsPage, appStatusInfo, nextMountVariable, mountsIssue, useLiveBackupProgress } = await bundleExports(`
  export { AppsPage } from "./controller-ui/pages/apps/AppsPage";
  export { TaskNotifications } from "./controller-ui/TaskNotifications";
  export { AppShellLayout } from "./controller-ui/AppShellLayout";
  export { VMInspectorDrawer } from "./controller-ui/pages/vms/VMInspectorDrawer";
  export { DeleteVMModal } from "./controller-ui/pages/vms/VMModals";
  export { WorkloadsPage } from "./controller-ui/pages/workloads/WorkloadsPage";
  export { ActivityPage } from "./controller-ui/pages/activity/ActivityPage";
  export { OverviewPage } from "./controller-ui/pages/OverviewPage";
  export { appStatusInfo } from "./controller-ui/pages/workloads/workloads-model";
  export { nextMountVariable, mountsIssue } from "./controller-ui/pages/apps/AppInstallModal";
  export { useLiveBackupProgress } from "./controller-ui/useLiveBackupProgress";
`, "controller-action-results");

globalThis.window = globalThis;
globalThis.document = { documentElement: {}, addEventListener() {}, removeEventListener() {} };
globalThis.addEventListener ??= () => {};
globalThis.removeEventListener ??= () => {};
globalThis.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
globalThis.localStorage = globalThis.sessionStorage = { getItem: () => null, setItem() {}, removeItem() {} };
globalThis.setInterval = () => 0;

const cluster = { id: "cluster-a", name: "Alpha", master_host_id: "host-a" };
const host = {
  id: "host-a", hostname: "alpha-01.example.test", cluster_id: cluster.id, connection: "fresh",
  inventory: { agent_version: "0.6.7~~dev.51" },
};
const vm = {
  id: "vm-1", name: "web-1", cluster_id: cluster.id, host_id: host.id, operation_id: "create-1",
  status: "succeeded", state: "shut off", freshness: "fresh", protected: false,
  spec: { revision: 1, cpu: { count: 1 }, memory: { mode: "dedicated", size_mib: 1024 }, disks: [], nics: [], boot: { firmware: "uefi" } },
};
const context = (extra = {}) => ({
  data: { sites: [], clusters: [cluster], hosts: [host], networks: [], storage: [], vms: [vm], operations: [], media: [], bonds: [], audit: [] },
  access: fullAccess, session: { username: "operator" }, unavailable: false, dismissedTasks: new Set(),
  reload: async () => {}, onNotice() {}, api: async () => ({}), ...extra,
});
const text = (n) => [].concat(n?.props?.children ?? []).filter((c) => typeof c === "string").join("");
const has = (view, wanted) => view.nodes().some((n) => text(n) === wanted);

// Results are drawn outside the page, above every drawer and dialog layer.
{
  MantineContext._currentValue = { colorScheme: "light", setColorScheme() {}, clearColorScheme() {} };
  const shell = mountUI(AppShellLayout, {
    ctx: context(), session: { username: "operator" }, route: "overview", clusterID: cluster.id, searchQuery: "",
    runningTasks: 0, conditions: [], error: "", actionError: "Start VM failed.", notice: "Delete queued for web-1.", noticeOp: "op-1",
  });
  const layer = shell.nodes().find((n) => uiNodes(n.props.children).some((c) => c.props.className === "nex-toasts") && /Portal/.test(n.type?.displayName ?? ""));
  assert.ok(layer, "results are rendered in a portal");
  const shown = uiNodes(layer).map(text);
  assert.ok(shown.includes("Start VM failed.") && shown.includes("Delete queued for web-1."));
  shell.unmount();
  for (const n of uiNodes(layer).filter((c) => c.props.className === "nex-toast")) {
    assert.equal(n.props.closeButtonProps["aria-label"], "Dismiss (Escape)");
  }
  const css = readFileSync(new URL("./controller-ui/shell.css", import.meta.url), "utf8");
  const [wide, narrow] = [...css.matchAll(/\.nex-toasts \{([^}]*)\}/g)].map((m) => m[1]);
  assert.match(wide, /position: fixed/);
  assert.ok(Number(/z-index: (\d+)/.exec(wide)[1]) > getDefaultZIndex("overlay"), "above every dialog layer in use");
  assert.ok(css.lastIndexOf("@media (max-width: 768px)", css.indexOf(narrow)) > css.indexOf(wide), "the second rule is the narrow one");
  assert.match(narrow, /top: 12px;\s+bottom: auto/, "on a narrow screen results stay off a dialog's buttons");
  assert.match(narrow, /max-height: 40vh/);
}

// A refusal does not look like a success.
{
  const icon = (noticeTone) => {
    const shell = mountUI(AppShellLayout, {
      ctx: context(), session: { username: "operator" }, route: "overview", clusterID: cluster.id, searchQuery: "",
      runningTasks: 0, conditions: [], error: "", actionError: "", notice: "web-1 was not deleted.", noticeOp: "", noticeTone,
    });
    const toast = shell.nodes().flatMap((n) => uiNodes(n)).find((n) => n.props.className === "nex-toast");
    shell.unmount();
    return toast.props.icon.type;
  };
  const [error, warning, success, info] = ["error", "warning", "success", undefined].map(icon);
  assert.equal(new Set([error, warning, success]).size, 3);
  assert.equal(info, success);
}

// Start has no confirmation dialog, so its refusal shows in the drawer.
{
  const refusal = "A backup of this VM is running. Try again when it finishes.";
  const drawer = mountUI(VMInspectorDrawer, {
    vm, opened: true, onClose() {}, onNotify() {}, onOpenConsole() {}, onRequestMigrate() {}, onRequestCrossSite() {}, onRequestDelete() {},
    ctx: context({ api: async (path) => { if (path.endsWith("/power")) throw new Error(refusal); return {}; } }),
  });
  drawer.nodes().find((n) => n.props.children === "Start").props.onClick();
  await drawer.settle();
  assert.ok(has(drawer, refusal));
  drawer.unmount();
}

// The drawer shows why a task waits, and why the VM's newest task failed until a later one replaces it.
{
  const at = (minutes) => new Date(Date.now() - minutes * 60_000).toISOString();
  const task = (id, status, error, minutes) => ({
    id, kind: "vm-power", action: "start", vm_id: vm.id, host_id: host.id, status, error, actor: "operator",
    created_at: at(minutes), updated_at: at(minutes),
  });
  const opened = [];
  const shown = (operations, extra = {}) => {
    const ctx = context(extra);
    const drawer = mountUI(VMInspectorDrawer, {
      vm, opened: true, onClose() {}, onNotify() {}, onOpenConsole() {}, onRequestMigrate() {}, onRequestCrossSite() {}, onRequestDelete() {},
      onNavigate: (...args) => opened.push(args), ctx: { ...ctx, data: { ...ctx.data, operations } },
    });
    drawer.unmount();
    return drawer;
  };
  const failure = task("op-1", "failed", "the host has too little free memory", 9);
  const reason = "The host has too little free memory";
  const failed = shown([failure]);
  assert.ok(has(failed, reason), "the failure's reason");
  failed.nodes().find((n) => n.props.children === "View task").props.onClick();
  assert.deepEqual(opened, [["activity", { tab: "tasks", item: "op-1" }]]);
  assert.ok(has(shown([task("op-2", "dispatched", "waiting for this VM's backup or restore to finish", 1), failure]),
    "Waiting for this VM's backup or restore to finish"), "the waiting reason");
  assert.equal(has(shown([task("op-3", "succeeded", "", 1), failure]), reason), false, "a later task replaces it");
  assert.equal(has(shown([failure], { dismissedTasks: new Set(["op-1"]) }), reason), false, "a dismissed task stays dismissed");
  assert.equal(has(shown([{ ...failure, vm_id: "vm-2" }]), reason), false, "another VM's task");
}

// Delete: the notice follows closing the drawer, whose address change clears earlier notices.
{
  const events = [];
  const dialog = mountUI(DeleteVMModal, {
    opened: true, vm, onClose: () => events.push("close"), onDeleted: () => events.push("deleted"),
    ctx: context({
      api: async (path) => path.endsWith("/snapshots") ? [] : { operation: { id: "op-1" } },
      onNotice: (...args) => events.push(args),
    }),
  });
  await dialog.settle();
  const confirm = dialog.nodes().find((n) => n.props.onConfirm).props;
  assert.equal(confirm.disabled, false);
  assert.equal(confirm.confirmLabel, "Delete VM and all snapshots");
  assert.ok(has(dialog, "Core last reported 0 snapshots."));
  assert.match(confirm.description, /all snapshots.*when the task runs.*after you opened.*keep the disks/);
  await confirm.onConfirm();
  assert.deepEqual(events, ["close", "deleted", ["Delete queued for web-1.", "op-1", "web-1 deleted."]]);
  dialog.unmount();
}

// Delete: refreshing a failed list must not change a delete whose response was lost.
{
  const calls = [];
  const dialog = mountUI(DeleteVMModal, {
    opened: true, vm, onClose() {},
    ctx: context({ api: async (path, method, body) => {
      if (path.endsWith("/snapshots")) {
        if (!calls.length) throw new Error("the cluster master is catching up");
        return [{ id: "new-point" }];
      }
      calls.push([path, method, body]);
      if (calls.length === 1) throw new Error("Connection lost");
      return { operation: { id: "op-1" } };
    } }),
  });
  const confirm = () => dialog.nodes().find((n) => n.props.onConfirm).props;
  const retry = () => dialog.nodes().find((n) => text(n) === "Retry").props;
  const disks = () => dialog.nodes().find((n) => n.props.label === "Delete disks permanently from host storage").props;
  await dialog.settle();
  assert.equal(confirm().disabled, false);
  disks().onChange({ currentTarget: { checked: true } });
  dialog.flush();
  const pending = confirm().onConfirm();
  dialog.flush();
  assert.equal(retry().disabled, true);
  await pending;
  await dialog.settle();
  assert.equal(retry().disabled, false);
  retry().onClick();
  await dialog.settle();
  assert.match(confirm().error, /Connection lost/);
  assert.ok(has(dialog, "Core last reported 1 snapshot."));
  assert.ok(disks().checked && disks().disabled);
  assert.equal(confirm().confirmLabel, "Delete VM, disks and all snapshots");
  assert.equal(confirm().disabled, false);
  await confirm().onConfirm();
  assert.ok(calls[0][2].request_id);
  assert.deepEqual(calls[0], ["vms/vm-1", "DELETE", { request_id: calls[0][2].request_id, delete_disks: true, snapshot_count: 0 }]);
  assert.deepEqual(calls[1], calls[0]);
  dialog.unmount();
}

// A definitive refusal leaves the operator free to change the disk choice.
{
  const dialog = mountUI(DeleteVMModal, {
    opened: true, vm, onClose() {},
    ctx: context({ api: async (path) => {
      if (path.endsWith("/snapshots")) return [];
      throw Object.assign(new Error("Delete refused"), { status: 403 });
    } }),
  });
  await dialog.settle();
  await dialog.nodes().find((n) => n.props.onConfirm).props.onConfirm();
  await dialog.settle();
  assert.equal(dialog.nodes().find((n) => n.props.label === "Delete disks permanently from host storage").props.disabled, false);
  dialog.unmount();
}

// Delete: a VM still being created waits for its task; one whose creation needs attention can be deleted.
for (const [status, reason, deletable] of [
  ["needs_attention", "web-1 did not finish being created. You can still delete it.", true],
  ["running", "web-1 is still being created. Delete it once its creation task finishes.", false],
]) {
  const calls = [];
  const dialog = mountUI(DeleteVMModal, {
    opened: true, vm: { ...vm, status }, onClose() {},
    ctx: context({ api: async (path, method, body) => {
      calls.push([path, method, body?.snapshot_count]);
      if (method !== "DELETE") throw new Error("VM not found");
      return { operation: { id: "op-1" } };
    } }),
  });
  await dialog.settle();
  assert.deepEqual(calls, []);
  assert.ok(has(dialog, reason));
  assert.match(dialog.nodes().find((n) => n.props.children === "View task").props.href, /item=create-1&cluster=cluster-a/);
  const confirm = dialog.nodes().find((n) => n.props.onConfirm).props;
  assert.equal(confirm.disabled, !deletable);
  assert.equal(confirm.error, undefined);
  if (deletable) {
    await confirm.onConfirm();
    assert.deepEqual(calls, [["vms/vm-1", "DELETE", 0]]);
  }
  dialog.unmount();
}

// Activity: a link opens its task even when newer ones have pushed it out of the loaded list.
for (const found of [true, false]) {
  const old = { id: "create-1", kind: "vm-create", host_id: host.id, status: "needs_attention", error: "disk allocation interrupted", actor: "operator", created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z" };
  const calls = [];
  const page = mountUI(ActivityPage, {
    ctx: context({ api: async (path) => { calls.push(path); return path.startsWith("operations") ? (found ? [old] : []) : {}; } }),
    clusterID: cluster.id, searchQuery: "", routeParams: new URLSearchParams({ tab: "tasks", item: old.id }), conditions: [],
    onNotify() {}, onNavigate() {}, onClearConditions() {},
  });
  await page.settle();
  assert.ok(calls.includes("operations?id=create-1"));
  assert.equal(has(page, old.error), found);
  assert.equal(has(page, "This task no longer exists, or you do not have access to it."), !found);
  page.unmount();
}

// Backups report a whole-run percentage. Restores measure the current transfer in bytes.
for (const [kind, sample, percent] of [
  ["backup-now", { phase: "upload", percent: 44 }, 44],
  ["backup-now", { phase: "upload", verifying: true, capture_seconds: 2880, verify_seconds: 34, upload_seconds: 34, percent: 65 }, 65],
  ["backup-restore-as-new", { phase: "download" }, 10],
]) {
  const observed_at = new Date().toISOString();
  const op = { id: "op-1", kind: "vm-disk-migrate", vm_id: vm.id, host_id: host.id, status: "running", actor: "operator", created_at: observed_at, updated_at: observed_at };
  const migrating = { ...host, inventory: { ...host.inventory, observed_at, managed: { disk_migrations: [
    { operation_id: op.id, vm_id: vm.id, phase: "copy", done_bytes: 30, total_bytes: 60, bytes_per_second: 150e6, observed_at },
  ] } } };
  const backup = { ...op, id: "op-2", kind };
  // A host clock slightly ahead of the browser must still yield a rate for fresh samples.
  const progress = { ...sample, done_bytes: 1, total_bytes: 10, bytes_per_second: 48e6,
    observed_at: new Date(Date.now() + 850).toISOString() };
  document.visibilityState = "visible";
  const ctx = context({
    api: async (path) => path.endsWith("/backup-runs?limit=20") ? { items: [], progress: [{ ...progress, operation_id: backup.id }] } : {},
  });
  let hosts = [migrating], rerender;
  const operations = [op, backup];
  const page = mountUI(() => {
    const [, bump] = useState(0);
    rerender = bump;
    return ActivityPage({
    ctx: { ...ctx, data: { ...ctx.data, hosts, operations } },
    clusterID: cluster.id, searchQuery: "", routeParams: new URLSearchParams({ tab: "tasks" }), conditions: [],
    onNotify() {}, onNavigate() {}, onClearConditions() {},
    });
  }, {});
  page.rerender = () => { rerender((n) => n + 1); page.flush(); };
  await page.settle();
  const rows = page.nodes().filter((n) => n.props.c === "orange" && n.props.truncate).map(text);
  assert.ok(rows.some((row) => row.endsWith(" (50%)")), JSON.stringify(rows));
  const shown = page.nodes().map((n) => [].concat(n.props.children ?? []).join(""));
  assert.ok(shown.some((s) => s.includes("143 MiB/s")), "the disk migration card");
  assert.ok(shown.includes("46 MiB/s · 384 Mbps"), "both units use the unrounded transfer speed");
  assert.equal(shown.some(s => s.startsWith("Uploading and verifying · ")), !!sample.verifying);
  assert.equal(shown.includes("Capture 48 min · Verify 34 s · Upload 34 s"), !!sample.verifying);
  assert.ok(shown.includes(`${percent}%`), `${kind} shows the percentage beside the title`);
  const fills = page.nodes().filter(n => n.props.className === "nex-transfer-fill");
  assert.deepEqual(fills.map(n => [n.props["aria-valuenow"], n.props.style.width]), [[percent, `${percent}%`], [50, "50%"]]);
  assert.equal(page.nodes().some((n) => n.props.label === "State unknown"), false);

  // While the host is not reporting, the same tasks are last known: no speed, no motion, no Running.
  hosts = [{ ...migrating, connection: "stale" }];
  page.rerender();
  await page.settle();
  const stale = page.nodes().map((n) => [].concat(n.props.children ?? []).join(""));
  assert.ok(stale.includes(`${percent}%`), "the percentage stays in place when the host stops reporting");
  assert.equal(stale.some((s) => /iB\/s|Mbps/.test(s)), false, "no speed is shown as current");
  assert.equal(stale.some(s => s.includes("Capture 48 min")), false, "no live timings on a stale host");
  assert.equal(page.nodes().filter(n => n.props["data-live"] === false).length, 2);
  assert.equal(page.nodes().filter((n) => n.props.label === "State unknown").length, 4, "both cards and both rows");
  assert.equal(page.nodes().some((n) => n.props.animated === true || n.props.label === "Running"), false);
  assert.equal(stale.filter((s) => s.startsWith("Last observation only;")).length, 2);
  assert.equal(stale.filter((s) => s.startsWith("Last known: ")).length, 2);
  page.unmount();
}

// Stop targets the host and run in Core's live sample, even for adopted and scheduled tasks.
{
  const member = { ...host, id: "member", hostname: "executor" };
  const now = new Date().toISOString();
  const op = { id: "adopted", request_id: "adopt-outcome:member:source", kind: "backup-now",
    vm_id: vm.id, host_id: host.id, status: "running", created_at: now, updated_at: now };
  const operations = [op, ...["app-backup-now", "backup-restore-replace", "uncancellable", "stopping"].map(id =>
    ({ ...op, id, request_id: id, kind: id.startsWith("backup-") || id.startsWith("app-") ? id : "backup-now" }))];
  const items = [{ operation_id: "scheduled", kind: "backup-scheduled", vm_id: vm.id, status: "pending" }];
  let progress = ["source", "scheduled", "older-page", ...operations.slice(1).map(o => o.id)].map(operation_id => ({
    operation_id, phase: "capture", observed_at: now, done_bytes: 1,
    cancel_host_id: operation_id === "uncancellable" ? undefined : member.id, cancelling: operation_id === "stopping",
  }));
  const calls = [];
  let refuse = true;
  const ctx = context({ api: async (path, method, body) => {
    if (path.endsWith("/backup-runs?limit=20")) return { items, progress };
    calls.push([path, method, body]);
    if (refuse) throw new Error("Already publishing.");
    return { operation_id: "source" };
  } });
  ctx.data = { ...ctx.data, operations, hosts: [host, member] };
  const show = async (permissions, connection = "fresh", masterConnection = "fresh") => {
    const page = mountUI(ActivityPage, {
      ctx: { ...ctx, data: { ...ctx.data, hosts: [{ ...host, connection: masterConnection }, { ...member, connection }] },
        access: { full_access: false, access: [{ scope: { cluster_id: cluster.id }, permissions }] } },
      clusterID: cluster.id, searchQuery: "", routeParams: new URLSearchParams(), conditions: [],
      onNotify() {}, onNavigate() {}, onClearConditions() {},
    });
    await page.settle();
    const controls = page.nodes().filter(n => n.props.runID);
    page.unmount();
    return controls;
  };
  const allowed = ["inventory.read", "backup.cancel"];
  assert.deepEqual(await show(["inventory.read", "backup.run"]), []);
  assert.deepEqual(await show(allowed, "stale"), []);
  const controls = await show(allowed);
  assert.deepEqual(controls.map(n => n.props.runID).sort(), ["app-backup-now", "older-page", "scheduled", "source"]);
  ctx.data.operations = [];
  progress = progress.filter(p => p.operation_id === "scheduled");
  assert.deepEqual((await show(allowed, "fresh", "stale")).map(n => n.props.runID), ["scheduled"]);
  const control = controls.find(n => n.props.runID === "source");
  const view = mountUI(control.type, control.props);
  const modal = () => view.nodes().find(n => n.props.confirmLabel === "Stop backup");
  view.nodes().find(n => text(n) === "Stop").props.onClick();
  view.flush();
  assert.equal(modal().props.opened, true);
  assert.equal(calls.length, 0);
  await modal().props.onConfirm();
  view.flush();
  assert.equal(modal().props.error, "Already publishing.");
  refuse = false;
  await modal().props.onConfirm();
  view.flush();
  assert.deepEqual(calls, Array(2).fill(["hosts/member/backup-runs/source/cancel", "POST", {}]));
  assert.ok(has(view, "Stopping…"));
  view.unmount();
}

// A scoped inventory.read-only account still sees a live scheduled backup without host IDs, with no Stop button.
{
  const now = new Date().toISOString();
  document.visibilityState = "visible";
  const items = [{ operation_id: "sched-scoped", kind: "backup-scheduled", vm_id: vm.id, status: "pending", updated_at: now }];
  const progress = [{ operation_id: "sched-scoped", phase: "upload", done_bytes: 512, total_bytes: 1024, bytes_per_second: 48e6, observed_at: now }];
  const base = context({
    api: async (path) => path.endsWith("/backup-runs?limit=20") ? { items, progress } : {},
    access: { full_access: false, access: [{ scope: { cluster_id: cluster.id }, permissions: ["inventory.read"] }] },
  });
  let hosts = [host], rerender;
  const page = mountUI(() => {
    const [, bump] = useState(0);
    rerender = bump;
    return ActivityPage({
      ctx: { ...base, data: { ...base.data, hosts } },
      clusterID: cluster.id, searchQuery: "", routeParams: new URLSearchParams({ tab: "tasks" }), conditions: [],
      onNotify() {}, onNavigate() {}, onClearConditions() {},
    });
  }, {});
  await page.settle();
  const card = () => page.nodes().find((n) => "data-live" in n.props);
  const shown = () => page.nodes().map((n) => [].concat(n.props.children ?? []).join(""));
  assert.equal(card()?.props["data-live"], true, "scheduled backup renders live when cluster has a reporting host");
  assert.ok(shown().some((s) => s.includes("Uploading")), "shows phase label");
  assert.ok(shown().includes("46 MiB/s · 384 Mbps"), "shows live transfer speed");
  assert.equal(page.nodes().some((n) => n.props.label === "State unknown"), false, "no stale badge");
  assert.equal(shown().some((s) => s.startsWith("Last observation only;")), false, "no stale warning");
  assert.deepEqual(page.nodes().filter((n) => n.props.runID), [], "no Stop button without backup.cancel");

  hosts = [{ ...host, connection: "stale" }];
  rerender((n) => n + 1);
  page.flush();
  await page.settle();
  // Once no host in the cluster is fresh, scheduledBackupClusters stops polling so no live card remains.
  assert.equal(page.nodes().some((n) => n.props["data-live"] === true), false);
  page.unmount();
}

// A cross-cluster cancel_host_id on a progress sample must never attach Stop to a host in another cluster.
{
  const now = new Date().toISOString();
  document.visibilityState = "visible";
  const clusterB = { id: "cluster-b", name: "Beta", master_host_id: "host-b" };
  const hostB = { ...host, id: "host-b", hostname: "beta-01.example.test", cluster_id: clusterB.id };
  const opA = { id: "op-a", kind: "backup-now", vm_id: vm.id, host_id: host.id, status: "running", created_at: now, updated_at: now };
  const page = mountUI(ActivityPage, {
    ctx: context({
      data: {
        sites: [], clusters: [cluster, clusterB], hosts: [host, hostB], networks: [], storage: [], vms: [vm],
        operations: [opA], media: [], bonds: [], audit: [],
      },
      api: async (path) => {
        if (path === "clusters/cluster-a/backup-runs?limit=20") {
          return {
            items: [{ operation_id: "sched-a", kind: "backup-scheduled", vm_id: vm.id, status: "pending", updated_at: now }],
            progress: ["op-a", "sched-a", "unlisted-a"].map((operation_id) => ({
              operation_id, phase: "capture", done_bytes: 10, total_bytes: 100, cancel_host_id: hostB.id, observed_at: now,
            })),
          };
        }
        if (path === "clusters/cluster-b/backup-runs?limit=20") return { items: [], progress: [] };
        return {};
      },
    }),
    clusterID: "*", searchQuery: "", routeParams: new URLSearchParams({ tab: "tasks" }), conditions: [],
    onNotify() {}, onNavigate() {}, onClearConditions() {},
  });
  await page.settle();
  assert.deepEqual(page.nodes().filter((n) => n.props.runID), [], "cross-cluster cancel_host_id never targets another cluster's host");
  page.unmount();
}

// useLiveBackupProgress shares polling across concurrent subscribers, backs off when idle, and avoids idle re-renders.
{
  const origSetTimeout = globalThis.setTimeout;
  const origClearTimeout = globalThis.clearTimeout;
  const timers = new Map();
  let nextTimer = 1;
  globalThis.setTimeout = function (fn, delay) {
    if (this !== globalThis.window) throw new TypeError("Illegal invocation");
    const id = nextTimer++;
    timers.set(id, { fn, delay });
    return id;
  };
  globalThis.clearTimeout = function (id) {
    if (this !== globalThis.window) throw new TypeError("Illegal invocation");
    timers.delete(id);
  };
  try {
    document.visibilityState = "visible";
    const requests = [];
    let response = { items: [], progress: [], generation: "g1" };
    const api = async (path) => {
      requests.push(path);
      return response;
    };
    const scheduled = [cluster.id];
    const mountSub = (ops = []) => {
      let renders = 0;
      let latest;
      const view = mountUI(() => {
        renders++;
        latest = useLiveBackupProgress(api, ops, [host], scheduled);
        return null;
      }, {});
      return { view, renders: () => renders, latest: () => latest };
    };
    const sub1 = mountSub();
    const sub2 = mountSub();
    await sub1.view.settle();
    await sub2.view.settle();

    assert.deepEqual(requests, ["clusters/cluster-a/backup-runs?limit=20"], "concurrent subscribers share a single poll request with limit=20");
    assert.equal(timers.size, 1);
    assert.equal([...timers.values()][0].delay, 15_000, "idle polling backs off to 15 s");
    const idleRenders = [sub1.renders(), sub2.renders()];

    // Fire an idle poll returning the same empty progress: neither subscriber re-renders.
    const [[idleId, idleTimer]] = timers;
    timers.delete(idleId);
    idleTimer.fn();
    await sub1.view.settle();
    await sub2.view.settle();
    assert.equal(requests.length, 2, "one shared poll on idle tick");
    assert.deepEqual([sub1.renders(), sub2.renders()], idleRenders, "idle poll with unchanged empty progress causes no re-render");
    assert.equal([...timers.values()][0].delay, 15_000);

    // When a scheduled backup reports live progress, both subscribers update and polling accelerates to 3 s.
    const now = new Date().toISOString();
    response = {
      items: [{ operation_id: "sched-1", kind: "backup-scheduled", vm_id: vm.id, status: "pending", updated_at: now }],
      progress: [{ operation_id: "sched-1", phase: "capture", done_bytes: 50, total_bytes: 100, observed_at: now }],
      generation: "g2",
    };
    const [[activeId, activeTimer]] = timers;
    timers.delete(activeId);
    activeTimer.fn();
    await sub1.view.settle();
    await sub2.view.settle();
    assert.equal(sub1.latest().scheduled.length, 1);
    assert.equal(sub2.latest().scheduled.length, 1);
    assert.equal(sub1.latest().scheduled[0].clusterID, cluster.id);
    assert.equal([...timers.values()][0].delay, 3_000, "active progress polls every 3 s");

    // Once progress clears, both subscribers clear and polling backs off to 15 s.
    response = { items: [], progress: [], generation: "g2" };
    const [[clearId, clearTimer]] = timers;
    timers.delete(clearId);
    clearTimer.fn();
    await sub1.view.settle();
    await sub2.view.settle();
    assert.equal(sub1.latest().scheduled.length, 0);
    assert.equal(sub2.latest().scheduled.length, 0);
    assert.equal([...timers.values()][0].delay, 15_000, "backs off to 15 s once progress ends");

    // Unmounting one subscriber keeps the shared poll alive; unmounting the last cleans up timers.
    sub1.view.unmount();
    assert.equal(timers.size, 1);
    sub2.view.unmount();
    assert.equal(timers.size, 0, "timer is cleared when the last subscriber unmounts");

    // An active backup operation polls every 3 s even before Core emits progress samples.
    const activeOp = { id: "op-fast", kind: "backup-now", vm_id: vm.id, host_id: host.id, status: "running", created_at: now, updated_at: now };
    const sub3 = mountSub([activeOp]);
    await sub3.view.settle();
    assert.equal([...timers.values()][0].delay, 3_000, "active operation polls every 3 s");
    sub3.view.unmount();
    assert.equal(timers.size, 0);
  } finally {
    globalThis.setTimeout = origSetTimeout;
    globalThis.clearTimeout = origClearTimeout;
  }
}

// A cancellation and a real failure in the same job stay distinct in both task lists.
for (const Page of [ActivityPage, OverviewPage]) {
  const ctx = context({ unavailable: true });
  ctx.data.operations = ["Backup cancelled by operator.", "Upload failed."].map((error, i) => ({
    id: "backup-" + i, kind: "app-backup-now", host_id: host.id, status: "failed", error, updated_at: new Date().toISOString(),
  }));
  const page = mountUI(Page, { ctx, clusterID: cluster.id, searchQuery: "", routeParams: new URLSearchParams(), conditions: [] });
  assert.ok(page.nodes().some(n => n.props.status === "cancelled" && n.props.label === "Cancelled"));
  assert.ok(page.nodes().some(n => n.props.status === "failed" && n.props.label === "Failed"));
  page.unmount();
}

// Every byte transfer reads in MiB/s or GiB/s, in the bell as on its Activity card; one with no total is only In progress.
{
  const observed_at = new Date().toISOString();
  const downloading = { ...host, inventory: { ...host.inventory, observed_at, managed: { iso_downloads: [
    { operation_id: "op-1", received_bytes: 42 * 1024 ** 2, bytes_per_second: 48e6 },
  ] } } };
  const base = context();
  const ctx = { ...base, data: { ...base.data, hosts: [downloading] } };
  const bell = mountUI(TaskNotifications, { ctx, clusterID: cluster.id, scopedHosts: [downloading] });
  const row = bell.nodes().find((n) => n.type?.name === "TaskRow");
  const meter = uiNodes(row.type(row.props));
  assert.ok(meter.some((n) => text(n) === "In progress · 46 MiB/s"), JSON.stringify(meter.map(text)));
  assert.equal(meter.find((n) => n.type === "progress").props.value, undefined, "the bar is indeterminate");
  bell.unmount();
  const page = mountUI(ActivityPage, {
    ctx, clusterID: cluster.id, searchQuery: "", routeParams: new URLSearchParams({ tab: "tasks" }), conditions: [],
    onNotify() {}, onNavigate() {}, onClearConditions() {},
  });
  const shown = page.nodes().map((n) => [].concat(n.props.children ?? []).join(""));
  assert.ok(shown.includes("In progress") && shown.includes("46 MiB/s"));
  assert.equal(shown.some((s) => /unknown|%/.test(s)), false);
  page.unmount();
}

// Activity: a finished disk migration's detail gives the ID of the original it kept.
{
  const at = new Date().toISOString();
  const op = { id: "op-1", kind: "vm-disk-migrate", vm_id: vm.id, host_id: host.id, status: "succeeded", actor: "operator", created_at: at, updated_at: at, detached_id: "0123456789abcdef" };
  const base = context();
  const page = mountUI(ActivityPage, {
    ctx: { ...base, data: { ...base.data, operations: [op] } }, clusterID: cluster.id, searchQuery: "",
    routeParams: new URLSearchParams({ tab: "tasks", item: op.id }), conditions: [], onNotify() {}, onNavigate() {}, onClearConditions() {},
  });
  assert.ok(has(page, "Original kept as detached disk 0123456789abcdef"));
  page.unmount();
}

// App hosts: an engine that did not answer is Unknown with Core's reason, and so is what runs on it.
{
  const reason = "Docker did not answer in time.";
  const engines = (node) => {
    const report = { generation: 1, stale: false, orchestration: false, detail: reason, applications: [], hosts: [{ host_id: host.id, enabled: true, node }] };
    const page = mountUI(AppsPage, {
      ctx: context({ apps: { reports: { [cluster.id]: report }, errors: {}, catalogues: {}, catalogueErrors: {}, loadCatalogue() {}, refresh() {}, soon() {} } }),
      clusterID: cluster.id, searchQuery: "", routeParams: new URLSearchParams(), conditions: [], activeTab: "runtime",
      onSwitchTab() {}, onNavigate() {}, onNotify() {}, onOpenDrawer() {},
    });
    const cells = page.nodes().filter((n) => n.props.size === "xs" || n.props.size === "11px");
    page.unmount();
    return { label: cells.find((n) => n.props.status)?.props.label, shown: cells.map(text) };
  };
  const unknown = engines("unknown");
  assert.equal(unknown.label, "Unknown");
  assert.ok(unknown.shown.includes(reason) && unknown.shown.includes("Unknown"));
  assert.equal(unknown.shown.includes("None"), false);
  const ready = engines("ready");
  assert.equal(ready.label, "Ready");
  assert.ok(ready.shown.includes("None") && !ready.shown.includes(reason));
}

// Workloads: an application Core has not looked at yet is Unknown, not Degraded.
{
  const unseen = { application: { id: "app-1", desired: "running", settings: { name: "Notes", copies: 1 } }, state: "unknown", running: 0, wanted: 0, hosts: [] };
  const words = (app) => appStatusInfo(app, { applications: [app], hosts: [] }, host, false, Date.now()).text;
  assert.equal(words(unseen), "Unknown");
  assert.equal(words({ ...unseen, state: "degraded", wanted: 2, running: 1 }), "Degraded");

  // Its row sits under "Host unknown"; only an application Core looked for and found nowhere is Unplaced.
  const sections = (state) => {
    const app = { ...unseen, application: { ...unseen.application, source: { kind: "custom" }, revision: 1 }, state };
    const report = { generation: 1, stale: false, orchestration: false, hosts: [], applications: [app] };
    const page = mountUI(WorkloadsPage, {
      ctx: context({ apps: { reports: { [cluster.id]: report }, errors: {}, catalogues: {}, catalogueErrors: {}, loadCatalogue() {}, refresh() {}, soon() {} } }),
      clusterID: cluster.id, searchQuery: "", onSearchChange() {}, route: "workloads", routeParams: new URLSearchParams(), conditions: [],
      onNavigate() {}, onNotify() {}, onOpenConsole() {}, onOpenDrawer() {}, drawerTarget: null,
    });
    const shown = page.nodes().map(text);
    page.unmount();
    return ["Host unknown", "Unplaced"].filter((name) => shown.some((s) => s.trim() === name));
  };
  assert.deepEqual(sections("unknown"), ["Host unknown"]);
  assert.deepEqual(sections("failed"), ["Unplaced"]);
}

// An extra application mount needs a storage name of its own, and is checked on the step that asks for it.
assert.equal(nextMountVariable([]), "EXTRA_MOUNT_1");
assert.equal(nextMountVariable(["DATA_DIR", "EXTRA_MOUNT_1", "EXTRA_MOUNT_2"]), "EXTRA_MOUNT_3");
const mount = { service: "web", path: "/data", storage: { variable: "EXTRA_MOUNT_1", target: "host" } };
assert.equal(mountsIssue([]), "");
assert.equal(mountsIssue([mount]), "");
for (const broken of [{ service: "" }, { path: "" }, { path: "data" }, { path: "/" }]) {
  assert.match(mountsIssue([mount, { ...mount, ...broken }]), /service and a container path/);
}

console.log("controller-action-results ok");
