// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { bundleExports, bundleTestModule, fullAccess } from "./test-helpers.mjs";
import { mountUI } from "./ui-state-test-helpers.mjs";

const { backupSnapshotNotes, backupProgressByOperation, collectBackupPageItems, loadRecoveryPoints, maxBackupPages, pageURL, progressPercent, refreshRunHistory } = await import(bundleTestModule(new URL("./backup-types.ts", import.meta.url), "backup-pages"));

const first = { items: [{ id: "new" }, { id: "middle" }], generation: "g1", total: 3, next_cursor: "cursor-1" };
const changed = { items: [{ id: "newest" }], generation: "g2", total: 1 };
const failed = { kind: "backup-now", status: "failed", snapshot_error: "Snapshot refused" };
assert.equal(backupSnapshotNotes(failed).warning, "Snapshot: Snapshot refused");
assert.equal(backupSnapshotNotes({ ...failed, error: failed.snapshot_error }).warning, undefined);
assert.equal(backupSnapshotNotes({ ...failed, status: "succeeded", snapshot_error: "Could not delete an earlier snapshot" }).warning,
  "Backup succeeded. Snapshot warning: Could not delete an earlier snapshot");

assert.equal(pageURL("clusters/p/backup-catalog", "c 1", "g"), "clusters/p/backup-catalog?cursor=c%201&generation=g");
assert.equal(pageURL("clusters/p/backup-catalog?vm_id=a", "c", "g"), "clusters/p/backup-catalog?vm_id=a&cursor=c&generation=g");

// Every cluster's first page carries all of its live samples; a cluster that could not be read adds none.
assert.equal(progressPercent({ percent: 45.9, done_bytes: 0 }), 45);
assert.equal(progressPercent({ percent: 150, done_bytes: 0 }), 100);
assert.equal(progressPercent({ percent: 0, done_bytes: 0 }), undefined, "zero percent without total_bytes is unmeasured");
assert.equal(progressPercent({ percent: 0, done_bytes: 50, total_bytes: 100 }), 50, "zero percent falls back to byte ratio");
assert.equal(progressPercent({ percent: Number.NaN, done_bytes: 25, total_bytes: 100 }), 25);
assert.equal(progressPercent({ done_bytes: -10, total_bytes: 100 }), 0);
assert.equal(progressPercent({ done_bytes: 150, total_bytes: 100 }), 100);
assert.equal(progressPercent({ done_bytes: 10, total_bytes: 0 }), undefined);
assert.equal(progressPercent({ done_bytes: 10, total_bytes: -5 }), undefined);
assert.equal(progressPercent({ done_bytes: Number.NaN, total_bytes: 100 }), undefined);
const sample = (operation_id, phase) => ({ operation_id, phase, done_bytes: 1, observed_at: "2026-10-20T00:00:00Z" });
assert.deepEqual(backupProgressByOperation([
  { items: [], generation: "g", total: 0, progress: [sample("run-a", "upload"), sample("run-b", "capture")] },
  undefined,
  { items: [], generation: "g", total: 0 },
  { items: [], generation: "g", total: 0, progress: [sample("restore-c", "restore")] },
]), { "run-a": sample("run-a", "upload"), "run-b": sample("run-b", "capture"), "restore-c": sample("restore-c", "restore") });
assert.deepEqual(backupProgressByOperation([]), {});
const requests = [];
const history = await collectBackupPageItems({ items: [{ id: "recent" }], next_cursor: "older", generation: "g1", total: 2 }, async (cursor, generation) => {
  requests.push({ cursor, generation });
  return { items: [{ id: "older-active-test" }], generation, total: 2 };
});
assert.deepEqual(requests, [{ cursor: "older", generation: "g1" }]);
assert.deepEqual(history.map(item => item.id), ["recent", "older-active-test"], "selected point scans later run pages before deciding which test VMs remain active");
await assert.rejects(collectBackupPageItems(first, async () => changed), /inventory changed/, "a generation change during the scan must restart or fail closed");

// A misbehaving Core cannot make a walk run forever.
await assert.rejects(collectBackupPageItems({ items: [{ id: "a" }], next_cursor: "same", generation: "g", total: 100 }, async (cursor, generation) => ({ items: [{ id: "b" }], generation, total: 100, next_cursor: cursor })), /repeated a cursor/, "a repeating cursor stops the walk");
let counter = 0;
await assert.rejects(collectBackupPageItems({ items: [{ id: "a" }], next_cursor: "0", generation: "g", total: 1e9 }, async (_cursor, generation) => ({ items: [{ id: "x" }], generation, total: 1e9, next_cursor: String(++counter) })), /too large/, "an endless history stops at the page cap");
assert.equal(counter, maxBackupPages - 1, "the cap bounds the number of relayed page reads");
await assert.rejects(collectBackupPageItems({ items: [{ id: "a" }], next_cursor: "1", generation: "g", total: 1 }, async (_cursor, generation) => ({ items: [{ id: "b" }], generation, total: 1 })), /exceeded its reported total/, "more rows than Core's total is refused");
await assert.rejects(collectBackupPageItems({ items: [{ id: "a" }], next_cursor: "1", generation: "g", total: 5 }, async (_cursor, generation) => ({ items: [], generation, total: 5, next_cursor: "2" })), /empty page/);

const point = (id, vm, extra = {}) => ({ id, source_vm_id: vm, repository_id: "repo-1", ...extra });
const paths = [];
const pagedAPI = async path => {
  paths.push(path);
  return path.includes("cursor=") ? { items: [point("a2", "vm-a")], generation: "g1", total: 2 } : { items: [point("a1", "vm-a")], generation: "g1", total: 2, next_cursor: "1" };
};
assert.deepEqual((await loadRecoveryPoints(pagedAPI, "cluster 1", { vm_id: "vm-a" })).map(p => p.id), ["a1", "a2"], "a paged Core is read to the last page");
assert.deepEqual(paths, ["clusters/cluster%201/backup-catalog?vm_id=vm-a", "clusters/cluster%201/backup-catalog?vm_id=vm-a&cursor=1&generation=g1"], "the VM filter is sent to Core on every page");

// Run history: a poll reads only the newest pages while older settled runs are cached.
const run = (id, status, extra = {}) => ({ operation_id: id, status, kind: "scheduled", repository_id: "r", updated_at: "2026-01-01", ...extra });
const runCore = { runs: [], reads: 0 };
const runPage = (cursor, generation) => {
  runCore.reads++;
  const start = cursor ? Number(cursor) : 0;
  const items = runCore.runs.slice(start, start + 2);
  return { items, generation: generation ?? "g", total: runCore.runs.length, ...(start + 2 < runCore.runs.length ? { next_cursor: String(start + 2) } : {}) };
};
const runRequest = async (cursor, generation) => runPage(cursor, generation);
runCore.runs = ["r6", "r5", "r4", "r3", "r2", "r1"].map(id => run(id, "succeeded"));
let cached = await refreshRunHistory(null, runPage(), runRequest);
assert.equal(cached.length, 6, "the first load walks the whole history");
runCore.reads = 0;
runCore.runs = [run("r7", "pending"), ...runCore.runs];
cached = await refreshRunHistory(cached, runPage(), runRequest);
assert.deepEqual(cached.map(r => r.operation_id), ["r7", "r6", "r5", "r4", "r3", "r2", "r1"], "a new run is merged ahead of the cached history");
assert.equal(runCore.reads, 2, "a poll with one new run reads two pages, not the whole history");
runCore.reads = 0;
runCore.runs = [run("r7", "succeeded"), ...runCore.runs.slice(1)];
cached = await refreshRunHistory(cached, runPage(), runRequest);
assert.equal(cached[0].status, "succeeded", "a run that settled is refreshed");
runCore.reads = 0;
runCore.runs = runCore.runs.map(r => r.operation_id === "r2" ? run("r2", "failed") : r);
cached = await refreshRunHistory(cached.map(r => r.operation_id === "r2" ? run("r2", "pending") : r), runPage(), runRequest);
assert.equal(cached.find(r => r.operation_id === "r2").status, "failed", "an old unsettled run is re-read until it settles");
runCore.reads = 0;
runCore.runs = runCore.runs.filter(r => r.operation_id !== "r5" && r.operation_id !== "r6");
cached = await refreshRunHistory(cached, runPage(), runRequest);
assert.deepEqual(cached.map(r => r.operation_id), ["r7", "r4", "r3", "r2", "r1"], "runs Core removed (a forgotten repository) do not linger in the cache");

// Held backup requests: frozen retry bodies, cluster scoping, and sign-out isolation.
{
  const { forgetHeld, heldFor, isDefinitive, sendHeld } = await import(bundleTestModule(new URL("./backup-held.ts", import.meta.url), "backup-held"));
  const status = code => Object.assign(new Error(`status ${code}`), { status: code });
  const make = fields => id => ({ request_id: id, ...fields });
  const sender = (...outcomes) => {
    const sent = [];
    return { sent, send: async body => { sent.push(body); const next = outcomes.shift(); if (next instanceof Error) throw next; return next; } };
  };

  assert.deepEqual([400, 404, 422, 409, 500, 503, undefined].map(code => isDefinitive(code ? status(code) : new Error("network"))), [true, true, true, false, false, false, false],
    "only a 4xx other than 409 proves Core did not accept the request");

  const held = heldFor("cluster-exact");
  for (const failure of [status(503), status(409), new Error("network")]) {
    const { sent, send } = sender(failure, { operation: { id: "op" } });
    const firstAttempt = await sendHeld(held, "backup-now-vm", "bnow", make({ repository_id: "repo-1" }), send);
    assert.equal(firstAttempt.definitive, false);
    const frozen = held.bodies["backup-now-vm"];
    assert.ok(frozen, "the body outlives the failed attempt");
    const retry = await sendHeld(held, "backup-now-vm", "bnow", make({ repository_id: "changed-form" }), send);
    assert.deepEqual(sent, [frozen, frozen], "the retry sends the same body and request_id, not the edited form");
    assert.equal(retry.reply.operation.id, "op");
    assert.equal(held.bodies["backup-now-vm"], undefined, "success releases the request");
  }

  const refused = sender(status(422), { operation: { id: "op" } });
  const firstRefusal = await sendHeld(held, "protect-p", "bpro", make({ protected: true }), refused.send);
  assert.equal(firstRefusal.definitive, true);
  assert.equal(held.bodies["protect-p"], undefined);
  await sendHeld(held, "protect-p", "bpro", make({ protected: false }), refused.send);
  assert.notEqual(refused.sent[0].request_id, refused.sent[1].request_id);
  assert.equal(refused.sent[1].protected, false);

  await sendHeld(held, "restore-new-p", "bres", make({ new_vm_id: "vm-x" }), sender(status(503)).send);
  assert.equal(heldFor("cluster-exact"), held, "the store is keyed by cluster and outlives a component");
  assert.equal(heldFor("cluster-exact").bodies["restore-new-p"].new_vm_id, "vm-x");
  assert.deepEqual(heldFor("other-cluster").bodies, {});

  let finish;
  const inflight = sendHeld(held, "backup-now-vm", "bnow", make({ repository_id: "first" }), () => new Promise(resolve => { finish = resolve; }));
  forgetHeld();
  const nextAccount = heldFor("cluster-exact");
  assert.deepEqual(nextAccount.bodies, {});
  await sendHeld(nextAccount, "backup-now-vm", "bnow", make({ repository_id: "second" }), sender(status(503)).send);
  finish({});
  await inflight;
  assert.equal(nextAccount.bodies["backup-now-vm"].repository_id, "second");
}

// While the master is offline a member answers the backup pages: the page says so in one line and
// still shows the restore points.
{
  const { BackupsPage } = await bundleExports(`export { BackupsPage } from "./controller-ui/pages/backups/BackupsPage";`, "backup-pages-answered-by");
  globalThis.window = globalThis;
  globalThis.document ??= { visibilityState: "hidden" };
  const note = "Backups made on other hosts appear once the cluster master has them.";
  const cluster = { id: "cluster-a", name: "Alpha", master_host_id: "host-a" };
  const hosts = [
    { id: "host-a", hostname: "Host A", cluster_id: cluster.id, connection: "fresh" },
    { id: "host-b", hostname: "Host B", cluster_id: cluster.id, connection: "fresh" },
  ];
  const repo = { id: "repo-a", name: "Archive", cluster_id: cluster.id, kind: "nfs" };
  const restorePoint = { id: "20261201T020000Z-aaaaaaaaaaaa", repository_id: repo.id, cluster_id: cluster.id, path: "Site/Alpha/vms/web/20261201T020000Z-aaaaaaaaaaaa",
    source_vm_id: "vm-a", source_vm_name: "web", captured_at: "2026-12-01T02:00:00Z", consistency: "stopped", manifest_sha256: "a".repeat(64), own: true };
  const innerPage = (Page) => (props) => {
    const el = Page(props);
    return el.type(el.props);
  };
  const show = async (answeredBy) => {
    const page = { generation: "g".repeat(64), answered_by: answeredBy };
    const api = async (path) => {
      if (path.endsWith("/backup-repositories")) return [repo];
      if (path.endsWith("/backup-catalog")) return { ...page, items: [restorePoint], total: 1, listings: [] };
      if (path.includes("/backup-runs")) return { ...page, items: [], total: 0, attention_count: 0 };
      if (path.includes("/backup-workloads?")) return { items: [], offset: 0, total: 0, counts: { all: 0, failed: 0, unprotected: 0, never_tested: 0, paused: 0 }, cluster: { workloads: 0, points: 1 }, observed_at: "2026-12-01T03:00:00Z" };
      if (path.includes("/backup-activity?")) return { from: "2026-12-01T00:00:00Z", to: "2026-12-02T00:00:00Z", now: "2026-12-01T12:00:00Z", workloads: 0, slots: [] };
      return [];
    };
    const data = { sites: [], clusters: [cluster], hosts, networks: [], storage: [], vms: [], operations: [], media: [], bonds: [] };
    const view = mountUI(innerPage(BackupsPage), {
      ctx: { data, access: fullAccess, session: { username: "operator" }, reload: async () => {}, api }, clusterID: cluster.id,
      routeParams: new URLSearchParams({ tab: "points" }), searchQuery: "", onNotify() {}, onNavigate() {},
    });
    await view.settle();
    const shown = { note: view.nodes().some((n) => n.props.description === note && n.props.title === "Showing backups from another host"), point: view.nodes().some((n) => n.props["aria-label"] === `Delete ${restorePoint.id}`) };
    view.unmount();
    return shown;
  };
  assert.deepEqual(await show("host-b"), { note: true, point: true }, "a member's answer shows the note and the restore points");
  assert.deepEqual(await show("host-a"), { note: false, point: true }, "the master's answer shows no note");
}

// The typed confirmation matches Core's phrase, singular for one backup.
{
  const { orphanConfirmation } = await bundleExports(`export { orphanConfirmation } from "./controller-ui/pages/backups/RestoreModal";`, "orphan-confirmation");
  assert.equal(orphanConfirmation(1, 0, false), "delete 1 backup");
  assert.equal(orphanConfirmation(3, 1, true), "delete 3 backups including 1 protected");
}

// A member's access to shared storage is reported through the cluster master. While the master is
// offline its last report stands, so Restore as new still offers that storage on the member; a
// report that said the member could not write it still refuses.
{
  const { storageUsableForRestore } = await bundleExports(`export { storageUsableForRestore } from "./controller-ui/pages/backups/RestoreModal";`, "restore-storage-master-offline");
  const access = (extra = {}) => ({ host_id: "member", repository_id: "nfs-1", generation: 2, identity: "id", readable: true, writable: true, qemu_writable: true, locking: true, observed_at: "2026-01-01T00:00:00Z", ...extra });
  const shared = (memberAccess) => ({
    id: "nfs-1", kind: "nfs", host_id: "master", generation: 2, status: "succeeded",
    access: { readable: true, writable: true, status: "healthy" }, capabilities: { thin: true, vm_disk: true }, member_access: [memberAccess],
  });
  assert.equal(storageUsableForRestore(shared(access()), "member"), false, "a stale member report is not current while the master reports");
  assert.equal(storageUsableForRestore(shared(access()), "member", false), true, "the last report stands while the master is offline");
  assert.equal(storageUsableForRestore(shared(access({ writable: false })), "member", false), false, "a report of no write access still refuses");
}
