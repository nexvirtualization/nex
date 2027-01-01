// SPDX-License-Identifier: AGPL-3.0-only
// The top bar counts what is running and what failed, and a failure that appears between
// polls is announced once. run with: node src/dock.test.mjs
import { bundleTestModule } from "./test-helpers.mjs";
import assert from "node:assert/strict";

const { taskCounts, newFailures, readPreference, writePreference, attentionOperations, readDismissedTasks, dismissTasks } = await import(bundleTestModule(new URL("./dock.ts", import.meta.url), "dock"));

assert.deepEqual(taskCounts([{ status: "queued" }, { status: "pending" }, { status: "dispatched" }, { status: "failed" }, { status: "needs_attention" }, { status: "succeeded" }]), { running: 3, failed: 2 }, "a queued task is not finished, so it counts");
assert.deepEqual(taskCounts([]), { running: 0, failed: 0 });
assert.deepEqual(taskCounts([{ status: "running" }]), { running: 1, failed: 0 }, "a move Core reports running counts as running");

const at = (id, status, created_at = "2026-12-22T00:00:00Z") => ({ id, status, created_at });
const before = [at("a", "pending"), at("b", "failed")];
assert.deepEqual(newFailures(before, [at("a", "failed"), at("b", "failed")]), [at("a", "failed")], "only the transition is announced");
assert.deepEqual(newFailures(before, [at("c", "needs_attention", "2026-12-22T00:00:05Z")]), [at("c", "needs_attention", "2026-12-22T00:00:05Z")], "a task created and failed between polls is announced");
assert.deepEqual(newFailures(before, [at("a", "pending"), at("old", "failed", "2026-12-18T23:45:29Z")]), [], "an old failure that slides into the list when a newer task is dropped is not announced");
assert.deepEqual(newFailures([], [at("b", "failed")]), [], "the first load announces nothing");
// A move that goes running, or back to running after needs attention, is progress, never announced.
assert.deepEqual(newFailures([at("m", "dispatched")], [at("m", "running")]), []);
assert.deepEqual(newFailures([at("m", "needs_attention")], [at("m", "running"), at("n", "running")]), []);
assert.deepEqual(newFailures([at("m", "running")], [at("m", "needs_attention")]), [at("m", "needs_attention")], "a running move that then needs the operator is announced");

// A shutdown still waiting for its guest is progress; one the guest ignored is announced once.
const waiting = { ...at("s", "needs_attention"), error: "Waiting for the guest to shut down." };
const ignored = { ...waiting, error: "The guest did not shut down. Use Force stop to power it off." };
assert.deepEqual(newFailures([at("s", "running")], [waiting]), []);
assert.deepEqual(newFailures([waiting], [ignored]), [ignored]);
assert.deepEqual(newFailures([ignored], [ignored]), []);

const stopped = { ...at("a", "failed"), kind: "backup-now", error: "Backup cancelled by operator." };
const broken = { ...stopped, error: "Backup cancelled by operator. Cleanup failed." };
assert.deepEqual(newFailures(before, [stopped]), []);
assert.deepEqual(newFailures(before, [broken]), [broken]);
assert.deepEqual(taskCounts([stopped, broken]), { running: 0, failed: 1 });
assert.deepEqual(attentionOperations([{ ...stopped, updated_at: stopped.created_at }], new Set(), Date.parse(stopped.created_at)), []);

// Needs attention keeps a failed task only until it is dismissed, superseded by a later success, or a day old.
const now = Date.parse("2026-11-12T12:00:00Z");
const op = (id, status, updated_at, kind = "vm-power", host_id = "h1", vm_id = "vm-a", action = "shutdown") => ({ id, kind, host_id, vm_id, action, status, updated_at });
const ids = list => attentionOperations(list, new Set(), now).map(o => o.id);
assert.deepEqual(ids([op("a", "failed", "2026-11-12T11:00:00Z"), op("b", "needs_attention", "2026-11-12T11:30:00Z"), op("c", "running", "2026-11-12T11:30:00Z")]), ["a", "b"]);
assert.deepEqual(ids([op("old", "failed", "2026-11-11T11:00:00Z")]), [], "a task older than a day leaves");
assert.deepEqual(ids([op("a", "failed", "2026-11-12T10:00:00Z"), op("ok", "succeeded", "2026-11-12T11:00:00Z")]), [], "a later success of the same operation on the host supersedes it");
assert.deepEqual(ids([op("a", "failed", "2026-11-12T10:00:00Z"), op("ok", "succeeded", "2026-11-12T09:00:00Z"), op("o", "succeeded", "2026-11-12T11:00:00Z", "other"), op("p", "succeeded", "2026-11-12T11:00:00Z", "vm-power", "h2")]), ["a"], "an earlier success, another kind or another host does not");
// A success of another VM or another action on the same host does not hide a failure; a task with no VM never clears.
assert.deepEqual(ids([op("a", "needs_attention", "2026-11-12T10:00:00Z"), op("b", "succeeded", "2026-11-12T11:00:00Z", "vm-power", "h1", "vm-b")]), ["a"], "another VM's success keeps it");
assert.deepEqual(ids([op("a", "needs_attention", "2026-11-12T10:00:00Z"), op("b", "succeeded", "2026-11-12T11:00:00Z", "vm-power", "h1", "vm-a", "start")]), ["a"], "another action's success keeps it");
const untargeted = (id, status, updated_at) => ({ id, kind: "vm-update", host_id: "h1", status, updated_at });
assert.deepEqual(ids([untargeted("a", "failed", "2026-11-12T10:00:00Z"), untargeted("b", "succeeded", "2026-11-12T11:00:00Z")]), ["a"], "a kind with no target is not cleared by another task");
assert.deepEqual(ids([op("a", "failed", "2026-11-12T10:00:00Z", "snapshot-delete", "h1", "vm-a", undefined), op("b", "succeeded", "2026-11-12T11:00:00Z", "snapshot-delete", "h1", "vm-a", undefined)]), ["a"], "deleting another snapshot of the VM keeps it");
assert.deepEqual(attentionOperations([op("a", "failed", "2026-11-12T11:00:00Z")], new Set(["a"]), now), [], "a dismissed task leaves");

globalThis.localStorage = undefined;
assert.equal(readPreference("nex.theme"), "", "no storage: nothing kept");
writePreference("nex.theme", "dark");
const store = new Map();
globalThis.localStorage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v) };
assert.equal(readPreference("nex.theme"), "");
writePreference("nex.theme", "dark");
assert.equal(readPreference("nex.theme"), "dark");
globalThis.localStorage = { getItem: () => { throw new Error("blocked"); }, setItem: () => { throw new Error("blocked"); } };
assert.equal(readPreference("nex.theme"), "", "a throwing store keeps nothing");
writePreference("nex.theme", "light");
globalThis.localStorage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v) };
const tasks = (...ids) => ids.map(id => ({ id }));
dismissTasks(new Set(), ["a"], tasks("a", "b", "c"));
assert.deepEqual([...dismissTasks(new Set(), ["b", "c"], tasks("a", "b", "c"))], ["a", "b", "c"]);
assert.deepEqual([...readDismissedTasks()], ["a", "b", "c"], "saving from another tab preserves prior dismissals");
const fullList = Array.from({ length: 1000 }, (_, i) => `op-${i}`);
dismissTasks(readDismissedTasks(), fullList, tasks(...fullList));
assert.deepEqual([...readDismissedTasks()], fullList, "the browser keeps every dismissal from a full task list");
const refreshedList = ["new", ...fullList.slice(0, -1)];
dismissTasks(readDismissedTasks(), ["new"], tasks(...refreshedList));
assert.deepEqual(readDismissedTasks(), new Set(refreshedList), "the task that left inventory is evicted first");
store.set("nex.dismissed-tasks", "{not json");
assert.equal(readDismissedTasks().size, 0, "a corrupt preference is ignored");

const legacyPower = (id, status, action) => ({ id, kind: "vm-power", host_id: "h1", vm_id: "vm-a", status, action, updated_at: status === "succeeded" ? "2026-11-12T11:00:00Z" : "2026-11-12T10:00:00Z" });
for (const unknown of [undefined, ""]) {
  assert.deepEqual(ids([legacyPower("legacy", "failed", unknown), legacyPower("ok", "succeeded", unknown)]), ["legacy"], "unknown power actions cannot supersede each other");
  assert.deepEqual(ids([legacyPower("legacy", "failed", unknown), legacyPower("ok", "succeeded", "start")]), ["legacy"], "known start cannot clear unknown legacy action");
}
assert.deepEqual(ids([legacyPower("start-failed", "failed", "start"), legacyPower("start-ok", "succeeded", "start")]), [], "imported same-target start success supersedes attention only");

console.log("dock ok");
