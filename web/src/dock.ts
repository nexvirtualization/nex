// SPDX-License-Identifier: AGPL-3.0-only
import { backupOutcome } from "./backup-types";

// Browser preferences fall back to defaults if localStorage fails.
// The Controller queues and dispatches tasks. Hosts report unfinished tasks as pending
// or, for VM moves, running.
export const unfinished = new Set(["queued", "dispatched", "pending", "running"]);
const failed = new Set(["failed", "needs_attention"]);

export function taskCounts(ops: { status: string; kind?: string; stage?: string; error?: string }[]): { running: number; failed: number } {
  return { running: ops.filter(o => unfinished.has(o.status)).length, failed: ops.filter(o => failed.has(backupOutcome(o).status)).length };
}

// The list holds only the newest tasks, so when the Controller drops one an older task slides in
// unseen; only an unseen task at least as new as the oldest one already listed is new.
// A shutdown the guest is still acting on is progress; it is announced only if the guest does not stop in time.
const taskState = (o: { status: string; kind?: string; stage?: string; error?: string }) =>
  o.status === "needs_attention" && o.error?.startsWith("Waiting for the guest to shut down") ? "waiting" : backupOutcome(o).status;
export function newFailures<T extends { id: string; status: string; kind?: string; stage?: string; error?: string; created_at: string }>(previous: T[], next: T[]): T[] {
  if (!previous.length) return [];
  const before = new Map(previous.map(o => [o.id, taskState(o)]));
  const oldest = Math.min(...previous.map(o => Date.parse(o.created_at)));
  return next.filter(o => failed.has(taskState(o)) && (before.has(o.id) ? before.get(o.id) !== o.status : Date.parse(o.created_at) >= oldest));
}

// A failed task stays in task history but leaves Needs attention once the operator dismisses it
// (a browser preference), a later task with the same target succeeded, or a day passed. Only a power task with a known VM and action can be superseded, by a success matching kind, host, VM and action; any other task (a snapshot task names its VM but not which snapshot) stays until dismissed or a day old.
const dismissedKey = "nex.dismissed-tasks";
const attentionMaxAgeMs = 24 * 60 * 60 * 1000;

export function attentionOperations<T extends { id: string; host_id: string; kind?: string; status: string; stage?: string; error?: string; updated_at: string; vm_id?: string; action?: string }>(ops: T[], dismissed: ReadonlySet<string>, now: number): T[] {
  return ops.filter(o => failed.has(backupOutcome(o).status) && !dismissed.has(o.id) && now - Date.parse(o.updated_at) < attentionMaxAgeMs
    && !ops.some(later => later.status === "succeeded" && o.kind === "vm-power" && o.vm_id !== undefined && !!o.action && later.kind === o.kind && later.host_id === o.host_id && later.vm_id === o.vm_id && later.action === o.action && later.updated_at > o.updated_at));
}

export function readDismissedTasks(): Set<string> {
  try { return new Set(JSON.parse(readPreference(dismissedKey) || "[]") as string[]); } catch { return new Set(); }
}
// Keep room for every operation in the Controller's task list (up to 1,000).
export function dismissTasks(dismissed: ReadonlySet<string>, ids: string[], operations: { id: string }[]): Set<string> {
  const next = [...new Set([...dismissed, ...readDismissedTasks(), ...ids])];
  const current = new Set(operations.map(o => o.id));
  const retained = [...next.filter(id => !current.has(id)), ...next.filter(id => current.has(id))].slice(-1000);
  writePreference(dismissedKey, JSON.stringify(retained));
  return new Set(retained);
}

export function readPreference(key: string): string {
  try { return localStorage.getItem(key) ?? ""; } catch { return ""; }
}
export function writePreference(key: string, value: string): void {
  try { localStorage.setItem(key, value); } catch { /* preference not kept */ }
}
