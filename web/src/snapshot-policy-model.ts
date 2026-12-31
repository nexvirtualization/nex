// SPDX-License-Identifier: AGPL-3.0-only
// Snapshot policies as the cluster master's Core reports them (internal/protocol/snapshot_policy.go),
// plus the pure helpers the policy list, its editor and the VM Snapshots tab share.
// Controller paths: /api/v1/clusters/{id}/snapshot-policies[/{policy_id}[/pause|/delete]].
import type { Tone } from "./labels";
import { weekdayLabels } from "./backup-types";

export type SnapshotPolicyRun = {
  vm_id: string;
  slot: string;
  operation_id: string;
  status: "pending" | "dispatched" | "taken" | "failed";
  error?: string;
  // Earlier due times Core did not take (it was not running); never caught up.
  missed?: number;
  updated_at: string;
};

export type SnapshotPolicy = {
  id: string;
  cluster_id: string;
  name: string;
  enabled: boolean;
  paused: boolean;
  time_zone: string;
  rule: { frequency: string; hour: number; minute: number; weekdays?: number[] };
  vm_ids: string[];
  keep: number;
  revision: number;
  next_dispatch_at?: string;
  last_dispatch_at?: string;
  runs?: SnapshotPolicyRun[];
  prune_error?: string;
};

// The request body of create and update. Core validates and owns the policy ID, so create sends none.
export type SnapshotPolicyBody = {
  request_id: string;
  expected_revision?: number;
  name: string;
  enabled: boolean;
  paused: boolean;
  time_zone: string;
  rule: SnapshotPolicy["rule"];
  vm_ids: string[];
  keep: number;
};

export type SnapshotPolicyForm = {
  name: string; enabled: boolean; paused: boolean; time_zone: string;
  frequency: "daily" | "weekly"; hour: number; minute: number; weekdays: number[]; vm_ids: string[]; keep: number;
};

export const keepMin = 1;
export const keepMax = 31;
export const keepHelp = "Oldest scheduled points beyond this count are deleted; manual snapshots are never deleted.";

export const ruleSummary = (rule: SnapshotPolicy["rule"]) =>
  `${rule.frequency === "weekly" ? (rule.weekdays ?? []).map(d => weekdayLabels[d]).join(", ") : "Daily"} at ${String(rule.hour).padStart(2, "0")}:${String(rule.minute).padStart(2, "0")}`;

// The next run in the policy's own time zone (shown beside the schedule). Core omits or zeroes the time
// for a policy that is paused, disabled or not yet scheduled.
export function nextRun(p: SnapshotPolicy, locale?: string): string {
  if (p.paused || !p.enabled || !p.next_dispatch_at || p.next_dispatch_at.startsWith("0001-")) return "—";
  try { return new Date(p.next_dispatch_at).toLocaleString(locale, { timeZone: p.time_zone }); } catch { return new Date(p.next_dispatch_at).toLocaleString(locale); }
}

export const stateLabel = (p: Pick<SnapshotPolicy, "paused" | "enabled">) => p.paused ? "Paused" : p.enabled ? "Enabled" : "Disabled";

export const policiesCovering = (policies: SnapshotPolicy[] | null | undefined, vmID: string) =>
  (policies ?? []).filter(p => (p.vm_ids ?? []).includes(vmID));

export const keepError = (keep: number) =>
  Number.isInteger(keep) && keep >= keepMin && keep <= keepMax ? "" : `Keep between ${keepMin} and ${keepMax} scheduled points.`;

const runLabels: Record<SnapshotPolicyRun["status"], [string, Tone]> = {
  pending: ["Pending", "warn"],
  dispatched: ["Dispatched", "ok"],
  taken: ["Taken", "ok"],
  failed: ["Failed", "bad"],
};
export const runLabel = (run: Pick<SnapshotPolicyRun, "status">): [string, Tone] => runLabels[run.status] ?? [String(run.status), "neutral"];

// The Schedule badge of a catalog point: absent for a manual point (empty origin).
export function scheduleBadge(snap: { origin?: string; origin_id?: string }, policies: SnapshotPolicy[] | null | undefined): { label: string; title: string } | null {
  if (snap.origin !== "schedule") return null;
  const policy = (policies ?? []).find(p => p.id === snap.origin_id);
  return { label: "Schedule", title: policy ? `Taken by schedule ${policy.name}` : "Taken by a snapshot schedule" };
}

export const policyForm = (p: SnapshotPolicy): SnapshotPolicyForm => ({
  name: p.name, enabled: p.enabled, paused: p.paused, time_zone: p.time_zone,
  frequency: p.rule.frequency === "weekly" ? "weekly" : "daily", hour: p.rule.hour, minute: p.rule.minute,
  weekdays: p.rule.weekdays ?? [1, 2, 3, 4, 5], vm_ids: p.vm_ids ?? [], keep: p.keep,
});

// The first reason the form cannot be saved; Core still judges everything else.
export function formBlocker(f: SnapshotPolicyForm): string {
  if (!f.name.trim()) return "Enter a name.";
  if (!f.vm_ids.length) return "Select at least one VM.";
  if (!f.time_zone.trim()) return "Enter a time zone.";
  if (f.frequency === "weekly" && !f.weekdays.length) return "Select at least one weekday.";
  return keepError(f.keep);
}

export function policyBody(f: SnapshotPolicyForm, requestID: string, expectedRevision?: number): SnapshotPolicyBody {
  return {
    request_id: requestID,
    ...(expectedRevision === undefined ? {} : { expected_revision: expectedRevision }),
    name: f.name.trim(),
    enabled: f.enabled,
    paused: f.paused,
    time_zone: f.time_zone.trim(),
    rule: { frequency: f.frequency, hour: f.hour, minute: f.minute, ...(f.frequency === "weekly" ? { weekdays: f.weekdays } : {}) },
    vm_ids: f.vm_ids,
    keep: f.keep,
  };
}

export const snapshotPoliciesPath = (clusterID: string, policyID?: string, action?: "pause" | "delete") =>
  `clusters/${encodeURIComponent(clusterID)}/snapshot-policies${policyID ? `/${encodeURIComponent(policyID)}${action ? `/${action}` : ""}` : ""}`;
