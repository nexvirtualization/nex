// SPDX-License-Identifier: AGPL-3.0-only
// The backup policy editor's form, checks and step states, and the workloads it lists. Everything
// here is plain data, so the rules can be tested without the modal.
import { appsReportBlock, type AppsReport, type AppStatus } from "../../../apps-model";
import {
  defaultTicks,
  repositoryHealth,
  retentionIssue,
  type AppBackupFolder,
  type BackupPolicy,
  type BackupPolicyApp,
  type BackupRepository,
} from "../../../backup-types";
import type { VM } from "../../../managed";
import type { Data } from "../../../types";
import {
  appStatusInfo,
  naturalCompare,
  resolveAppPlacementHostIDs,
  vmStatusInfo,
} from "../workloads/workloads-model";
import { scheduleSummary } from "./RestoreModal";

export const TIME_ZONES: string[] = (() => {
  const intl = Intl as typeof Intl & { supportedValuesOf?: (key: string) => string[] };
  const zones = typeof intl.supportedValuesOf === "function" ? intl.supportedValuesOf("timeZone") : [];
  return zones.includes("UTC") ? zones : ["UTC", ...zones];
})();

export const LOCAL_TZ = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";

export const HOUR_STEPS = [1, 2, 3, 4, 6, 8, 12];
export const MAX_WORKLOADS = 256;

// Core refuses a faster Google Drive policy with this text (internal/protocol).
export const driveLimitText = "Google Drive backups can run at most twice a day.";
export const DRIVE_HOURS = 12;
const tooOftenForDrive = (form: PolicyForm) => form.frequency === "hourly" && form.every_hours < DRIVE_HOURS;

// Choosing a Google Drive repository moves a faster schedule to the fastest one it can have. Choosing
// another kind after that gives the schedule back.
export function chooseRepository(form: PolicyForm, id: string, repos: Pick<BackupRepository, "id" | "kind">[]): Partial<PolicyForm> {
  const drive = repos.find((r) => r.id === id)?.kind === "gdrive";
  if (drive) return { repository_id: id, ...(tooOftenForDrive(form) ? { every_hours: DRIVE_HOURS, hours_before: form.every_hours } : {}) };
  return { repository_id: id, ...(form.hours_before ? { every_hours: form.hours_before, hours_before: undefined } : {}) };
}

export type Frequency = "hourly" | "daily" | "weekly" | "monthly";
const frequencies: string[] = ["hourly", "daily", "weekly", "monthly"];

// Policy form

// Number fields keep what was typed, so a wrong number is refused instead of changed.
type Typed = number | string;
export type PolicyForm = {
  name: string;
  enabled: boolean;
  paused: boolean;
  repository_id: string;
  capture_mode: string;
  time_zone: string;
  frequency: Frequency;
  hour: Typed;
  minute: Typed;
  every_hours: number;
  // What every_hours was before Google Drive's limit changed it. Gone once the person picks a schedule.
  hours_before?: number;
  month_day: Typed;
  weekdays: number[];
  keep_latest: Typed;
  keep_days: Typed;
  at_once: Typed;
  vm_ids: string[];
  app_ids: string[];
  // Only the capture and folder choices made in this editor. The rest comes from the saved policy or from
  // the folder list, which may still be loading.
  app_edits: Record<string, Partial<BackupPolicyApp>>;
};

export function policyForm(saved: BackupPolicy | null): PolicyForm {
  const rule = saved?.rule;
  return {
    name: saved?.name ?? "",
    enabled: saved?.enabled ?? true,
    paused: saved?.paused ?? false,
    repository_id: saved?.repository_id ?? "",
    capture_mode: saved?.capture_mode || "auto",
    time_zone: saved?.time_zone || LOCAL_TZ,
    frequency: rule && frequencies.includes(rule.frequency) ? (rule.frequency as Frequency) : "daily",
    hour: rule?.hour ?? 2,
    minute: rule?.minute ?? 0,
    every_hours: rule?.every_hours ?? 6,
    month_day: rule?.month_day ?? 1,
    weekdays: rule?.weekdays ?? [1, 2, 3, 4, 5],
    keep_latest: saved?.retention?.keep_latest ?? 7,
    keep_days: saved?.retention?.keep_days ?? 0,
    at_once: saved?.limits?.max_concurrent || 2,
    vm_ids: saved?.vm_ids ?? [],
    app_ids: (saved?.apps ?? []).map((a) => a.app_id),
    app_edits: {},
  };
}

// heldForm shows an unconfirmed save again as it was sent.
export function heldForm(body: BackupPolicy): PolicyForm {
  return { ...policyForm(body), app_edits: Object.fromEntries((body.apps ?? []).map((a) => [a.app_id, a])) };
}

export type PolicyStatus = "active" | "paused" | "off";
export const policyStatus = (p: Pick<PolicyForm, "enabled" | "paused">): PolicyStatus =>
  !p.enabled ? "off" : p.paused ? "paused" : "active";
// Off keeps the paused flag, so a policy saved as both off and paused is sent back unchanged.
export const statusPatch = (status: PolicyStatus): Partial<PolicyForm> =>
  status === "off" ? { enabled: false } : { enabled: true, paused: status === "paused" };

export type FolderLists = Record<string, AppBackupFolder[] | undefined>;

export function policyApps(form: PolicyForm, saved: BackupPolicy | null, lists: FolderLists): BackupPolicyApp[] {
  return form.app_ids.map((id) => {
    const existing = saved?.apps?.find((a) => a.app_id === id);
    return {
      ...existing,
      app_id: id,
      folders: existing ? (existing.folders ?? {}) : defaultTicks(lists[id] ?? []),
      capture_mode: existing && (existing.capture_mode || saved?.capture_mode) === "stopped" ? "stopped" : "crash",
      ...form.app_edits[id],
    };
  });
}

export function editApps(form: PolicyForm, ids: string[], choice: Partial<BackupPolicyApp>): Partial<PolicyForm> {
  return { app_edits: { ...form.app_edits, ...Object.fromEntries(ids.map((id) => [id, { ...form.app_edits[id], ...choice }])) } };
}

export function policyRule(form: PolicyForm): BackupPolicy["rule"] {
  const { frequency } = form;
  const hour = Number(form.hour), minute = Number(form.minute);
  if (frequency === "hourly") return { frequency, hour: 0, minute, every_hours: form.every_hours };
  if (frequency === "weekly") return { frequency, hour, minute, weekdays: form.weekdays };
  if (frequency === "monthly") return { frequency, hour, minute, month_day: Number(form.month_day) };
  return { frequency, hour, minute };
}

// policyBody is the save request. Without an application report the saved applications go back untouched.
export function policyBody(form: PolicyForm, saved: BackupPolicy | null, apps: BackupPolicyApp[], canReadApps: boolean) {
  const retention = { keep_latest: Number(form.keep_latest), keep_days: Number(form.keep_days) };
  const body = {
    name: form.name.trim(),
    enabled: form.enabled,
    paused: form.paused,
    repository_id: form.repository_id,
    capture_mode: form.capture_mode,
    time_zone: form.time_zone.trim(),
    rule: policyRule(form),
    vm_ids: form.vm_ids,
    limits: { max_concurrent: Number(form.at_once) },
  };
  if (!saved) {
    return {
      ...body,
      apps,
      retention: { keep_latest: retention.keep_latest, ...(retention.keep_days > 0 ? { keep_days: retention.keep_days } : {}) },
    };
  }
  return {
    ...body,
    expected_revision: saved.revision,
    schedule_id: saved.schedule_id,
    retention: { ...saved.retention, ...retention },
    overrides: saved.overrides?.filter((o) => form.vm_ids.includes(o.vm_id)),
    apps: canReadApps ? apps : saved.apps,
  };
}

// Validation and wizard steps

export const steps = [
  { id: "workloads", label: "Workloads" },
  { id: "schedule", label: "Schedule" },
  { id: "retention", label: "Retention" },
  { id: "destination", label: "Destination" },
] as const;
export type StepID = (typeof steps)[number]["id"];
export const stepLabel = (id: StepID) => steps.find((s) => s.id === id)!.label;
export type StepIssues = Record<StepID, string>;

const wholeIn = (value: Typed, min: number, max: number) =>
  value !== "" && Number.isInteger(Number(value)) && Number(value) >= min && Number(value) <= max;

export function scheduleIssue(form: PolicyForm): string {
  if (form.frequency === "weekly" && !form.weekdays.length) return "Pick at least one day";
  if (form.frequency === "monthly" && !wholeIn(form.month_day, 1, 28)) return "Choose a day of the month from 1 to 28";
  if (form.frequency === "hourly") return wholeIn(form.minute, 0, 59) ? "" : "Minutes must be a whole number from 0 to 59";
  return wholeIn(form.hour, 0, 23) && wholeIn(form.minute, 0, 59) ? "" : "Enter a start time";
}

// appIssue names a problem with the chosen applications, from the shell that knows the report and folder reads.
export function policyIssues(form: PolicyForm, appIssue = "", drive = false): StepIssues {
  const count = form.vm_ids.length + form.app_ids.length;
  // An empty number field counts as 0.
  const retention = { keep_latest: Number(form.keep_latest), keep_days: Number(form.keep_days) };
  const nothingKept = retention.keep_latest === 0 && retention.keep_days === 0;
  return {
    workloads: !count ? "Add a VM or app" : count > MAX_WORKLOADS ? `Select up to ${MAX_WORKLOADS} workloads` : appIssue,
    schedule: scheduleIssue(form) || (drive && tooOftenForDrive(form) ? driveLimitText : ""),
    retention: nothingKept ? "Set how many or how long" : retentionIssue(retention) ? "Keep 1–365 latest backups, 1–3650 days, or both" : "",
    destination: !form.repository_id ? "Choose a repository" : wholeIn(form.at_once, 1, 32) ? "" : "Choose 1 to 32 backups at once",
  };
}

// visited: left at least once, or confirmed; only these may turn red. checked: confirmed while valid.
export type Progress = { step: StepID; visited: StepID[]; checked: StepID[] };
export type StepState = "unchecked" | "current" | "checked" | "fix";

const withStep = (list: StepID[], id: StepID) => (list.includes(id) ? list : [...list, id]);

export function startProgress(editing: boolean, issues: StepIssues): Progress {
  const valid = editing ? steps.map((s) => s.id).filter((id) => !issues[id]) : [];
  return { step: "workloads", visited: valid, checked: valid };
}

export function stepState(progress: Progress, issues: StepIssues, id: StepID): StepState {
  const open = progress.step === id;
  const visited = progress.visited.includes(id);
  if (issues[id]) return visited ? "fix" : open ? "current" : "unchecked";
  return progress.checked.includes(id) || (visited && !open) ? "checked" : open ? "current" : "unchecked";
}

// settle confirms the open step once it is valid and every other step is checked.
export function settle(progress: Progress, issues: StepIssues): Progress {
  const { step } = progress;
  if (issues[step] || progress.checked.includes(step) || steps.some((s) => s.id !== step && stepState(progress, issues, s.id) !== "checked")) return progress;
  return { step, visited: withStep(progress.visited, step), checked: withStep(progress.checked, step) };
}

export function goTo(progress: Progress, issues: StepIssues, id: StepID): Progress {
  const from = progress.step;
  if (from === id) return progress;
  return settle({
    step: id,
    visited: withStep(progress.visited, from),
    checked: issues[from] ? progress.checked : withStep(progress.checked, from),
  }, issues);
}

// nextStep is the next unfinished step after the open one, wrapping round.
export function nextStep(progress: Progress, issues: StepIssues): StepID | undefined {
  const at = steps.findIndex((s) => s.id === progress.step);
  return steps.map((_, i) => steps[(at + 1 + i) % steps.length].id)
    .find((id) => id !== progress.step && stepState(progress, issues, id) !== "checked");
}

export function progressText(states: StepState[]): string {
  const fix = states.filter((s) => s === "fix").length;
  const checked = states.filter((s) => s === "checked").length;
  return fix ? `${fix} to fix` : checked === states.length ? "Everything checked" : `${checked} of ${states.length} checked`;
}

export type PrimaryAction = { kind: "next" | "create" | "save" | "retry"; label: string; target?: StepID; disabled: boolean; reason: string };

// waiting is why nothing can be saved right now although the form may be fine.
export function primaryAction({ editing, uncertain, progress, issues, name, waiting }: {
  editing: boolean; uncertain: boolean; progress: Progress; issues: StepIssues; name: string; waiting: string;
}): PrimaryAction {
  const done = (kind: PrimaryAction["kind"], label: string, reason: string): PrimaryAction => ({ kind, label, reason, disabled: Boolean(reason) });
  if (uncertain) return done("retry", "Retry save", "");
  if (editing) {
    const broken = steps.find((s) => issues[s.id]);
    return done("save", "Save changes", !name.trim() ? "Enter a policy name" : broken ? `${broken.label}: ${issues[broken.id]}` : waiting);
  }
  const issue = issues[progress.step];
  const target = nextStep(progress, issues);
  if (target) {
    const verb = stepState(progress, issues, target) === "fix" ? "Fix" : "Next";
    return { ...done("next", `${verb}: ${stepLabel(target)}`, issue), target };
  }
  return done("create", "Create policy", issue || (name.trim() ? waiting : "Name the policy to finish"));
}

// Changes since the last save

const appKey = (a: BackupPolicyApp) =>
  [a.app_id, a.capture_mode ?? "", Object.keys(a.folders).filter((v) => a.folders[v]).sort()];
const appsValue = (apps: BackupPolicyApp[]) => apps.map(appKey).sort((a, b) => (a[0] < b[0] ? -1 : 1));
export const appsEdited = (apps: BackupPolicyApp[], baseApps: BackupPolicyApp[]) =>
  JSON.stringify(appsValue(apps)) !== JSON.stringify(appsValue(baseApps));
// What a step would save, in a form that is equal again once a change is reversed.
const stepValue: Record<StepID, (form: PolicyForm, apps: BackupPolicyApp[]) => unknown> = {
  workloads: (f, apps) => [[...f.vm_ids].sort(), appsValue(apps)],
  schedule: (f) => [f.time_zone, scheduleIssue(f) || { ...policyRule(f), weekdays: f.frequency === "weekly" ? [...f.weekdays].sort() : [] }],
  retention: (f) => [Number(f.keep_latest), Number(f.keep_days)],
  destination: (f) => [f.repository_id, f.capture_mode, Number(f.at_once)],
};
export function editedSteps(form: PolicyForm, apps: BackupPolicyApp[], base: PolicyForm, baseApps: BackupPolicyApp[]): StepID[] {
  return steps.map((s) => s.id).filter((id) =>
    JSON.stringify(stepValue[id](form, apps)) !== JSON.stringify(stepValue[id](base, baseApps)));
}

export const selectionKeys = (f: Pick<PolicyForm, "vm_ids" | "app_ids">) =>
  [...f.vm_ids.map((id) => `vm:${id}`), ...f.app_ids.map((id) => `app:${id}`)];

export function selectionChanges(form: PolicyForm, base: PolicyForm) {
  const now = selectionKeys(form), before = selectionKeys(base);
  const has = new Set(now), had = new Set(before);
  return { added: now.filter((k) => !had.has(k)), removed: before.filter((k) => !has.has(k)) };
}

// Adds or removes workloads by their "vm:" or "app:" key.
export function addKeys(form: PolicyForm, keys: string[]): Partial<PolicyForm> {
  const add = (kind: string, ids: string[]) =>
    [...new Set([...ids, ...keys.filter((k) => k.startsWith(kind)).map((k) => k.slice(kind.length))])];
  return { vm_ids: add("vm:", form.vm_ids), app_ids: add("app:", form.app_ids) };
}
export function removeKeys(form: PolicyForm, keys: string[]): Partial<PolicyForm> {
  const gone = new Set(keys);
  return {
    vm_ids: form.vm_ids.filter((id) => !gone.has(`vm:${id}`)),
    app_ids: form.app_ids.filter((id) => !gone.has(`app:${id}`)),
  };
}

// Workloads

export type PolicyWorkload = {
  key: string;
  kind: "vm" | "app";
  id: string;
  name: string;
  // Named hosts; an application can run on several, or on none yet.
  hosts: string[];
  tags: string[];
  // Other policies that already hold it.
  policies: string[];
  search: string;
  vm?: VM;
  app?: AppStatus;
  // Named by the policy, but no longer in the cluster.
  removed?: boolean;
};

// Which policies hold each workload, or null when the listing failed or leaves workloads out.
export function policyMembership(policies: BackupPolicy[] | null, exceptID = ""): Map<string, string[]> | null {
  if (!policies || policies.some((p) => p.vm_ids === undefined)) return null;
  const held = new Map<string, string[]>();
  for (const p of policies) {
    if (p.id === exceptID) continue;
    for (const key of selectionKeys({ vm_ids: p.vm_ids ?? [], app_ids: (p.apps ?? []).map((a) => a.app_id) })) {
      held.set(key, [...(held.get(key) ?? []), p.name]);
    }
  }
  return held;
}

export function policyWorkloads(data: Data, clusterID: string, report: AppsReport | undefined, membership: Map<string, string[]> | null): PolicyWorkload[] {
  const names = new Map(data.hosts.filter((h) => h.cluster_id === clusterID).map((h) => [h.id, h.hostname || h.id]));
  const active = new Set(data.hosts.filter((h) => h.cluster_id === clusterID && !h.revoked).map((h) => h.id));
  const row = (kind: "vm" | "app", id: string, name: string, hostIDs: string[], tags: string[], rest: Pick<PolicyWorkload, "vm" | "app">): PolicyWorkload => {
    const key = `${kind}:${id}`;
    const hosts = hostIDs.map((h) => names.get(h) ?? h).sort(naturalCompare);
    return { key, kind, id, name, hosts, tags, policies: membership?.get(key) ?? [], search: [name, ...hosts, ...tags].join("\n").toLowerCase(), ...rest };
  };
  return [
    ...data.vms.filter((v) => v.cluster_id === clusterID && !v.protected)
      .map((vm) => row("vm", vm.id, vm.name, vm.host_id ? [vm.host_id] : [], vm.spec?.tags ?? [], { vm })),
    ...(report?.applications ?? []).map((app) =>
      row("app", app.application.id, app.application.settings.name, resolveAppPlacementHostIDs(app, active), app.application.settings.tags ?? [], { app })),
  ].sort((a, b) => naturalCompare(a.name, b.name));
}

export function removedWorkload(key: string): PolicyWorkload {
  const kind = key.startsWith("app:") ? "app" : "vm";
  const id = key.slice(kind.length + 1);
  const name = kind === "app" ? `Application ${id} (removed)` : `VM ${id.slice(0, 8)} (removed)`;
  return { key, kind, id, name, hosts: [], tags: [], policies: [], search: name.toLowerCase(), removed: true };
}

// matchesWords: every word must be in the name, a host or a tag.
export function matchesWords(w: Pick<PolicyWorkload, "search">, query: string): boolean {
  return query.toLowerCase().split(/\s+/).every((word) => w.search.includes(word));
}

export type AvailableFilter = { query: string; kind: "all" | "vm" | "app"; host: string; tag: string; unprotected: boolean };
export const noFilter: AvailableFilter = { query: "", kind: "all", host: "", tag: "", unprotected: false };

export function filterAvailable(available: PolicyWorkload[], f: AvailableFilter): PolicyWorkload[] {
  return available.filter((w) =>
    (f.kind === "all" || w.kind === f.kind) &&
    (!f.host || w.hosts.includes(f.host)) &&
    (!f.tag || w.tags.includes(f.tag)) &&
    (!f.unprotected || !w.policies.length) &&
    matchesWords(w, f.query));
}

export type WorkloadGroup = { key: string; label: string; items: PolicyWorkload[] };

// Hosts in natural order, then applications on several hosts and workloads on none.
export function groupByHost(list: PolicyWorkload[]): WorkloadGroup[] {
  const groups = new Map<string, WorkloadGroup>();
  for (const w of list) {
    const [key, label] = w.hosts.length === 1 ? [`host:${w.hosts[0]}`, w.hosts[0]] : w.hosts.length ? ["several", "Several hosts"] : ["none", "No host"];
    const group = groups.get(key) ?? { key, label, items: [] };
    group.items.push(w);
    groups.set(key, group);
  }
  const rank = (g: WorkloadGroup) => (g.key === "none" ? 2 : g.key === "several" ? 1 : 0);
  return [...groups.values()].sort((a, b) => rank(a) - rank(b) || naturalCompare(a.label, b.label));
}

export function workloadStatus(w: PolicyWorkload, data: Data, report: AppsReport | undefined, unavailable: boolean, now = Date.now()) {
  const host = (id?: string) => data.hosts.find((h) => h.id === id);
  if (w.vm) {
    const { tone, text } = vmStatusInfo(w.vm, host(w.vm.host_id), data.operations, unavailable, now);
    return { tone, text: text || "Running" };
  }
  if (w.app && report) {
    const live = [...new Set([...(w.app.hosts ?? []), ...(w.app.copies ?? []).map((c) => c.host_id)])];
    const stale = Boolean(appsReportBlock(report, unavailable)) || live.some((id) => host(id)?.revoked !== false || host(id)?.connection !== "fresh");
    const { tone, text } = appStatusInfo(w.app, report, host(live[0]), stale, now);
    return { tone, text: text || "Running" };
  }
  return { tone: "red" as const, text: "Removed from the cluster" };
}

// What each backup would copy now: a VM's disk images and an application's ticked folders.
export function protectedSize(selected: PolicyWorkload[], apps: BackupPolicyApp[], lists: FolderLists) {
  const byID = new Map(apps.map((a) => [a.app_id, a]));
  let bytes = 0, unknown = 0;
  for (const w of selected) {
    if (w.removed) continue;
    if (w.kind === "vm") {
      const used = w.vm?.usage?.disk_used_bytes;
      if (used == null) unknown += 1;
      else bytes += used;
      continue;
    }
    const ticked = lists[w.id]?.filter((f) => byID.get(w.id)?.folders[f.variable]);
    if (!ticked || ticked.some((f) => f.size_unknown)) unknown += 1;
    else bytes += ticked.reduce((sum, f) => sum + f.size, 0);
  }
  return { bytes, unknown };
}

export const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;

const tickedCount = (app: BackupPolicyApp, list?: AppBackupFolder[]) =>
  list ? list.filter((f) => app.folders[f.variable]).length : Object.values(app.folders).filter(Boolean).length;

export function appSummary(app: BackupPolicyApp, list?: AppBackupFolder[]): string {
  const capture = app.capture_mode === "stopped" ? "Stop during backup" : "Keep running";
  if (!list) return capture;
  const ticked = tickedCount(app, list);
  return `${capture}, ${ticked ? `${ticked} of ${plural(list.length, "folder")}` : "settings only"}`;
}

export function workloadsSummary(form: PolicyForm, apps: BackupPolicyApp[], lists: FolderLists): string[] {
  const { vm_ids, app_ids } = form;
  if (!vm_ids.length && !app_ids.length) return ["None yet"];
  const bare = apps.filter((a) => lists[a.app_id] && !tickedCount(a, lists[a.app_id])).length;
  return [
    [vm_ids.length ? plural(vm_ids.length, "VM") : "", app_ids.length ? plural(app_ids.length, "app") : ""].filter(Boolean).join(", "),
    ...(bare ? [`${bare} ${bare === 1 ? "app has" : "apps have"} no folders`] : []),
  ];
}

export function retentionWords(form: PolicyForm): string[] {
  const latest = Number(form.keep_latest), days = Number(form.keep_days);
  const kept = [latest ? `Latest ${latest}` : "", days ? plural(days, "day") : ""].filter(Boolean).join(" and ");
  return kept ? [kept, "Per workload"] : [];
}

export function destinationWords(form: PolicyForm, repos: BackupRepository[]): string[] {
  if (!form.repository_id) return ["None yet"];
  const repo = repos.find((r) => r.id === form.repository_id);
  const health = { online: "Online", offline: "Offline", unknown: "Status unknown" }[repo ? repositoryHealth(repo) : "unknown"];
  return [repo?.name ?? "Repository not listed", `${health}, ${form.at_once} at once`];
}

export function scheduleWords(form: PolicyForm, next: ScheduledRun | undefined): string[] {
  if (scheduleIssue(form)) return [];
  const status = policyStatus(form);
  return [
    scheduleSummary(policyRule(form)),
    status === "paused" ? "Paused, no scheduled runs" : status === "off" ? "Off, no scheduled runs" : next ? `Next ${next.label}` : "",
  ].filter(Boolean);
}

// Upcoming runs

export type ScheduledRun = { at: number; label: string };

const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const days = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const two = (n: number) => String(n).padStart(2, "0");

// nextRuns lists the next runs as Core works them out (NextBackupOccurrence in internal/protocol):
// wall-clock times in the policy's zone, leaving out a time a clock change skips.
export function nextRuns(rule: BackupPolicy["rule"], timeZone: string, count: number, from = Date.now()): ScheduledRun[] {
  let format: Intl.DateTimeFormat;
  try {
    format = new Intl.DateTimeFormat("en-US", {
      timeZone, hourCycle: "h23", year: "numeric", month: "numeric", day: "numeric", hour: "numeric", minute: "numeric", second: "numeric",
    });
  } catch {
    return []; // Core can know a zone this browser does not.
  }
  // A moment's wall clock in the zone, written as if it were UTC.
  const wall = (at: number) => {
    const p = Object.fromEntries(format.formatToParts(at).map((x) => [x.type, Number(x.value)]));
    return Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second);
  };
  const offset = (at: number) => wall(at) - Math.floor(at / 1000) * 1000;
  const today = new Date(wall(from));
  const runs: ScheduledRun[] = [];
  for (let i = 0; i < 400 && runs.length < count; i++) {
    const day = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate() + i));
    if (rule.frequency === "weekly" && !rule.weekdays?.includes(day.getUTCDay())) continue;
    if (rule.frequency === "monthly" && day.getUTCDate() !== rule.month_day) continue;
    const hours = rule.frequency === "hourly"
      ? Array.from({ length: Math.ceil(24 / (rule.every_hours || 24)) }, (_, n) => n * (rule.every_hours || 24))
      : [rule.hour];
    for (const hour of hours) {
      const local = day.getTime() + (hour * 60 + rule.minute) * 60_000;
      // The same two-step offset lookup as Go's time.Date, so a repeated hour picks the same instant.
      const at = local - offset(local - offset(local));
      if (wall(at) !== local || at < from || runs.length === count) continue;
      runs.push({ at, label: `${days[day.getUTCDay()]} ${day.getUTCDate()} ${months[day.getUTCMonth()]}, ${two(hour)}:${two(rule.minute)}` });
    }
  }
  return runs;
}
