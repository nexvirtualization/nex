// SPDX-License-Identifier: AGPL-3.0-only
// Pure data model, status rules, sorting, filtering, highlighting, and preferences
// for the dense Workloads list.
import { appStack, moving, type AppStatus, type AppsReport, type HostUsage } from "../../../apps-model";
import { backupRunKinds } from "../../../backup-types";
import { unfinished } from "../../../dock";
import { capitalize, crossSiteStageLabel } from "../../../labels";
import type { VM } from "../../../managed";
import type { CurrentUsage, Host, Operation } from "../../../types";
import { isPendingMoveActive } from "../../../vm-migrate-model";
import { diskMigrating, transitionalState } from "../../../vm-state";
import { crossSiteMovesOf, isCrossSiteMoveActive } from "../vms/VMModals";

export type GroupMode = "host" | "tag" | "none";
export type SortKey = "name" | "workloads" | "cpu" | "ram-pressure" | "free-ram";
export type HideEmptyPref = "auto" | "on" | "off";
export type StatusTone = "green" | "yellow" | "grey" | "red";
export type FilterStateBucket = "running" | "stopped" | "unknown";

export type WorkloadsPrefs = {
  groupMode: GroupMode;
  sortBy: SortKey;
  hideEmpty: HideEmptyPref;
  openGroups: Record<string, boolean>;
};

export const LARGE_CLUSTER_THRESHOLD = 12;
export const MOVING_RESTARTING_WINDOW_MS = 120_000;
export const UNPLACED_GROUP_KEY = "__unassigned__";
export const UNTAGGED_GROUP_KEY = "__untagged__";
export const UNTAGGED_GROUP_LABEL = "Untagged";

// Prefer live copies on active hosts. Only stopped apps can fall back to last_host_ids.
// Without an active match the app has no host group.
export function resolveAppPlacementHostIDs(
  app: AppStatus,
  activeHostIDs: ReadonlySet<string>,
): string[] {
  const live: string[] = [];
  const add = (target: string[], id: string | undefined) => {
    if (id && activeHostIDs.has(id) && !target.includes(id)) target.push(id);
  };
  for (const copy of app.copies ?? []) add(live, copy.host_id);
  for (const h of app.hosts ?? []) add(live, h);
  if (live.length > 0) return live;

  const stopped =
    (app.state || "").toLowerCase() === "stopped" || app.application.desired === "stopped";
  if (!stopped) return [];

  const last: string[] = [];
  for (const h of app.application.last_host_ids ?? []) add(last, h);
  return last;
}

/** For an application with no known host: whether Core could not tell, rather than found it on none. */
export function isAppHostUnknown(app: AppStatus, report: AppsReport): boolean {
  return report.stale || Boolean(report.unobserved) || (app.state || "unknown").toLowerCase() === "unknown";
}

/** True when a stopped application has never been placed on a host yet. */
export function isAppNeverStarted(app: AppStatus): boolean {
  const stopped =
    (app.state || "").toLowerCase() === "stopped" || app.application.desired === "stopped";
  return (
    stopped &&
    (app.copies?.length ?? 0) === 0 &&
    (app.hosts?.length ?? 0) === 0 &&
    (app.application.last_host_ids?.length ?? 0) === 0 &&
    !(app.application.deployed_revision ?? 0)
  );
}

const naturalCollator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

export function naturalCompare(a: string, b: string): number {
  return naturalCollator.compare(a, b);
}

export function formatCpuPercent(pct: number | null): string {
  if (pct === null || !Number.isFinite(pct)) return "—";
  const clamped = Math.max(0, pct);
  return clamped < 10 ? `${clamped.toFixed(1)}%` : `${Math.round(clamped)}%`;
}

export function formatMemoryAmount(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) return "—";
  const KiB = 1024;
  const MiB = KiB * 1024;
  const GiB = MiB * 1024;
  const TiB = GiB * 1024;
  if (bytes >= TiB) return `${(bytes / TiB).toFixed(1)} TiB`;
  if (bytes >= GiB) return `${(bytes / GiB).toFixed(1)} GiB`;
  if (bytes >= MiB) return `${Math.round(bytes / MiB)} MiB`;
  if (bytes >= KiB) return `${Math.round(bytes / KiB)} KiB`;
  return `${Math.round(bytes)} B`;
}

export function formatStaleAge(observedAt: string | undefined, now: number): string {
  if (!observedAt) return "";
  const ts = Date.parse(observedAt);
  if (!Number.isFinite(ts)) return "";
  const elapsed = Math.max(0, now - ts);
  if (elapsed < 60_000) return "<1m";
  if (elapsed < 3_600_000) return `${Math.floor(elapsed / 60_000)}m`;
  if (elapsed < 86_400_000) return `${Math.floor(elapsed / 3_600_000)}h`;
  return `${Math.floor(elapsed / 86_400_000)}d`;
}

export function freshCurrentUsage(
  usage: CurrentUsage | undefined,
  now: number,
): CurrentUsage | undefined {
  if (!usage?.observed_at) return undefined;
  if (usage.valid_until) {
    const until = Date.parse(usage.valid_until);
    if (Number.isFinite(until)) return until > now ? usage : undefined;
  }
  const at = Date.parse(usage.observed_at);
  return Number.isFinite(at) && now - at <= 5 * 60 * 1000 ? usage : undefined;
}

export type WorkloadStatusInfo = {
  tone: StatusTone;
  /** Shown after workload name when tone !== "green". Empty when simply running. */
  text: string;
  filterBucket: FilterStateBucket;
  migrating: boolean;
  backingUp: boolean;
};

export function vmStatusInfo(
  vm: VM,
  host: Host | undefined,
  operations: Operation[],
  unavailable: boolean,
  now: number,
): WorkloadStatusInfo {
  const known = Boolean(
    !unavailable && host && !host.revoked && host.connection === "fresh" && vm.freshness === "fresh",
  );
  const activeCross = crossSiteMovesOf(vm).find(
    (m) => !(m.committed && m.stage === "committed"),
  );
  const move = vm.pending_migration;
  // A live move can still be activating the target during release-source.
  const cleanup = move?.stage === "release-source" && !move.live && vm.host_id === move.target_host_id;
  const copyingDisk = diskMigrating(vm, host, operations);
  const migrating =
    copyingDisk ||
    (!cleanup && isPendingMoveActive(move)) ||
    isCrossSiteMoveActive(vm) ||
    ["queued", "dispatched", "running"].includes(vm.migration?.status || "");
  const backingUp =
    vm.status === "backing-up" ||
    operations.some(
      (o) =>
        (Boolean(backupRunKinds[o.kind]) || o.kind === "backup-scheduled") &&
        unfinished.has(o.status) &&
        o.vm_id === vm.id,
    );

  if (!known) {
    const age = formatStaleAge(host?.inventory?.observed_at, now);
    return {
      tone: "red",
      text: age ? `Stale ${age}` : "Unknown",
      filterBucket: "unknown",
      migrating,
      backingUp,
    };
  }
  if (backingUp) {
    return {
      tone: "yellow",
      text: "Backing up",
      filterBucket: "running",
      migrating,
      backingUp: true,
    };
  }
  if (migrating || activeCross) {
    return {
      tone: "yellow",
      text: activeCross ? crossSiteStageLabel(activeCross.stage) : "Migrating",
      filterBucket: copyingDisk ? "stopped" : "running",
      migrating: true,
      backingUp: false,
    };
  }
  const st = (vm.state || "unknown").toLowerCase();
  const stateBucket: FilterStateBucket =
    st === "running" || st === "starting"
      ? "running"
      : st === "shut off" || st === "stopped" || st === "pmsuspended"
        ? "stopped"
        : "unknown";
  if (move?.stage === "abort-target") {
    return {
      tone: "yellow",
      text: "Undoing failed move",
      filterBucket: stateBucket,
      migrating: false,
      backingUp: false,
    };
  }
  const trans = transitionalState(vm.id, operations);
  if (trans) {
    return {
      tone: "yellow",
      text: trans,
      filterBucket: "running",
      migrating: false,
      backingUp: false,
    };
  }

  if (st === "running") {
    return {
      tone: cleanup ? "yellow" : "green",
      text: cleanup ? "Running · Cleanup pending" : "",
      filterBucket: "running",
      migrating: false,
      backingUp: false,
    };
  }
  if (st === "starting") {
    return {
      tone: "yellow",
      text: "Starting",
      filterBucket: "running",
      migrating: false,
      backingUp: false,
    };
  }
  if (st === "shut off" || st === "stopped") {
    return {
      tone: cleanup ? "yellow" : "grey",
      text: cleanup ? "Stopped · Cleanup pending" : "Stopped",
      filterBucket: "stopped",
      migrating: false,
      backingUp: false,
    };
  }
  if (st === "pmsuspended") {
    return {
      tone: "grey",
      text: "Asleep",
      filterBucket: "stopped",
      migrating: false,
      backingUp: false,
    };
  }
  return {
    tone: "red",
    text: st === "unknown" ? "Unknown" : capitalize(st),
    filterBucket: "unknown",
    migrating: false,
    backingUp: false,
  };
}

export function newestAppEventMs(app: AppStatus): number {
  let newest = NaN;
  for (const ev of app.events ?? []) {
    const ts = Date.parse(ev.at);
    if (Number.isFinite(ts) && (!Number.isFinite(newest) || ts > newest)) {
      newest = ts;
    }
  }
  return newest;
}

export function appStatusInfo(
  app: AppStatus,
  report: AppsReport,
  host: Host | undefined,
  hostStale: boolean,
  now: number,
): WorkloadStatusInfo {
  const backingUp = Boolean(app.application.backup_hold);
  const isMoving = moving(app) || app.state === "moving";

  if (backingUp) {
    return {
      tone: "yellow",
      text: "Backing up",
      filterBucket: "running",
      migrating: isMoving,
      backingUp: true,
    };
  }
  if (isMoving) {
    return {
      tone: "yellow",
      text: "Migrating",
      filterBucket: "running",
      migrating: true,
      backingUp: false,
    };
  }
  if (hostStale) {
    // A master that has only just started is reporting, so its age says nothing.
    const age = report.unobserved && !report.stale ? "" : formatStaleAge(host?.inventory?.observed_at || report.observed_at, now);
    return {
      tone: "red",
      text: age ? `Stale ${age}` : "Unknown",
      filterBucket: "unknown",
      migrating: false,
      backingUp: false,
    };
  }

  const st = (app.state || "unknown").toLowerCase();
  if (st === "stopped") {
    return {
      tone: "grey",
      text: "Stopped",
      filterBucket: "stopped",
      migrating: false,
      backingUp: false,
    };
  }
  if (st === "starting") {
    return {
      tone: "yellow",
      text: "Starting",
      filterBucket: "running",
      migrating: false,
      backingUp: false,
    };
  }

  const wanted = app.wanted || app.application.settings.copies || 1;
  const runningCopies = app.running ?? 0;
  const fewerThanWanted = runningCopies < wanted;
  const recentEventMs = newestAppEventMs(app);
  const hasRecentEvent =
    Number.isFinite(recentEventMs) &&
    now - recentEventMs < MOVING_RESTARTING_WINDOW_MS &&
    now - recentEventMs >= -60_000;

  if (
    app.application.desired !== "stopped" &&
    st !== "unknown" &&
    (fewerThanWanted || st === "degraded") &&
    hasRecentEvent
  ) {
    return {
      tone: "yellow",
      text: "Moving / restarting",
      filterBucket: "running",
      migrating: false,
      backingUp: false,
    };
  }

  if (st === "running" && !fewerThanWanted) {
    return {
      tone: "green",
      text: "",
      filterBucket: "running",
      migrating: false,
      backingUp: false,
    };
  }
  if (st !== "unknown" && (st === "degraded" || fewerThanWanted)) {
    return {
      tone: "red",
      text: "Degraded",
      filterBucket: "unknown",
      migrating: false,
      backingUp: false,
    };
  }
  if (st === "failed" || st === "error") {
    return {
      tone: "red",
      text: capitalize(st),
      filterBucket: "unknown",
      migrating: false,
      backingUp: false,
    };
  }
  return {
    tone: "red",
    text: "Unknown",
    filterBucket: "unknown",
    migrating: false,
    backingUp: false,
  };
}

export function hostStatusInfo(
  host: Host,
  unavailable: boolean,
  now: number,
): { tone: "green" | "red"; staleText: string } {
  if (!unavailable && !host.revoked && host.connection === "fresh") {
    return { tone: "green", staleText: "" };
  }
  if (unavailable) {
    return { tone: "red", staleText: "unavailable" };
  }
  if (host.revoked) {
    return { tone: "red", staleText: "revoked" };
  }
  const age = formatStaleAge(host.inventory?.observed_at, now);
  if (host.connection === "stale" && age) {
    return { tone: "red", staleText: `Stale ${age}` };
  }
  return { tone: "red", staleText: host.connection || "offline" };
}

export function tagStatusTone(tones: readonly StatusTone[]): StatusTone {
  if (tones.includes("red")) return "red";
  if (tones.includes("yellow")) return "yellow";
  return "green";
}

/** A row shows its first `max` tags as chips; the rest go behind a `+N` badge. */
export function visibleTagChips(tags: string[], max = 3): { shown: string[]; more: string[] } {
  return { shown: tags.slice(0, max), more: tags.slice(max) };
}

/** Splits a tag group's members into those a group action can act on and those it leaves out. */
export function groupActionTargets<T extends { kind: "vm" | "app" }>(
  items: T[],
  canAct: (item: T) => boolean,
): { targets: T[]; leftOut: T[] } {
  const targets: T[] = [];
  const leftOut: T[] = [];
  for (const item of items) (canAct(item) ? targets : leftOut).push(item);
  return { targets, leftOut };
}

export function vmPrimaryAddress(vm: VM, known: boolean): string {
  if (!known) return "";
  const addrs = (vm.guest?.addresses ?? []).map((a) => a.address).filter(Boolean);
  if (addrs.length === 0) return "";
  return (
    addrs.find((a) => !a.startsWith("127.") && !a.includes(":")) ??
    addrs.find((a) => a !== "::1" && !a.startsWith("127.")) ??
    addrs[0]
  );
}

export function appPrimaryAddress(app: AppStatus, hostID?: string): string {
  const hasClusterNetwork =
    (app.networks?.length ?? 0) > 0 || (app.application.settings.networks?.length ?? 0) > 0;
  if (!hasClusterNetwork && (app.published_ports?.length ?? 0) > 0) {
    const ports = (app.published_ports ?? []).filter((p) => Boolean(p.address && p.published));
    if (ports.length > 0) {
      const formatPort = (p: (typeof ports)[number]) =>
        p.address.includes(":") ? `[${p.address}]:${p.published}` : `${p.address}:${p.published}`;
      const score = (p: (typeof ports)[number]) =>
        (hostID && p.host_id === hostID ? 4 : 0) +
        (app.primary_service && p.service === app.primary_service ? 2 : 0) +
        (p.protocol === "tcp" ? 1 : 0);
      const best = [...ports].sort((a, b) => score(b) - score(a))[0];
      if (best) return formatPort(best);
    }
  }
  if (hostID) {
    const onHost = app.copies?.find(
      (c) => c.host_id === hostID && Boolean(c.network?.primary_address),
    )?.network?.primary_address;
    if (onHost) return onHost;
  }
  const first = app.copies?.[0]?.network?.primary_address;
  if (first) return first;
  const anyCopy = app.copies?.find((c) => Boolean(c.network?.primary_address))?.network
    ?.primary_address;
  if (anyCopy) return anyCopy;
  return (
    app.application.leases?.[0]?.address ||
    app.networks?.find((n) => Boolean(n.address))?.address ||
    ""
  );
}

export type AppContainerTotals = {
  cpu: number | null;
  memory: number | null;
  reservedMemory: number | null;
  netRx: number | null;
  netTx: number | null;
};

export function appContainerTotals(
  app: AppStatus,
  hostsUsage: Record<string, HostUsage>,
): AppContainerTotals {
  const stack = appStack(app.application.id);
  let cpuSum = 0;
  let cpuKnown = false;
  let memSum = 0;
  let memKnown = false;
  let rxSum = 0;
  let rxKnown = false;
  let txSum = 0;
  let txKnown = false;

  for (const h of Object.values(hostsUsage)) {
    if (!("usage" in h)) continue;
    for (const c of h.usage.containers) {
      if (c.stack !== stack) continue;
      if (c.cpu_percent != null && Number.isFinite(c.cpu_percent)) {
        cpuSum += c.cpu_percent;
        cpuKnown = true;
      }
      if (c.memory_used_bytes != null && Number.isFinite(c.memory_used_bytes)) {
        memSum += c.memory_used_bytes;
        memKnown = true;
      }
      if (c.net_rx_bytes_per_second != null && Number.isFinite(c.net_rx_bytes_per_second)) {
        rxSum += c.net_rx_bytes_per_second;
        rxKnown = true;
      }
      if (c.net_tx_bytes_per_second != null && Number.isFinite(c.net_tx_bytes_per_second)) {
        txSum += c.net_tx_bytes_per_second;
        txKnown = true;
      }
    }
  }

  let reservedMiB = 0;
  for (const res of app.application.settings.redundancy?.resources ?? []) {
    const mib = res.memory_mib || res.reserve_memory_mib || 0;
    if (mib > 0) reservedMiB += mib;
  }

  return {
    cpu: cpuKnown ? cpuSum : null,
    memory: memKnown ? memSum : null,
    reservedMemory: reservedMiB > 0 ? reservedMiB * 1024 * 1024 : null,
    netRx: rxKnown ? rxSum : null,
    netTx: txKnown ? txSum : null,
  };
}

export type HighlightPart = { text: string; match: boolean };

/** A hostname split at its first dot into the short name and the rest of the domain, so the domain
 *  can be shown quieter. IP addresses, names without a dot, and a leading or trailing dot stay whole. */
export function hostnameParts(name: string): [host: string, domain: string] {
  const dot = name.indexOf(".");
  const address = /^\d{1,3}(\.\d{1,3}){3}$/.test(name) || name.includes(":");
  return dot > 0 && dot < name.length - 1 && !address ? [name.slice(0, dot), name.slice(dot)] : [name, ""];
}

export function splitHighlight(text: string, query: string): HighlightPart[] {
  const q = query.trim();
  if (!q || !text) return [{ text, match: false }];
  const lowerText = text.toLowerCase();
  const lowerQ = q.toLowerCase();
  const parts: HighlightPart[] = [];
  let cursor = 0;
  while (cursor < text.length) {
    const idx = lowerText.indexOf(lowerQ, cursor);
    if (idx === -1) {
      parts.push({ text: text.slice(cursor), match: false });
      break;
    }
    if (idx > cursor) {
      parts.push({ text: text.slice(cursor, idx), match: false });
    }
    parts.push({ text: text.slice(idx, idx + q.length), match: true });
    cursor = idx + q.length;
  }
  return parts;
}

export type SortableGroup = {
  id: string;
  name: string;
  isUntagged?: boolean;
  workloadCount: number;
  cpuPct: number | null;
  memPct: number | null;
  memUsedBytes: number | null;
  memFreeBytes: number | null;
};

export function compareGroups(a: SortableGroup, b: SortableGroup, sortBy: SortKey): number {
  // Untagged group always sits last in tag mode.
  if (Boolean(a.isUntagged) !== Boolean(b.isUntagged)) {
    return a.isUntagged ? 1 : -1;
  }
  const byName = () => naturalCompare(a.name, b.name);
  switch (sortBy) {
    case "workloads":
      return b.workloadCount - a.workloadCount || byName();
    case "cpu": {
      const av = a.cpuPct ?? -1;
      const bv = b.cpuPct ?? -1;
      return bv - av || byName();
    }
    case "ram-pressure": {
      const av = a.memPct ?? (a.memUsedBytes !== null ? a.memUsedBytes : -1);
      const bv = b.memPct ?? (b.memUsedBytes !== null ? b.memUsedBytes : -1);
      return bv - av || byName();
    }
    case "free-ram": {
      const av = a.memFreeBytes ?? -1;
      const bv = b.memFreeBytes ?? -1;
      return bv - av || byName();
    }
    case "name":
    default:
      return byName();
  }
}

export function effectiveHideEmpty(pref: HideEmptyPref, totalHostCount: number): boolean {
  if (pref === "on") return true;
  if (pref === "off") return false;
  return totalHostCount > LARGE_CLUSTER_THRESHOLD;
}

export function isGroupOpenByDefault(groupCount: number): boolean {
  return groupCount <= LARGE_CLUSTER_THRESHOLD;
}

export function resolveGroupOpen(
  groupKey: string,
  openGroups: Record<string, boolean>,
  totalGroupCount: number,
  filteringActive: boolean,
): boolean {
  if (filteringActive) return true;
  if (Object.prototype.hasOwnProperty.call(openGroups, groupKey)) {
    return Boolean(openGroups[groupKey]);
  }
  return isGroupOpenByDefault(totalGroupCount);
}

const PREFS_KEY_PREFIX = "nex.workloads.list.prefs.v1:";

export const DEFAULT_WORKLOADS_PREFS: WorkloadsPrefs = {
  groupMode: "host",
  sortBy: "name",
  hideEmpty: "auto",
  openGroups: {},
};

const VALID_GROUP_MODES = new Set<GroupMode>(["host", "tag", "none"]);
const VALID_SORT_KEYS = new Set<SortKey>(["name", "workloads", "cpu", "ram-pressure", "free-ram"]);
const VALID_HIDE_EMPTY = new Set<HideEmptyPref>(["auto", "on", "off"]);

export function loadWorkloadsPrefs(
  account: string,
  storage: Pick<Storage, "getItem"> | null | undefined = typeof window !== "undefined"
    ? window.localStorage
    : undefined,
): WorkloadsPrefs {
  if (!storage) return { ...DEFAULT_WORKLOADS_PREFS, openGroups: {} };
  try {
    const raw = storage.getItem(`${PREFS_KEY_PREFIX}${account || "anon"}`);
    if (!raw) return { ...DEFAULT_WORKLOADS_PREFS, openGroups: {} };
    const parsed = JSON.parse(raw) as Partial<WorkloadsPrefs>;
    const openGroups: Record<string, boolean> = {};
    if (parsed.openGroups && typeof parsed.openGroups === "object") {
      for (const [k, v] of Object.entries(parsed.openGroups)) {
        if (typeof v === "boolean") openGroups[k] = v;
      }
    }
    return {
      groupMode: VALID_GROUP_MODES.has(parsed.groupMode as GroupMode)
        ? (parsed.groupMode as GroupMode)
        : "host",
      sortBy: VALID_SORT_KEYS.has(parsed.sortBy as SortKey)
        ? (parsed.sortBy as SortKey)
        : "name",
      hideEmpty: VALID_HIDE_EMPTY.has(parsed.hideEmpty as HideEmptyPref)
        ? (parsed.hideEmpty as HideEmptyPref)
        : "auto",
      openGroups,
    };
  } catch {
    return { ...DEFAULT_WORKLOADS_PREFS, openGroups: {} };
  }
}

export function saveWorkloadsPrefs(
  account: string,
  prefs: WorkloadsPrefs,
  storage: Pick<Storage, "setItem"> | null | undefined = typeof window !== "undefined"
    ? window.localStorage
    : undefined,
): void {
  if (!storage) return;
  try {
    storage.setItem(`${PREFS_KEY_PREFIX}${account || "anon"}`, JSON.stringify(prefs));
  } catch {
    // Ignore quota or private browsing storage errors.
  }
}
