// SPDX-License-Identifier: AGPL-3.0-only
// What the Hosts & cluster page counts and says about each host. A missing or old reading is null
// here: it is left out of every total and never shown as zero.
import { appsReportBlock, appState, type AppsReport, type AppStatus } from "../../../apps-model";
import { currentMembers, type ImageStatus, type MembersReport, type Rollout } from "../../../cluster-types";
import { hostHealth } from "../../../host-model";
import { statusLabel } from "../../../labels";
import type { Storage, VM } from "../../../managed";
import { storageObservationFresh } from "../../../storage-model";
import type { Host } from "../../../types";
import { vmStateLabel } from "../../../vm-state";
import { formatBytes } from "../../format";
import { statusTone, type StatusTone } from "../../StatusBadge";
import { freshCurrentUsage } from "../workloads/workloads-model";
import { activeImageOperationLabel } from "./host-updates";

export const hostReporting = (host: Host, unavailable = false) =>
  !unavailable && !host.revoked && host.connection === "fresh";

const plural = (count: number, noun: string) => `${count} ${noun}${count === 1 ? "" : "s"}`;

// Readings and totals

export type Gauge = { used: number; total: number };
export type HostReading = { cpu: Gauge | null; memory: Gauge | null; disk: Gauge | null };
export type GaugeKind = keyof HostReading;

const LEVELS: Record<GaugeKind, { warn: number; bad: number }> = {
  cpu: { warn: 75, bad: 90 },
  memory: { warn: 80, bad: 92 },
  disk: { warn: 75, bad: 90 },
};

export const gaugePercent = ({ used, total }: Gauge) =>
  Math.max(0, Math.min(100, Math.round((used / total) * 100)));

export function gaugeLevel(kind: GaugeKind, percent: number): "bad" | "warn" | undefined {
  return percent >= LEVELS[kind].bad ? "bad" : percent >= LEVELS[kind].warn ? "warn" : undefined;
}

const gauge = (used: number | undefined, total: number | undefined): Gauge | null =>
  used != null && Number.isFinite(used) && total ? { used, total } : null;

type LocalDisk = { filesystem: string; free: number; total: number; observedAt?: string };

// A cluster ZFS registration belongs to the master, but each observation belongs to its own host.
export function localDisksByHost(storage: Storage[], hosts: Host[]) {
  const reporting = new Set(hosts.filter(host => hostReporting(host)).map(host => host.id));
  const byHost = new Map<string, LocalDisk[]>();
  function add(hostID: string, filesystem: string, access: Storage["access"]) {
    if (!access?.readable || access.error || !access.total_bytes || access.available_bytes === undefined) return;
    const disks = byHost.get(hostID) ?? [];
    disks.push({ filesystem, free: access.available_bytes, total: access.total_bytes, observedAt: access.observed_at });
    byHost.set(hostID, disks);
  }
  for (const item of storage) {
    if (item.tombstone || item.status !== "succeeded" || !reporting.has(item.host_id)) continue;
    if (!["", "local", "zfs"].includes(item.kind ?? "")) continue;
    if (item.zfs_provisioned) {
      for (const access of item.zfs_host_access ?? []) add(access.host_id, access.pool_guid ?? "", access);
      continue;
    }
    const local = item.identity?.local as { filesystem_id?: string; filesystem_uuid?: string } | undefined;
    const zfs = item.identity?.zfs as { pool_guid?: string } | undefined;
    add(item.host_id, zfs?.pool_guid || local?.filesystem_id || local?.filesystem_uuid || "", item.access);
  }
  return byHost;
}

function localDiskUsage(disks: LocalDisk[] | undefined, now: number): Gauge | null {
  if (!disks) return null;
  const identified = new Map<string, LocalDisk>();
  const anonymous = new Map<string, LocalDisk>();
  const sizes = (disk: LocalDisk) => `${disk.total}:${disk.free}`;
  for (const disk of disks) {
    if (!storageObservationFresh(disk.observedAt, now)) continue;
    if (!disk.filesystem) anonymous.set(sizes(disk), disk);
    // Of the datasets in one ZFS pool, the largest comes closest to its total size.
    else if (disk.total > (identified.get(disk.filesystem)?.total ?? 0)) identified.set(disk.filesystem, disk);
  }
  // Match by size only for registrations without an identity.
  for (const disk of identified.values()) anonymous.delete(sizes(disk));
  let used = 0;
  let total = 0;
  for (const disk of [...identified.values(), ...anonymous.values()]) {
    used += Math.max(0, disk.total - disk.free);
    total += disk.total;
  }
  return gauge(used, total);
}

export function hostReading(host: Host, disks: LocalDisk[] | undefined, unavailable: boolean, now = Date.now()): HostReading {
  if (!hostReporting(host, unavailable)) return { cpu: null, memory: null, disk: null };
  const usage = freshCurrentUsage(host.inventory?.current_usage, now);
  const cores = host.inventory?.cpu_count;
  const percent = usage?.cpu_percent;
  return {
    cpu: gauge(percent == null || !cores ? undefined : (percent * cores) / 100, cores),
    memory: gauge(usage?.memory_used_bytes, host.inventory?.memory_bytes),
    disk: localDiskUsage(disks, now),
  };
}

export type Total = { value: string; label: string };

function freeTotal(readings: HostReading[], kind: GaugeKind, noun: string, format: (free: number) => string, size: (total: number) => string): Total {
  const known = readings.flatMap(reading => reading[kind] ?? []);
  if (!known.length) return { value: "Unknown", label: `${noun} free` };
  const total = known.reduce((sum, item) => sum + item.total, 0);
  const free = Math.max(0, total - known.reduce((sum, item) => sum + item.used, 0));
  const counted = known.length < readings.length ? ` on ${plural(known.length, "host")}` : "";
  return { value: format(free), label: `${kind === "cpu" ? "" : `${noun} `}free of ${size(total)}${counted}` };
}

export function clusterTotals(hosts: Host[], readings: HostReading[], workloads: Workload[], apps: "all" | "some" | "none", unavailable: boolean): Total[] {
  const online = hosts.filter(host => hostReporting(host)).length;
  const known = workloads.filter(item => item.known);
  const running = known.filter(item => item.running).length;
  const unknown = workloads.length - known.length;
  const noWorkloadReading = unavailable || (!known.length && (unknown > 0 || !online || apps === "some"));
  return [
    { value: unavailable ? "Unknown" : `${online} of ${hosts.length}`, label: "hosts online" },
    freeTotal(readings, "cpu", "cores", free => plural(Math.round(free), "core"), String),
    freeTotal(readings, "memory", "memory", formatBytes, formatBytes),
    freeTotal(readings, "disk", "local disk", formatBytes, formatBytes),
    {
      value: noWorkloadReading ? "Unknown" : known.length ? `${running} of ${known.length}` : "0",
      label: [
        apps === "none" ? "VMs running" : "apps and VMs running",
        !noWorkloadReading && unknown > 0 ? `${unknown} unknown` : "",
        apps === "some" ? "some apps not reported" : "",
      ].filter(Boolean).join(", "),
    },
  ];
}

// Apps and VMs

export type Workload = { kind: "app" | "vm"; id: string; name: string; state: string; known: boolean; running: boolean; idle: boolean };

export function vmWorkload(vm: VM, hostReports: boolean): Workload {
  const state = vmStateLabel(vm, hostReports && vm.freshness === "fresh");
  const known = state.toLowerCase() !== "unknown";
  const running = known && vm.state === "running";
  return { kind: "vm", id: vm.id, name: vm.name, state: known ? state : "State unknown", known, running, idle: !running };
}

export function appWorkload(app: AppStatus, report: AppsReport, hostsReport: boolean, unavailable: boolean): Workload {
  const { label, tone } = appState(app, !hostsReport || Boolean(appsReportBlock(report, unavailable)));
  const known = label !== "Unknown";
  const running = known && (tone === "ok" || app.running > 0);
  return {
    kind: "app",
    id: app.application.id,
    name: app.application.settings.name,
    state: known ? label : "State unknown",
    known,
    running,
    idle: !running && (!known || tone === "neutral" || tone === "bad"),
  };
}

// Host and cluster status

export type StateNote = { label: string; tone: StatusTone };

const SYNC_LABELS: Record<string, string> = {
  behind: "Sync behind",
  awaiting: "Awaiting sync",
  unverified: "Sync unverified",
  refused: "Sync refused",
};
const TONE_RANK: Record<StatusTone, number> = { ok: 0, neutral: 1, info: 2, warn: 3, bad: 4 };

/**
 * The most serious thing to say about a host in place of its role; undefined when it is healthy.
 * membership: the cluster's report, "unknown" when it could not be read, undefined while it loads.
 */
export function hostStateNote(host: Host, isMaster: boolean, membership: MembersReport | "unknown" | undefined, unavailable: boolean): StateNote | undefined {
  if (unavailable || host.revoked) return undefined;
  const notes: StateNote[] = [];
  const report = membership !== "unknown" && membership?.authoritative ? membership : undefined;
  if (membership && !report && host.connection === "fresh") notes.push({ label: "Membership unknown", tone: "neutral" });
  const member = report ? currentMembers(report).find(item => item.host_id === host.id) : undefined;
  if (member?.restricted) notes.push({ label: "Restricted", tone: "bad" });
  if (host.connection === "fresh") {
    const { status } = hostHealth(host);
    if (status !== "healthy") notes.push({ label: statusLabel(status), tone: statusTone(status) });
  }
  if (member?.maintenance) notes.push({ label: "Maintenance", tone: "warn" });
  if (report && !isMaster) {
    const state = member?.replica?.state || member?.status || "unknown";
    const silent = host.connection !== "fresh" && state === "unknown";
    if (!silent && state !== "current" && state !== "ready") {
      notes.push({ label: SYNC_LABELS[state] ?? statusLabel(state), tone: state === "refused" ? "bad" : statusTone(state) });
    }
  }
  return notes.sort((a, b) => TONE_RANK[b.tone] - TONE_RANK[a.tone])[0];
}

export type UpdateState = { label: string; tone: StatusTone; waiting: boolean };

/** A host's Nex Core update in a few words. waiting: there is something for the operator to do. */
export function hostUpdateState(image: ImageStatus | undefined, reporting: boolean): UpdateState {
  if (!reporting || !image?.booted) return { label: "Unknown", tone: "neutral", waiting: false };
  const operation = activeImageOperationLabel(image);
  if (operation) return { label: operation, tone: "info", waiting: false };
  if (image.phase === "booted") return { label: "Checking health", tone: "info", waiting: false };
  // Core clears a failure when the next try starts, so until then it says more than what is ready to install.
  if (image.failure) return { label: "Update failed", tone: "bad", waiting: true };
  if (image.phase === "armed") return { label: "Reboot pending", tone: "warn", waiting: true };
  if (image.staged) return { label: "Staged", tone: "warn", waiting: true };
  if (image.available && image.available.sequence > image.booted.sequence) return { label: "Update available", tone: "warn", waiting: true };
  // The same channel check covers both images. Core clears its timestamp on failure or a source change.
  if (!image.controller?.checked_at && !image.available) return { label: "Unknown", tone: "neutral", waiting: false };
  return { label: "Up to date", tone: "ok", waiting: false };
}

/** The line under the cluster name, worst first; empty when all is well. */
export function clusterStatus({ hosts, masterIDs, masterSilent, rollout, maintenance, unavailable }: {
  hosts: Host[];
  masterIDs: ReadonlySet<string>;
  masterSilent: boolean;
  rollout?: Rollout;
  maintenance: Host[];
  unavailable: boolean;
}): StateNote[] {
  if (unavailable) return [{ label: "Host states are unknown right now", tone: "bad" }];
  const named = (host: Host) => host.hostname || host.id;
  const notes: StateNote[] = [];
  const silent = hosts.filter(host => !host.revoked && host.connection !== "fresh");
  const masters = silent.filter(host => masterIDs.has(host.id)).length;
  const master = `${masterIDs.size > 1 ? "a" : "the"} cluster master`;
  if (silent.length === 1) {
    notes.push({ label: `${named(silent[0])}${masters ? `, ${master},` : ""} is not reporting`, tone: "bad" });
  } else if (silent.length) {
    const including = masters ? `, including ${masters > 1 ? `${masters} cluster masters` : master}` : "";
    notes.push({ label: `${silent.length} hosts are not reporting${including}`, tone: "bad" });
  }
  if (masterSilent && !masters) notes.push({ label: "The cluster master is not reporting", tone: "bad" });
  if (rollout?.state === "running" || rollout?.state === "paused") {
    const done = rollout.hosts.filter(host => host.stage === "done").length;
    notes.push({
      label: `Rolling update ${rollout.state}, ${done} of ${plural(rollout.hosts.length, "host")} done`,
      tone: rollout.state === "paused" ? "warn" : "info",
    });
  }
  if (maintenance.length) {
    notes.push({
      label: maintenance.length === 1 ? `${named(maintenance[0])} is in maintenance` : `${maintenance.length} hosts are in maintenance`,
      tone: "warn",
    });
  }
  return notes;
}
