// SPDX-License-Identifier: AGPL-3.0-only
// Pure Overview calculations shared with the shell (attention list, storage samples) without
// pulling the Overview screen module into the initial bundle.
import type { Data, Host, StatsHistory } from "./types";
import type { VM, ZFSPoolStatus } from "./managed";
import { hostHealth } from "./host-model";
import { storageAccess, storagePoolProblems } from "./storage-model";
import { badgeTone, checkLabel, relativeTime, statusLabel, taskLabel, type Tone } from "./labels";
import { attentionOperations } from "./dock";

export type Attention = { tone: Tone; title: string; detail: string; href: string };

type Point = number | null;
type Usage = { times: number[]; cpu: Point[]; memory: Point[]; io: Point[]; memoryUsed?: number; memoryTotal?: number; hostCPU: Record<string, number> };

const last = (values: Point[]) => [...values].reverse().find(v => v != null) ?? null;

// Cluster lines are the hosts' own series added up step by step: CPU weighted by each host's CPU
// count, memory as used over total, storage I/O as the summed disk throughput of every host.
export function clusterUsage(histories: StatsHistory[], hosts: Host[], seconds: number): Usage {
  const cpu = new Map<number, [number, number]>(), used = new Map<number, number>(), total = new Map<number, number>(), io = new Map<number, number>();
  const add = (map: Map<number, number>, t: number, v: number) => map.set(t, (map.get(t) || 0) + v);
  const hostCPU: Record<string, number> = {};
  let memoryUsed: number | undefined, memoryTotal: number | undefined;
  for (const h of histories) {
    const step = h.step_seconds, start = Math.round(Date.parse(h.start) / 1000 / step);
    const host = hosts.find(x => x.id === h.id);
    const cores = host?.inventory?.cpu_count || 1, fresh = host?.connection === "fresh";
    const series = (key: string) => h.series.find(s => s.key === key)?.values || [];
    const lastUsed = last(series("memory.used")), lastTotal = last(series("memory.total"));
    // A host that is not reporting has no current memory figure, only an old one.
    if (lastUsed != null && lastTotal != null && fresh) { memoryUsed = (memoryUsed || 0) + lastUsed; memoryTotal = (memoryTotal || 0) + lastTotal; }
    const hostLast = last(series("cpu.total"));
    if (hostLast != null) hostCPU[h.id] = hostLast;
    series("cpu.total").forEach((v, i) => { if (v != null) { const [sum, weight] = cpu.get(start + i) || [0, 0]; cpu.set(start + i, [sum + v * cores, weight + cores]); } });
    const t = series("memory.total");
    series("memory.used").forEach((v, i) => { if (v != null && t[i]) { add(used, start + i, v); add(total, start + i, t[i]!); } });
    for (const s of h.series) if (s.group === "disk" && s.unit === "bytes_per_second") s.values.forEach((v, i) => { if (v != null) add(io, start + i, v); });
  }
  const step = histories[0]?.step_seconds || 60;
  const end = Math.max(0, ...histories.map(h => Math.round(Date.parse(h.start) / 1000 / h.step_seconds) + Math.max(0, ...h.series.map(s => s.values.length)) - 1));
  const points = Math.round(seconds / step);
  const slots = end ? Array.from({ length: points }, (_, i) => end - points + 1 + i) : [];
  return {
    times: slots.map(s => s * step * 1000),
    cpu: slots.map(s => { const c = cpu.get(s); return c ? c[0] / c[1] : null; }),
    memory: slots.map(s => total.get(s) ? 100 * used.get(s)! / total.get(s)! : null),
    io: slots.map(s => io.get(s) ?? null),
    memoryUsed, memoryTotal, hostCPU,
  };
}

export function attentionTasks(data: Data, hosts: Host[], dismissedTasks: ReadonlySet<string> = new Set()) {
  const hostIDs = new Set(hosts.map(h => h.id));
  return attentionOperations(data.operations.filter(o => hostIDs.has(o.host_id)), dismissedTasks, Date.now());
}

export function scopedAttention(data: Data, cluster: string, dismissed: ReadonlySet<string>, cleared: readonly string[]) {
  const visible = (owner: string) => (!cluster || owner === cluster) && !cleared.includes(owner);
  if (cleared.includes("*")) return [];
  return attentionItems(data, data.hosts.filter(h => visible(h.cluster_id)), data.vms.filter(v => visible(v.cluster_id)),
    data.storage.filter(s => !s.tombstone && visible(s.cluster_id)), dismissed);
}

const poolDamaged = (pool: ZFSPoolStatus) => Boolean(pool.data_errors && pool.data_errors !== "0" && pool.data_errors !== "-");

function poolProblem(pool: ZFSPoolStatus, host: string): string {
  if (poolDamaged(pool)) return `${host} has damaged data that ZFS could not repair. Restore the affected VMs from a backup.`;
  return pool.state === "ONLINE"
    ? `A disk on ${host} reported errors. Open this storage to see which one.`
    : `The ZFS pool on ${host} is ${pool.state.toLowerCase()}. Open this storage to see which disk failed.`;
}

// Current conditions for Overview, Events and the dock, based on the latest inventory.
export function attentionItems(data: Data, hosts: Host[], vms: VM[], storage: Data["storage"], dismissedTasks?: ReadonlySet<string>): Attention[] {
  const hostName = (id: string) => data.hosts.find(h => h.id === id)?.hostname || id;
  const hostFresh = (id: string) => hosts.some(h => h.id === id && h.connection === "fresh");
  const known = (vm: VM) => vm.freshness === "fresh" && hostFresh(vm.host_id);
  const attention: Attention[] = [];
  for (const h of hosts) {
    const health = hostHealth(h);
    if (health.status === "healthy") continue;
    const onHost = vms.filter(v => v.host_id === h.id).length;
    const hostTitle =
      health.status === "stale"
        ? `${h.hostname} has stale checks`
        : health.status === "unknown"
          ? `${h.hostname} health unknown`
          : `${h.hostname} ${statusLabel(health.status).toLowerCase()}`;
    attention.push(h.connection === "fresh"
      ? { tone: badgeTone(health.status), title: hostTitle, detail: health.issues.map(i => `${checkLabel(i.name)}: ${i.reason}`).join(" · "), href: `#/hosts/${h.id}` }
      : { tone: h.revoked ? "bad" : "warn", title: `${h.hostname} not reporting`, detail: `${onHost} ${onHost === 1 ? "VM" : "VMs"} shown as Unknown${h.last_seen ? ` · last seen ${relativeTime(h.last_seen)}` : ""}`, href: `#/hosts/${h.id}` });
  }
  for (const o of attentionTasks(data, hosts, dismissedTasks).slice(0, 5))
    attention.push({ tone: o.status === "failed" ? "bad" : "warn", title: `${taskLabel(o, data.vms)} on ${hostName(o.host_id)} ${o.status === "failed" ? "failed" : "needs attention"}`, detail: `${relativeTime(o.updated_at)} · ${o.error || "No reason reported."}`, href: `#/tasks/${o.id}` });
  for (const s of storage) {
    const state = s.status === "succeeded" ? storageAccess(s) : s.status;
    if (badgeTone(state) === "ok" && !s.access?.error) continue;
    const problems = storagePoolProblems(s);
    const pools = problems.map(({ host_id, pool }) => poolProblem(pool, hostName(host_id))).join(" ");
    attention.push({ tone: badgeTone(state) === "bad" || problems.some(({ pool }) => poolDamaged(pool)) ? "bad" : "warn", title: `Storage ${s.name} ${statusLabel(state).toLowerCase()}`, detail: s.access?.error || s.error || pools || `Reported by ${hostName(s.host_id)}.`, href: s.id ? `#/storage/${s.id}` : "#/storage" });
  }
  for (const v of vms) if (known(v) && v.state === "running" && (v.usage?.cpu_percent ?? 0) > 80)
    attention.push({ tone: "warn", title: `${v.name} at ${Math.round(v.usage!.cpu_percent!)}% CPU`, detail: `On ${hostName(v.host_id)}${v.usage?.observed_at ? ` · reported ${relativeTime(v.usage.observed_at)}` : ""}`, href: `#/vms/${v.id}` });

  return attention;
}
