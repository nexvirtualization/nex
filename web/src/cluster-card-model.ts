// SPDX-License-Identifier: AGPL-3.0-only
// What the cluster card says, worked out from what the hosts report.
import type { AppsReport } from "./apps-model";
import { crestText, type CrestHost } from "./cluster-crest";
import { formatBytes, formatUptime } from "./controller-ui/format";
import { guestLogoID, guestLogoSrc } from "./guest-os";
import { clusterState, hostUptimeSeconds } from "./host-model";
import { releaseVersion } from "./labels";
import type { Storage, VM } from "./managed";
import { vmStates } from "./shell-types";
import { storageCapacity } from "./storage-model";
import type { Cluster, Host } from "./types";

export type Guest = { name: string; logo?: string; count: number };
export type ClusterCardFacts = {
  id: string;
  name: string;
  // The host an unrenamed cluster is named after.
  namedAfter?: string;
  healthy: boolean;
  state: string;
  hosts: (CrestHost & { name: string })[];
  guests: Guest[];
  cpus: string[];
  threads: number;
  memory: number;
  storage: number;
  running: number;
  unknown: number;
  apps?: number;
  uptime?: { seconds: number; host: string };
  versions: string[];
};

/** "Intel(R) Core(TM) i5-12500T CPU @ 2.50GHz" as people say it: "Intel Core i5-12500T". */
export function cpuName(model: string): string {
  return model
    .replace(/\((R|TM)\)/gi, "")
    .replace(/^\d+th Gen /, "")
    .replace(/ @ .*$/, "")
    .replace(/ (with|w\/) Radeon.*$/i, "")
    .replace(/ CPU(?! version)\b/, "")
    .replace(/ (\d+|Dual|Quad|Six|Eight|Twelve|Sixteen)-Cores?\b.*$/, "")
    .replace(/ Processor$/, "")
    .replace(/\s+/g, " ")
    .trim();
}

/** "Debian GNU/Linux 12 (bookworm)" without its version: "Debian". */
export function guestName(vm: VM): string {
  const reported = vm.guest?.os || vm.detected_os?.os;
  if (!reported) return { linux: "Linux", windows: "Windows" }[vm.spec?.guest_os ?? ""] ?? "Other";
  return reported.replace(/^Microsoft /, "").replace(/ (GNU\/Linux|v?\d|\().*$/, "").trim();
}

function tally<T extends { count: number }>(entries: Map<string, T>, key: string, first: T) {
  const entry = entries.get(key);
  if (entry) entry.count++;
  else entries.set(key, first);
}
const commonestFirst = <T extends { count: number }>(entries: Map<string, T>) => [...entries.values()].sort((a, b) => b.count - a.count);

export function clusterCardFacts(
  cluster: Cluster,
  data: { hosts: Host[]; vms: VM[]; storage: Storage[] },
  unavailable: boolean,
  report?: AppsReport,
): ClusterCardFacts {
  // Core reports applications as unknown until it has looked at them, for example just after it starts.
  const appsKnown = report && !report.stale && !report.unobserved && !unavailable && report.applications.every((app) => app.state !== "unknown");
  // Seats follow the host ID, so a crest changes only when a host joins, leaves or becomes master.
  const hosts = data.hosts.filter((h) => h.cluster_id === cluster.id)
    .sort((a, b) => Number(b.id === cluster.master_host_id) - Number(a.id === cluster.master_host_id) || (a.id < b.id ? -1 : 1));
  const vms = data.vms.filter((v) => v.cluster_id === cluster.id);
  const { running, unknown } = vmStates(vms, hosts, unavailable);
  const reporting = unavailable ? [] : hosts.filter((h) => h.connection === "fresh" && !h.revoked);
  const shortName = (host: Host) => host.hostname.split(".")[0] || "Unnamed host";
  // Core names a new cluster "<hostname> cluster".
  const defaultName = cluster.name.replace(/ cluster$/, "").split(".")[0].toLowerCase();
  const state = clusterState(hosts, unavailable);

  const guests = new Map<string, Guest>();
  for (const vm of vms) {
    const name = guestName(vm);
    tally(guests, name, { name, logo: guestLogoSrc(guestLogoID(vm)), count: 1 });
  }
  const cpus = new Map<string, { name: string; count: number }>();
  for (const { inventory } of hosts) {
    const name = cpuName(inventory?.cpu_model ?? "");
    if (name) tally(cpus, name, { name, count: 1 });
  }
  const uptimes = reporting.flatMap((host) => {
    const seconds = hostUptimeSeconds(host);
    return seconds === undefined ? [] : [{ seconds, host: shortName(host) }];
  });
  return {
    id: cluster.id,
    name: cluster.name,
    namedAfter: hosts.map(shortName).find((name) => name.toLowerCase() === defaultName),
    healthy: state.dot === "ok",
    state: state.label,
    hosts: hosts.map((h) => ({ id: h.id, name: shortName(h), fresh: reporting.includes(h), running: running.filter((v) => v.host_id === h.id).length })),
    guests: commonestFirst(guests).sort((a, b) => Number(a.name === "Other") - Number(b.name === "Other")),
    cpus: commonestFirst(cpus).map(({ name, count }) => (count > 1 ? `${name} (${count} hosts)` : name)),
    threads: hosts.reduce((sum, h) => sum + (h.inventory?.cpu_count ?? 0), 0),
    memory: hosts.reduce((sum, h) => sum + (h.inventory?.memory_bytes ?? 0), 0),
    storage: unavailable ? 0 : data.storage.filter((s) => s.cluster_id === cluster.id && !s.tombstone).reduce((sum, s) => sum + storageCapacity(s, hosts), 0),
    running: running.length,
    unknown,
    apps: appsKnown ? report.applications.filter((app) => app.state === "running").length : undefined,
    uptime: uptimes.sort((a, b) => b.seconds - a.seconds)[0],
    versions: [...new Set(hosts.map((h) => releaseVersion(h.inventory?.agent_version ?? "")).filter(Boolean))],
  };
}

const plural = (count: number, noun: string) => `${count} ${noun}${count === 1 ? "" : "s"}`;
const listed = (values: string[], limit: number) =>
  [...values.slice(0, limit), ...(values.length > limit ? [`+${values.length - limit} more`] : [])].join(", ") || "Unknown";

/** The name on a shared card, which must not give away a host name or domain that was not asked for. */
export const shareTitle = ({ name, namedAfter }: ClusterCardFacts, names: boolean) =>
  !namedAfter ? name : names ? `${namedAfter} cluster` : "Nex cluster";

export type Spec = [label: string, value: string];

/** The card's lines. Host names are left out unless asked for: a shared card may be public. */
export function cardSpecs(facts: ClusterCardFacts, names: boolean): Spec[] {
  const { uptime } = facts;
  const running = [
    plural(facts.running, "VM"),
    ...(facts.apps ? [plural(facts.apps, "app")] : []),
    ...(facts.unknown ? [`${plural(facts.unknown, "VM")} unknown`] : []),
  ];
  return [
    ["Hosts", names ? listed(facts.hosts.map((h) => h.name), 4) : String(facts.hosts.length)],
    ["CPUs", listed(facts.cpus, 2)],
    ["Compute", `${facts.threads ? plural(facts.threads, "thread") : "Unknown"}, ${facts.memory ? `${formatBytes(facts.memory)} memory` : "unknown memory"}`],
    ["Storage", facts.storage ? formatBytes(facts.storage) : "Unknown"],
    ["Running", running.join(", ")],
    ["Uptime", uptime ? `${formatUptime(uptime.seconds)}${names ? ` (${uptime.host})` : ""}` : "Unknown"],
    ["Nex Core", listed(facts.versions, 2)],
  ];
}

export const guestSpec = (facts: ClusterCardFacts): Spec[] =>
  facts.guests.length ? [["Guests", listed(facts.guests.map((g) => `${g.count} ${g.name}`), 3)]] : [];

/** Splits a value at its commas, so no line is longer than the limit unless one item is. */
export function wrap(value: string, limit: number): string[] {
  const lines: string[] = [];
  for (const part of value.split(", ")) {
    const last = lines.length - 1;
    if (last >= 0 && lines[last].length + part.length + 2 <= limit) lines[last] += `, ${part}`;
    else {
      if (last >= 0) lines[last] += ",";
      lines.push(part);
    }
  }
  return lines;
}

export function cardText(facts: ClusterCardFacts, names: boolean): string {
  const crest = crestText(facts.id, facts.hosts);
  const title = shareTitle(facts, names);
  const info = [title, "-".repeat(title.length),
    ...[...cardSpecs(facts, names), ...guestSpec(facts)].map(([label, value]) => `${label.padEnd(9)} ${value}`)];
  const width = Math.max(...crest.map((line) => line.length));
  return Array.from({ length: Math.max(info.length, crest.length) }, (_, i) =>
    `${(crest[i] ?? "").padEnd(width)}   ${info[i] ?? ""}`.trimEnd()).join("\n");
}
