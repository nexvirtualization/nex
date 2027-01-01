// SPDX-License-Identifier: AGPL-3.0-only
// Shared networks: one cluster network over a bridge that each ticked host already has.
import type { HostBridge } from "./managed";
import type { Data, Host } from "./types";

type Network = Data["networks"][number];
type VM = Data["vms"][number];

export type BridgeChoice = HostBridge & {
  hostname: string;
  ports: string[];
  management: boolean;
  // Empty when the host's report is old or no longer has the bridge.
  state: "up" | "down" | "";
  note: string;
  locked: boolean;
};

// Docker-owned container bridges are never VM networks or private-network transports. Docker names
// its own br-<12 hex digits>; an operator's br-lan is not one.
export function isDockerBridge(name?: string): boolean {
  return /^(docker0|docker_gwbridge|br-[0-9a-f]{12})$/.test((name || "").trim());
}

const natural = (a: string, b: string) => a.localeCompare(b, undefined, { numeric: true });
type ReportingHost = Pick<Host, "id" | "revoked" | "connection">;
const reporting = (host?: ReportingHost) => Boolean(host && !host.revoked && host.connection === "fresh");
const sameRow = (a: HostBridge, b: HostBridge) => a.host_id === b.host_id && a.bridge === b.bridge;
export const isTicked = (ticked: HostBridge[], row: HostBridge) => ticked.some((t) => sameRow(t, row));

// Core accepts reports up to a minute old. The master reports a pending check without a timestamp.
type Access = NonNullable<Network["member_access"]>[number];
export function sharedAccessExpiry(a: Access, now: number) {
  if (a.error === "awaiting member reconciliation") return Infinity;
  const observed = Date.parse(a.observed_at || "");
  const age = now - observed;
  return age >= 0 && age <= 60_000 ? observed + 60_000 : 0;
}

export function sharedAccess(n: Network, hostID: string, hosts: ReportingHost[]) {
  const bridge = n.bridges?.find(b => b.host_id === hostID)?.bridge;
  if (!bridge || !reporting(hosts.find(h => h.id === n.host_id)) || !reporting(hosts.find(h => h.id === hostID))) return;
  const a = n.member_access?.find(a => a.host_id === hostID);
  if (!a || a.network_id !== n.id || a.generation !== (n.generation || 1)) return;
  if (sharedAccessExpiry(a, Date.now()) && (a.error || (a.uplink_present && a.bridge === bridge))) return a;
}

export function bridgePorts(host: Host | undefined, bridge: string): string[] {
  return (host?.inventory?.nics || [])
    .filter((n) => n.master === bridge && ["physical", "bond", "vlan"].includes(n.kind || ""))
    .map((n) => n.name);
}

// A bridge Nex built for a VLAN or private network already belongs to that network.
function builtByNex(hostID: string, bridge: string, networks: Network[]): boolean {
  return networks.some(
    (n) =>
      (n.kind === "vlan" || n.kind === "private") &&
      ((n.host_id === hostID && n.source === bridge) ||
        n.member_access?.some((a) => a.host_id === hostID && a.bridge === bridge)),
  );
}

// Every bridge that can be ticked, plus ticked or saved rows a host no longer reports, so none is
// dropped out of sight. `edited` is the saved network when changing one.
export function bridgeChoices(
  hosts: Host[],
  networks: Network[],
  vms: VM[],
  ticked: HostBridge[],
  edited?: Network | null,
): BridgeChoice[] {
  const saved = edited?.bridges || [];
  const rows: HostBridge[] = hosts.flatMap((host) =>
    (host.inventory?.nics || [])
      .filter(
        (n) =>
          n.kind === "bridge" &&
          !isDockerBridge(n.name) &&
          bridgePorts(host, n.name).length > 0 &&
          !builtByNex(host.id, n.name, networks),
      )
      .map((n) => ({ host_id: host.id, bridge: n.name })),
  );
  for (const row of [...saved, ...ticked]) if (!isTicked(rows, row)) rows.push(row);

  return rows
    .map(({ host_id, bridge }) => {
      const host = hosts.find((h) => h.id === host_id);
      const fresh = reporting(host);
      const nic = host?.inventory?.nics?.find((n) => n.kind === "bridge" && n.name === bridge);
      const ports = bridgePorts(host, bridge);
      const other = networks.find(
        (n) => n.kind === "shared" && n.id !== edited?.id && n.status !== "failed" && isTicked(n.bridges || [], { host_id, bridge }),
      );
      const inUse = saved.find((row) => row.host_id === host_id)?.bridge;
      const users = inUse
        ? vms.filter((v) => v.host_id === host_id && v.spec?.nics?.some((n) => n.network_id === edited?.id)).length
        : 0;
      const inUseNote = users ? `${users} ${users === 1 ? "VM uses" : "VMs use"} ${inUse === bridge ? "it" : inUse}` : "";
      const blocked = !fresh
        ? ["Host is not reporting", inUseNote].filter(Boolean).join(" · ")
        : other
          ? `Already in ${other.name}`
          : inUseNote;
      const isSaved = isTicked(saved, { host_id, bridge });
      const changed = isSaved !== isTicked(ticked, { host_id, bridge });
      return {
        host_id,
        bridge,
        hostname: host?.hostname || host_id,
        ports,
        management: Boolean(nic?.addresses?.length),
        state: !fresh || !nic ? ("" as const) : nic.state?.toLowerCase() === "up" ? ("up" as const) : ("down" as const),
        note: fresh && !nic ? "Not found on this host" : fresh && !ports.length ? "No NIC in this bridge" : blocked,
        // A change can always be taken back, and a silent host can be left out unless VMs use it.
        locked: Boolean(blocked) && !changed && !(isSaved && !users),
      };
    })
    .sort((a, b) => natural(a.hostname, b.hostname) || natural(a.bridge, b.bridge));
}

export function bridgeMatches(choice: BridgeChoice, query: string): boolean {
  const text = `${choice.hostname} ${choice.bridge} on ${choice.ports.join(" ")}`.toLowerCase();
  return query.toLowerCase().split(/\s+/).every((word) => text.includes(word));
}

// One bridge per host, so ticking another swaps it.
export function toggleBridge(ticked: HostBridge[], { host_id, bridge }: HostBridge): HostBridge[] {
  const rest = ticked.filter((t) => t.host_id !== host_id);
  return isTicked(ticked, { host_id, bridge }) ? rest : [...rest, { host_id, bridge }];
}

export function leftOutText(hosts: Host[], ticked: HostBridge[]): string {
  const names = hosts
    .filter((h) => !ticked.some((t) => t.host_id === h.id))
    .map((h) => h.hostname)
    .sort(natural);
  if (!ticked.length || !names.length) return "";
  const list =
    names.length > 4
      ? `${names.slice(0, 3).join(", ")} and ${names.length - 3} more hosts`
      : [names.slice(0, -1).join(", "), names[names.length - 1]].filter(Boolean).join(" or ");
  return `VMs on this network can't move to ${list}.`;
}

// Sorted, so ticking the same hosts in another order still repeats the same request.
const sentRows = (rows: HostBridge[]) =>
  rows.map(({ host_id, bridge }) => ({ host_id, bridge })).sort((a, b) => (a.host_id < b.host_id ? -1 : 1));

export function sharedNetworkBody(name: string, clusterID: string, masterHostID: string, bridges: HostBridge[]) {
  return { name: name.trim(), host_id: masterHostID, cluster_id: clusterID, kind: "shared", bridges: sentRows(bridges) };
}

// Only what changed; null when nothing did.
export function sharedNetworkChanges(
  saved: { name: string; bridges: HostBridge[]; body: { cluster_id: string; expected_generation: number } },
  name: string,
  bridges: HostBridge[],
) {
  const next = sentRows(bridges);
  const renamed = name.trim() !== saved.name;
  const moved = JSON.stringify(next) !== JSON.stringify(sentRows(saved.bridges));
  return renamed || moved
    ? { ...saved.body, ...(renamed ? { name: name.trim() } : {}), ...(moved ? { bridges: next } : {}) }
    : null;
}
