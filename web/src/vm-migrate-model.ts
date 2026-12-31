// SPDX-License-Identifier: AGPL-3.0-only
// Pure VM migration and cross-site move types, blockers, target selection, and plan helpers.
import { allows, clusterPlace, type Access } from "./access";
import type { ClusterVMMoveCopy, PendingMigration, VM } from "./managed";
import type { Data, Host } from "./types";
import { hostBoundNote } from "./vm-devices-model";
import { stateText } from "./vm-state";

const formatSize = (value: number) => {
  const [unit, name]: [number, string] =
    value > 0 && value < 1024 ** 2 ? [1024, "KiB"]
      : value > 0 && value < 1024 ** 3 ? [1024 ** 2, "MiB"]
        : value >= 1024 ** 4 ? [1024 ** 4, "TiB"]
          : [1024 ** 3, "GiB"];
  return `${(value / unit).toLocaleString(undefined, { maximumFractionDigits: 1 })} ${name}`;
};

const fresh = (host?: Host) => Boolean(host && !host.revoked && host.connection === "fresh");
const hostName = (data: Data, id: string) => data.hosts.find(h => h.id === id)?.hostname || id;
const masterOf = (data: Data, clusterID: string) => data.hosts.find(h => h.id === data.clusters.find(c => c.id === clusterID)?.master_host_id);
const clusterLabel = (data: Data, clusterID: string) => {
  const cluster = data.clusters.find(c => c.id === clusterID);
  const site = data.sites.find(s => s.id === cluster?.site_id);
  return [site?.name, cluster?.name || clusterID].filter(Boolean).join(" / ");
};

// Cross-site move
export type CrossSiteChoice = { id: string; name: string; kind?: string; free_bytes?: number };
export type CrossSiteSource = {
  cluster_id: string;
  hostname?: string;
  running?: boolean;
  total_bytes: number;
  bytes_per_second?: number;
  blockers?: string[] | null;
  nics?: { network_id: string; network_name?: string }[] | null;
  backup_policies?: { id: string; name: string; only_vm?: boolean }[] | null;
};
export type CrossSiteDestination = {
  cluster_id: string;
  host_id: string;
  hostname?: string;
  total_bytes: number;
  bytes_per_second?: number;
  blockers?: string[] | null;
  notices?: string[] | null;
  disks?: { name: string; source_storage_id: string; storage_id?: string; bytes: number; candidates?: CrossSiteChoice[] | null }[] | null;
  nics?: { index: number; source_network_id: string; network_id?: string; mac: string; mac_kept: boolean; mac_collision?: string; candidates?: CrossSiteChoice[] | null }[] | null;
  storage_map?: Record<string, string> | null;
  network_map?: Record<string, string> | null;
};
export type CrossSitePreflight = { source: CrossSiteSource; destination: CrossSiteDestination };
export type CrossSiteGroup = { cluster_id: string; label: string; hosts: { host: Host; reason: string }[] };
export type CrossSiteLine = { key: string; text: string; source: string; chosen: string; candidates: CrossSiteChoice[] };
export type CrossSitePlan = {
  bytes: number;
  rate: number;
  blockers: string[];
  notices: string[];
  backup: string;
  disks: CrossSiteLine[];
  nics: CrossSiteLine[];
  storageMap: Record<string, string>;
  networkMap: Record<string, string>;
};

function crossSiteReason(vm: VM, data: Data, host: Host): string {
  if (!fresh(host)) return "not reporting";
  const own = masterOf(data, vm.cluster_id);
  if (!fresh(own)) return "this VM's cluster master is not reporting";
  const master = masterOf(data, host.cluster_id);
  if (!fresh(master)) return "its cluster master is not reporting";
  return "";
}

export function crossSiteGroups(vm: VM, data: Data, own: Host[], access?: Access): CrossSiteGroup[] {
  const ownIDs = own.map(h => h.id);
  const sameCluster = vm.pending_migration
    ? own.map(host => ({ host, reason: "" }))
    : data.hosts.filter(h => h.cluster_id === vm.cluster_id && !h.revoked && h.id !== vm.host_id).map(host => ({ host, reason: ownIDs.includes(host.id) ? "" : "not reporting" }));
  const groups: CrossSiteGroup[] = sameCluster.length ? [{ cluster_id: vm.cluster_id, label: clusterLabel(data, vm.cluster_id), hosts: sameCluster }] : [];
  if (vm.pending_migration || vm.protected) return groups;
  for (const cluster of data.clusters) {
    if (cluster.id === vm.cluster_id) continue;
    const refused = access && !allows(access, "vm.migrate", clusterPlace(data, cluster.id));
    const hosts = data.hosts.filter(h => h.cluster_id === cluster.id && !h.revoked).map(host => ({ host, reason: refused ? "you may not move VMs there" : crossSiteReason(vm, data, host) }));
    if (hosts.length) groups.push({ cluster_id: cluster.id, label: clusterLabel(data, cluster.id), hosts });
  }
  return groups;
}

const choiceName = (list: CrossSiteChoice[] | null | undefined, id?: string) => list?.find(c => c.id === id)?.name || id || "";
const defaultNotice = "The guest keeps its own network settings. If the new site uses other addresses, update the guest's IP address and DNS records after the move.";

export function crossSitePlan(data: Data, answer: CrossSitePreflight): CrossSitePlan {
  const { source, destination } = answer;
  const choices = (list?: CrossSiteChoice[] | null) => (list || []).length > 1 ? list! : [];
  const policies = (source.backup_policies || []).map(p => p.name);
  return {
    bytes: source.total_bytes || destination.total_bytes || 0,
    rate: source.bytes_per_second || destination.bytes_per_second || 0,
    blockers: [...(source.blockers || []), ...(destination.blockers || [])],
    notices: (destination.notices || []).length ? destination.notices! : [defaultNotice],
    backup: policies.length ? `Leaves backup ${policies.length === 1 ? "policy" : "policies"} ${policies.join(", ")}. Existing backups stay in ${clusterLabel(data, source.cluster_id)}.` : "",
    disks: (destination.disks || []).map((d, i) => ({ key: d.source_storage_id, text: `Disk ${i + 1} → ${choiceName(d.candidates, d.storage_id)}`, source: d.source_storage_id, chosen: d.storage_id || "", candidates: choices(d.candidates) })),
    nics: (destination.nics || []).map(n => {
      const from = source.nics?.[n.index]?.network_name || data.networks.find(x => x.id === n.source_network_id)?.name || n.source_network_id;
      const mac = n.mac_kept ? "MAC address kept" : `MAC address changes${n.mac ? ` to ${n.mac}` : ""}${n.mac_collision ? `; ${n.mac_collision} already uses it` : ""}`;
      return { key: `${n.index}`, text: `${from} → ${choiceName(n.candidates, n.network_id)} (${mac})`, source: n.source_network_id, chosen: n.network_id || "", candidates: choices(n.candidates) };
    }),
    storageMap: destination.storage_map || {},
    networkMap: destination.network_map || {},
  };
}

export function crossSiteDowntime(bytes: number, rate: number): string {
  if (!bytes || !rate) return "Estimated downtime depends on the link speed.";
  const minutes = Math.max(1, Math.ceil(bytes / rate / 60));
  return `Estimated downtime about ${minutes} ${minutes === 1 ? "minute" : "minutes"}.`;
}

// Same-cluster migration
export const noTargetBlocker = "This cluster has no other host that is online and reporting to take the VM.";
const powerOffConfirmationStages = ["prepare", "target-defined", "target-prepared", "migrating"];

export function isPendingMoveActive(move?: PendingMigration | null): boolean {
  return Boolean(move && move.stage !== "abort-target");
}

export function pendingMigrationBlocksPower(move?: PendingMigration | null): boolean {
  if (!move) return false;
  if (move.stage === "abort-target") return Boolean(move.copies?.length && !move.source_undone);
  return true;
}

function silentMoveHosts(vm: VM, data: Data): string[] {
  const move = vm.pending_migration;
  const master = data.clusters.find(p => p.id === vm.cluster_id)?.master_host_id;
  if (!move) return [];
  if (move.stage === "abort-target") {
    if (move.source_undone) return [];
    return [move.source_host_id].filter(id => Boolean(id) && id !== master && !fresh(data.hosts.find(h => h.id === id)));
  }
  if (!powerOffConfirmationStages.includes(move.stage)) return [];
  return [move.source_host_id, move.target_host_id].filter(id => Boolean(id) && id !== master && !fresh(data.hosts.find(h => h.id === id)));
}

export function migrationPowerOffHosts(vm: VM, data: Data): string[] {
  if (vm.pending_migration) return vm.pending_migration.retargetable ? [] : silentMoveHosts(vm, data);
  return fresh(data.hosts.find(h => h.id === vm.host_id)) ? [] : [vm.host_id];
}

export const moveLabel = (vm: VM, data: Data) =>
  vm.pending_migration?.retargetable ? "Choose another target"
    : silentMoveHosts(vm, data).length ? "Confirm powered off"
      : fresh(data.hosts.find(h => h.id === vm.host_id)) ? "Migrate"
        : "Move to host";

export function migrationTargets(vm: VM, data: Data): Host[] {
  const move = vm.pending_migration;
  if (move && !move.retargetable) return data.hosts.filter(h => h.id === move.target_host_id);
  return data.hosts.filter(h => h.cluster_id === vm.cluster_id && h.id !== vm.host_id && h.id !== move?.source_host_id && h.id !== move?.target_host_id && fresh(h));
}

export function migrateBlocker(vm: VM, data: Data, unavailable = false): string {
  const cluster = data.clusters.find(p => p.id === vm.cluster_id);
  const master = data.hosts.find(h => h.id === cluster?.master_host_id);
  const host = data.hosts.find(h => h.id === vm.host_id);
  const move = vm.pending_migration;
  if (unavailable) return "Controller inventory could not be loaded, so the VM's current state is unknown. Retry loading it first.";
  if (vm.protected) return "The Controller appliance is managed from its host's local page.";
  if (["queued", "dispatched", "running", "needs_attention"].includes(vm.migration?.status || "") && (!move || vm.migration?.id !== move.operation_id)) return "A move is already requested. Wait for it to finish in Tasks.";
  if (move?.stage === "abort-target" && !silentMoveHosts(vm, data).length) {
    return move.source_undone
      ? "The move failed. Nex Core is waiting for the target host to come back online to undo it."
      : "The move failed. Wait for the hosts to finish undoing it.";
  }
  if (move?.snapshot_settlement === "needed" && !move.retargetable) return "The move waits for you to settle the interrupted snapshot delete.";
  if (move?.snapshot_settlement && !move.retargetable) return `Already moving to ${hostName(data, move.target_host_id)}. The interrupted snapshot delete is settled.`;
  if (move?.stage === "copy-disks" && !move.retargetable) return "The move is copying disks. Both hosts must be online to finish or undo the copy.";
  if (move && !move.retargetable && !silentMoveHosts(vm, data).length) return `Already moving to ${hostName(data, move.target_host_id)}.`;
  if (vm.spec?.devices?.length || vm.spec?.usb_devices?.length) return hostBoundNote;
  if (!fresh(master)) return `Moving a VM needs the cluster master${master ? `, ${master.hostname || master.id},` : ""} to be online and reporting.`;
  if (!move && fresh(host) && vm.freshness === "fresh" && vm.state !== "running" && vm.state !== "shut off") return `The VM is ${stateText(vm.state)}; it can move only while running or shut off.`;
  if (move && !move.retargetable) {
    if (!move.target_host_id) return noTargetBlocker;
  } else if (!migrationTargets(vm, data).length) {
    return noTargetBlocker;
  }
  return "";
}

export function moveBlocker(vm: VM, data: Data, unavailable = false, access?: Access): string {
  const blocker = migrateBlocker(vm, data, unavailable);
  return blocker === noTargetBlocker && crossSiteGroups(vm, data, migrationTargets(vm, data), access).some(g => g.cluster_id !== vm.cluster_id && g.hosts.some(h => !h.reason)) ? "" : blocker;
}

export function migrateRequest(vm: VM, data: Data, target: string, confirmedHosts: string[], storageMap?: Record<string, string>) {
  const move = vm.pending_migration;
  const validTarget = move && !move.retargetable
    ? Boolean(move.target_host_id) && target === move.target_host_id
    : migrationTargets(vm, data).some(host => host.id === target);
  if (migrateBlocker(vm, data) || !validTarget) return null;
  const chosen = storageMap ? { storage_map: storageMap } : {};
  const hostIDs = migrationPowerOffHosts(vm, data);
  if (!hostIDs.length) return { target_host_id: target, ...chosen };
  const selected = hostIDs.filter(id => confirmedHosts.includes(id));
  if (!selected.length) return null;
  if (move) {
    return { target_host_id: target, confirm_powered_off: { operation_id: move.operation_id, host_ids: selected } };
  }
  return { target_host_id: target, source_powered_off: true, ...chosen };
}

export function copySentence(copy: ClusterVMMoveCopy, host: string): string {
  const bytes = copy.bytes ? ` (${formatSize(copy.bytes)})` : "";
  return `Disks on ${copy.source_storage_name || copy.source_storage_id} will be copied to ${copy.target.name || copy.target.id} on ${host}${bytes}.`;
}

export const copyChoices = (copy: ClusterVMMoveCopy) => (copy.choices?.length ?? 0) > 1 ? copy.choices! : [];
export const chosenCopy = (copy: ClusterVMMoveCopy, choice: Record<string, string>): ClusterVMMoveCopy => ({
  ...copy,
  target: copyChoices(copy).find(s => s.id === choice[copy.source_storage_id]) ?? copy.target,
});
export function storageChoice(copies: ClusterVMMoveCopy[] | null | undefined, choice: Record<string, string>): Record<string, string> | undefined {
  const map: Record<string, string> = {};
  for (const copy of copies || []) {
    const picked = chosenCopy(copy, choice).target.id;
    if (picked !== copy.target.id) map[copy.source_storage_id] = picked;
  }
  return Object.keys(map).length ? map : undefined;
}
