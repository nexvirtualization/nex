// SPDX-License-Identifier: AGPL-3.0-only
// Pure storage access, provisioning, and lifecycle helpers shared across Nex Controller views.
import type { ISCSIPathStatus, Storage, ZFSPoolStatus } from "./managed";
import type { Host } from "./types";
import { badgeTone } from "./labels";
import { formatBytes } from "./controller-ui/format";

const BAR_CRIT = 95;

export type StorageHost = Pick<Host, "id" | "cluster_id" | "hostname" | "connection" | "revoked" | "capabilities">;

export type HostIndex<H extends StorageHost = Host> = {
  byId: ReadonlyMap<string, H>;
  byCluster: ReadonlyMap<string, readonly H[]>;
};

export type HostAccessTone = "ok" | "warn" | "bad" | "unknown" | "neutral";

export type HostAccessRow<H extends StorageHost = Host> = {
  host: H;
  tone: HostAccessTone;
  label: string;
  detail: string;
  paths?: { tone: HostAccessTone; text: string };
};

export function indexHosts<H extends StorageHost>(hosts: readonly H[]): HostIndex<H> {
  const byId = new Map<string, H>();
  const byCluster = new Map<string, H[]>();
  for (const host of hosts) {
    byId.set(host.id, host);
    if (!host.revoked) {
      const list = byCluster.get(host.cluster_id);
      if (list) list.push(host);
      else byCluster.set(host.cluster_id, [host]);
    }
  }
  return { byId, byCluster };
}

function lookupHost<H extends StorageHost>(
  hosts: readonly H[] | ReadonlyMap<string, H>,
  id: string,
): H | undefined {
  return Array.isArray(hosts)
    ? hosts.find((item) => item.id === id)
    : (hosts as ReadonlyMap<string, H>).get(id);
}

// Core's own observation timestamp decides whether a report is current access: a report older
// than 30 seconds, undated, unparseable or dated in the future is not current.
export const storageObservationFresh = (observedAt?: string, now = Date.now()) => {
  const checked = observedAt ? new Date(observedAt).valueOf() : NaN;
  return Number.isFinite(checked) && checked <= now && now - checked <= 30_000;
};

// Core's own rule (storageServesData): a pool that lost a disk still serves every VM on it,
// so a degraded repository stays usable and is shown as needing attention, not as broken.
export const storageServesData = (status?: string) => status === "healthy" || status === "degraded";

export const diskProvisioningSupported = (s: Storage | undefined, thin: boolean) => s?.capabilities?.[thin ? "thin" : "thick"] === true;

// Only call for an unsubmitted new disk when selecting its repository; existing/frozen disks stay exact.
export function normalizeNewDisk<T extends { thin: boolean }>(disk: T, repository?: Storage): T {
  if (!repository || diskProvisioningSupported(repository, disk.thin)) return disk;
  if (diskProvisioningSupported(repository, !disk.thin)) return { ...disk, thin: !disk.thin };
  return disk;
}

export const storageSharedLVM = (s: Storage) => s.source?.iscsi?.mode === "shared_lvm";

export function isSharedStorage(s: Storage): boolean {
  return s.kind === "nfs" || s.kind === "smb" || storageSharedLVM(s);
}

export function storageScopeKind(s: Storage): "Shared" | "Per host" | "One host" {
  if (isSharedStorage(s)) return "Shared";
  return s.kind === "zfs" && s.zfs_provisioned && s.zfs_scope === "cluster" ? "Per host" : "One host";
}

export function defaultLocalStorage(s: Pick<Storage, "kind" | "path">): boolean {
  return (!s.kind || s.kind === "local") && s.path === "/var/lib/libvirt/images";
}

export function storageBrowsable(s: { kind?: string }): boolean {
  return s.kind !== "iscsi";
}

export function storageSourceLabel(s: Storage): string {
  const source = s.source;
  if (source?.nfs) {
    return `${source.nfs.server}:${source.nfs.export}${source.nfs.directory ? `/${source.nfs.directory}` : ""}`;
  }
  if (source?.smb) {
    return `//${source.smb.server}/${source.smb.share}${source.smb.directory ? `/${source.smb.directory}` : ""}`;
  }
  if (source?.zfs) {
    return source.zfs.dataset === source.zfs.pool ||
      source.zfs.dataset.startsWith(`${source.zfs.pool}/`)
      ? source.zfs.dataset
      : `${source.zfs.pool}/${source.zfs.dataset}`;
  }
  if (source?.iscsi) {
    return `${source.iscsi.target_iqn} · LUN ${source.iscsi.lun}${source.iscsi.volume_group ? ` · VG ${source.iscsi.volume_group}` : ""}`;
  }
  return s.path || "Source unavailable";
}

const checkedDateFormatter = new Intl.DateTimeFormat(undefined, {
  year: "numeric",
  month: "numeric",
  day: "numeric",
  hour: "numeric",
  minute: "numeric",
  second: "numeric",
});

export function storageCheckedLabel(value?: string): string {
  if (!value) return "Not checked";
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) || date.getUTCFullYear() <= 1
    ? "Not checked"
    : `Checked ${checkedDateFormatter.format(date)}`;
}

export function storageKindMeta(kind?: string): { label: string; color: string } {
  switch (kind) {
    case "iscsi":
      return { label: "Shared iSCSI", color: "nexBlue" };
    case "nfs":
      return { label: "External NFS", color: "cyan" };
    case "smb":
      return { label: "SMB3 Share", color: "teal" };
    case "zfs":
      return { label: "ZFS Pool", color: "violet" };
    default:
      return { label: "Local", color: "gray" };
  }
}

// iscsiPortal returns Core's canonical host:port form (lowercase host, port 3260 when
// omitted), or "" when raw is not a plain host[:port].
export function iscsiPortal(raw: string): string {
  const [host, port = "3260", ...rest] = raw.trim().split(":");
  const n = Number(port);
  return rest.length || !/^[A-Za-z0-9.-]+$/.test(host) || !/^\d+$/.test(port) || n < 1 || n > 65535
    ? ""
    : `${host.toLowerCase()}:${n}`;
}

// iscsiPathSummary describes one host's reported paths to a multipath repository. A host that
// reports no paths is unknown, never assumed healthy.
export function iscsiPathSummary(s: Storage, reported?: ISCSIPathStatus[]): HostAccessRow["paths"] {
  const iscsi = s.source?.iscsi;
  if (!iscsi?.additional_portals?.length) return undefined;
  if (!reported?.length) return { tone: "unknown", text: "Paths unknown" };
  const portals = [iscsi.portal, ...iscsi.additional_portals];
  const down = portals
    .map((portal) => ({
      portal,
      state:
        reported.find((p) => (iscsiPortal(p.portal) || p.portal) === (iscsiPortal(portal) || portal))
          ?.state || "missing",
    }))
    .filter((p) => p.state !== "active");
  const active = portals.length - down.length;
  if (!down.length) return { tone: "ok", text: `${active} of ${portals.length} paths active` };
  const lost = down.map((p) => `${p.portal} ${p.state}`).join(", ");
  return active
    ? { tone: "warn", text: `Degraded: ${active} of ${portals.length} paths · ${lost}` }
    : { tone: "bad", text: `No paths active · ${lost}` };
}

function memberAccessState(s: Storage, access: NonNullable<Storage["member_access"]>[number]) {
  if (access.repository_id !== s.id || access.generation !== s.generation || !access.identity) return "pending";
  if (access.error) return access.error;
  if (!storageObservationFresh(access.observed_at)) return "stale";
  return access.readable && access.writable && access.qemu_writable && access.locking ? "accessible" : "not accessible";
}

export function storageHostAccessRows<H extends StorageHost = Host>(
  s: Storage,
  hosts: readonly H[],
  index?: HostIndex<H>,
): HostAccessRow<H>[] {
  const clusterHosts = index
    ? index.byCluster.get(s.cluster_id) ?? []
    : hosts.filter((h) => h.cluster_id === s.cluster_id && !h.revoked);
  const owner = (index ? index.byId.get(s.host_id) : hosts.find((h) => h.id === s.host_id))?.hostname || s.host_id;
  const provisioned = s.kind === "zfs" && s.zfs_provisioned;
  const memberByHost = s.member_access?.length
    ? new Map<string, NonNullable<Storage["member_access"]>[number]>()
    : undefined;
  if (memberByHost && s.member_access) {
    for (const item of s.member_access) {
      if (!memberByHost.has(item.host_id)) memberByHost.set(item.host_id, item);
    }
  }
  const zfsByHost = provisioned && s.zfs_host_access?.length
    ? new Map<string, NonNullable<Storage["zfs_host_access"]>[number]>()
    : undefined;
  if (zfsByHost && s.zfs_host_access) {
    for (const item of s.zfs_host_access) {
      if (!zfsByHost.has(item.host_id)) zfsByHost.set(item.host_id, item);
    }
  }

  return clusterHosts.map((host) => {
    const member = host.id === s.host_id ? undefined : memberByHost?.get(host.id);
    const paths = iscsiPathSummary(
      s,
      host.id === s.host_id ? s.access?.iscsi_paths : member?.iscsi_paths,
    );
    const row = (tone: HostAccessTone, label: string, detail = ""): HostAccessRow<H> => ({
      host,
      tone,
      label,
      detail,
      paths: paths && (tone === "unknown" ? { tone: "unknown", text: "Paths unknown" } : paths),
    });
    if (
      host.id !== s.host_id &&
      (provisioned ? s.zfs_scope !== "cluster" : !isSharedStorage(s))
    ) {
      return row("neutral", "No access", `Local to ${owner}; this storage is not shared.`);
    }
    if (host.revoked || host.connection !== "fresh") {
      return row("unknown", "Unknown", "The host is not reporting, so its access is not current.");
    }
    if (provisioned) {
      const a = zfsByHost?.get(host.id);
      if (!a) return row("unknown", "Unknown", "No ZFS access reported for this host.");
      if (a.error) return row("bad", "Error", a.error);
      if (!storageObservationFresh(a.observed_at)) {
        return row("unknown", "Unknown", `Last report is not current · ${storageCheckedLabel(a.observed_at)}.`);
      }
      const free = a.available_bytes === undefined ? "" : ` · ${formatBytes(a.available_bytes)} free`;
      return a.readable && a.writable
        ? row("ok", "Accessible", storageCheckedLabel(a.observed_at) + free)
        : row(
            "bad",
            "No access",
            `${a.readable ? "Readable" : "Not readable"} · ${a.writable ? "writable" : "not writable"} · ${storageCheckedLabel(a.observed_at)}.`,
          );
    }
    if (host.id === s.host_id) {
      const a = s.access;
      if (a?.status === "unavailable") {
        return row("bad", "No access", a.error || storageCheckedLabel(a.observed_at));
      }
      if (!a || !storageServesData(a.status)) {
        return row("unknown", "Unknown", a?.error || "Core has not reported current access.");
      }
      if (!a.readable || !a.writable) {
        return row(
          "bad",
          "No access",
          `${a.readable ? "Readable" : "Not readable"} · ${a.writable ? "writable" : "not writable"} · ${storageCheckedLabel(a.observed_at)}.`,
        );
      }
      return a.status === "degraded"
        ? row("warn", "Degraded", storageCheckedLabel(a.observed_at))
        : row("ok", "Accessible", storageCheckedLabel(a.observed_at));
    }
    if (!member) {
      return row("unknown", "Unknown", "The cluster master has not reported this host's access.");
    }
    const state = memberAccessState(s, member);
    if (state === "accessible") return row("ok", "Accessible", storageCheckedLabel(member.observed_at));
    if (state === "pending") {
      return row("warn", "Pending", "Waiting for this host to check the current registration.");
    }
    if (state === "stale") {
      return row("unknown", "Unknown", `Last report is not current · ${storageCheckedLabel(member.observed_at)}.`);
    }
    if (state === "not accessible") {
      return row("bad", "No access", "This host failed a read, write, VM disk or locking check on this storage.");
    }
    return row("bad", "Error", state);
  });
}

export const storageUsable = (s: Storage, hostID: string) => {
  if (s.kind === "zfs" && s.zfs_provisioned) {
    const access = s.zfs_host_access?.find(item => item.host_id === hostID);
    return s.status === "succeeded" && s.capabilities?.vm_disk === true && Boolean(access && access.readable && access.writable && !access.error && storageObservationFresh(access.observed_at));
  }
  const base = s.status === "succeeded" && s.access?.readable === true && s.access?.writable === true && storageServesData(s.access?.status) && s.capabilities?.vm_disk === true;
  if (!base) return false;
  if (!isSharedStorage(s)) return s.host_id === hostID;
  if (s.host_id === hostID) {
    const eligible = s.capabilities?.eligible_host_ids;
    return !eligible || eligible.includes(hostID);
  }
  return s.member_access?.some(access => access.host_id === hostID && memberAccessState(s, access) === "accessible") === true;
};

// A v2 repository exists only after Core assigns an ID/generation.
export const storageLifecycleReady = (s: Storage) => !s.kind ? s.status === "succeeded" : s.status === "succeeded" && (s.generation || 0) > 0;

// Core decides which pools need attention; a host on the previous release reports only the state.
export const poolNeedsAttention = (pool: ZFSPoolStatus) => pool.state !== "ONLINE" || pool.needs_attention === true;

export function zfsFailedDevices(pool?: ZFSPoolStatus) {
  return (pool?.devices || [])
    .filter((device) => device.state !== "ONLINE")
    .map((device) => ({
      device: device.path || device.name,
      state: device.state,
      parent: device.parent,
    }));
}

export function zfsPoolSummary(pool: ZFSPoolStatus): { text: string; attention: boolean } {
  const failed = zfsFailedDevices(pool);
  const failedNames = new Set(failed.map((item) => item.device));
  const parts = [
    `Pool ${pool.state.toLowerCase()}`,
    ...failed.map((item) => `${item.device} ${item.state.toLowerCase()}`),
  ];
  for (const device of pool.devices || []) {
    const errors: string[] = [];
    if (device.read_errors && device.read_errors !== "0") errors.push(`${device.read_errors} read errors`);
    if (device.write_errors && device.write_errors !== "0") errors.push(`${device.write_errors} write errors`);
    if (device.checksum_errors && device.checksum_errors !== "0") {
      errors.push(`${device.checksum_errors} checksum errors`);
    }
    if (!errors.length) continue;
    const name = device.path || device.name;
    if (failedNames.has(name)) parts.push(...errors);
    else parts.push(name, ...errors);
  }
  return { text: parts.join(" · "), attention: poolNeedsAttention(pool) };
}

// The pools behind this storage that need attention: each host has its own pool under a repository Nex created.
export function storagePoolProblems(s: Storage): { host_id: string; pool: ZFSPoolStatus }[] {
  if (s.zfs_host_access?.length) {
    const problems: { host_id: string; pool: ZFSPoolStatus }[] = [];
    for (const { host_id, pool } of s.zfs_host_access) {
      if (pool && poolNeedsAttention(pool)) problems.push({ host_id, pool });
    }
    return problems;
  }
  const pool = s.access?.zfs_pool;
  return pool && poolNeedsAttention(pool) ? [{ host_id: s.host_id, pool }] : [];
}

// A repository its Core reports healthy but filled past the console's critical level is not healthy.
export const storageAccess = (s: Storage) => {
  const status = s.access?.status || s.status || "unknown";
  const { total_bytes: total, available_bytes: free } = s.access ?? {};
  if (badgeTone(status) !== "ok") return status;
  if (total && free !== undefined && (1 - free / total) * 100 > BAR_CRIT) return "nearly_full";
  const pools = storagePoolProblems(s);
  if (pools.some(({ pool }) => pool.state !== "ONLINE")) return "degraded";
  return pools.length || s.recovery_manifest?.error ? "needs_attention" : status;
};

export const storageOwnerFresh = (s: Storage, hosts: readonly StorageHost[] | ReadonlyMap<string, StorageHost>) => {
  const host = lookupHost(hosts, s.host_id);
  return Boolean(host && !host.revoked && host.connection === "fresh");
};

// Storage counts towards a total only while its host reports it, so an old figure never passes as current.
export const storageCapacity = (s: Storage, hosts: readonly StorageHost[] | ReadonlyMap<string, StorageHost>) =>
  storageOwnerFresh(s, hosts) && s.access?.available_bytes !== undefined ? s.access.total_bytes ?? 0 : 0;

export const storageBlockedReason = (s: Storage, hosts: readonly StorageHost[] | ReadonlyMap<string, StorageHost>) => {
  const host = lookupHost(hosts, s.host_id);
  return `Host ${host?.hostname || s.host_id}, which holds this storage, is offline or not reporting.`;
};

/**
 * Plain blocker reason preventing POST storage/{id}/import-vms, or "" when allowed.
 * Matches RBAC permission (storage.manage), master freshness and, for iSCSI, the master's iSCSI tools.
 */
export function storageImportVMsBlocker(
  store: Storage,
  master: StorageHost | undefined,
  manageWhy: string,
): string {
  if (manageWhy) return manageWhy;
  if (!master || master.revoked || master.connection !== "fresh") {
    return "Reconnect the cluster master before importing VMs.";
  }
  if (
    store.kind === "iscsi" &&
    !(
      master.capabilities?.includes("iscsi-shared-lvm") &&
      master.capabilities.includes("storage-iscsi-inspect-v1")
    )
  ) {
    return "The cluster master's iSCSI tools are not ready, so it cannot import VMs from iSCSI storage yet.";
  }
  return "";
}
