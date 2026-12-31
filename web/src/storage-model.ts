// SPDX-License-Identifier: AGPL-3.0-only
// Pure storage access, provisioning, and lifecycle helpers shared across Nex Controller views.
import type { Host, Storage, ZFSPoolStatus } from "./managed";
import { badgeTone } from "./labels";

const BAR_CRIT = 95;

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

function sharedStorageProfile(s: Storage) {
  return s.kind === "nfs" || s.kind === "smb" || storageSharedLVM(s);
}

function memberAccessState(s: Storage, access: NonNullable<Storage["member_access"]>[number]) {
  if (access.repository_id !== s.id || access.generation !== s.generation || !access.identity) return "pending";
  if (access.error) return access.error;
  if (!storageObservationFresh(access.observed_at)) return "stale";
  return access.readable && access.writable && access.qemu_writable && access.locking ? "accessible" : "not accessible";
}

export const storageUsable = (s: Storage, hostID: string) => {
  if (s.kind === "zfs" && s.zfs_provisioned) {
    const access = s.zfs_host_access?.find(item => item.host_id === hostID);
    return s.status === "succeeded" && s.capabilities?.vm_disk === true && Boolean(access && access.readable && access.writable && !access.error && storageObservationFresh(access.observed_at));
  }
  const base = s.status === "succeeded" && s.access?.readable === true && s.access?.writable === true && storageServesData(s.access?.status) && s.capabilities?.vm_disk === true;
  if (!base) return false;
  if (!sharedStorageProfile(s)) return s.host_id === hostID;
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

export const storageOwnerFresh = (s: Storage, hosts: Host[]) => {
  const host = hosts.find(item => item.id === s.host_id);
  return Boolean(host && !host.revoked && host.connection === "fresh");
};

// Storage counts towards a total only while its host reports it, so an old figure never passes as current.
export const storageCapacity = (s: Storage, hosts: Host[]) =>
  storageOwnerFresh(s, hosts) && s.access?.available_bytes !== undefined ? s.access.total_bytes ?? 0 : 0;

export const storageBlockedReason = (s: Storage, hosts: Host[]) => {
  const host = hosts.find(item => item.id === s.host_id);
  return `Host ${host?.hostname || s.host_id}, which holds this storage, is offline or not reporting.`;
};
