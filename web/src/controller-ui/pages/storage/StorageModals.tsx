// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import {
  ActionIcon,
  Badge,
  Box,
  Button,
  Checkbox,
  Code,
  Collapse,
  CopyButton,
  Divider,
  FileButton,
  Group,
  Loader,
  Modal,
  Paper,
  Radio,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Stepper,
  Table,
  Text,
  TextInput,
  Tooltip,
} from "@mantine/core";
import {
  IconArrowDown,
  IconChevronDown,
  IconChevronRight,
  IconCopy,
  IconDownload,
  IconFolderOpen,
  IconHosts,
  IconIso,
  IconRefresh,
  IconSearch,
  IconSuccess,
  IconUpload,
} from "../../../icons";
import { ConfirmModal, InlineAlert, StatusBadge, statusTone } from "../..";
import { allows, clusterPlace, refusal, type Access } from "../../../access";
import { capitalize, confirmMatches, heldRequestID, sentence } from "../../../labels";
import type {
  ISCSIPathStatus,
  Media,
  Storage,
  StorageInitialization,
  StorageSource,
  ZFSPoolStatus,
} from "../../../managed";
import type { Upload } from "../../../shell-types";
import {
  poolNeedsAttention,
  storageAccess,
  storageBlockedReason,
  storageLifecycleReady,
  storageObservationFresh,
  storageOwnerFresh,
  storageServesData,
  storageSharedLVM,
} from "../../../storage-model";
import type { API, Cluster, Host, Operation } from "../../../types";
import { formatBytes, formatDate, formatRate as formatRateBase, formatTimeLeft } from "../../format";
import { useShareBrowser } from "./ShareBrowser";

export {
  formatBytes,
  formatTimeLeft,
  storageAccess as storageAccessStatus,
  storageBlockedReason,
  storageLifecycleReady,
  storageObservationFresh,
  storageOwnerFresh,
  storageServesData,
  storageSharedLVM,
};


export type StorageKind = "local" | "nfs" | "zfs" | "smb" | "iscsi";

export type HostAccessTone = "ok" | "warn" | "bad" | "unknown" | "neutral";

export type HostAccessRow = {
  host: Host;
  tone: HostAccessTone;
  label: string;
  detail: string;
  paths?: { tone: HostAccessTone; text: string };
};

export type ZFSDevice = {
  by_id: string;
  model?: string;
  serial: string;
  size_bytes: number;
  rotational?: boolean;
  eligibility?: string;
  fingerprint: string;
};

export type ZFSProvisionOutcome = {
  repository_id: string;
  cluster_id: string;
  name: string;
  scope: string;
  host_id: string;
  layout: string;
  status: string;
  error?: string;
};

export type ISCSILUN = {
  lun: number;
  wwid?: string;
  filesystem_uuid?: string;
  filesystem_type?: string;
  size_bytes?: number;
  error?: string;
  volume_group?: string;
  leases_checked?: boolean;
  lease_host_ids?: number[] | null;
};

// A ZFS pool the host's disks hold that is not imported. Foreign: another system imported it
// last, named by last_hostname.
export type ZFSImportablePool = {
  name: string;
  guid: string;
  state: string;
  last_hostname?: string;
  foreign?: boolean;
  // Core proved the system that last used it was an earlier installation on this same machine.
  same_machine?: boolean;
  nex_repository_id?: string;
};

// A filesystem that is not mounted. Core never reads it, so whether it holds Nex data is unknown.
export type LocalFilesystem = { uuid: string; type: string; label?: string; size_bytes?: number };

type BrowseCandidate = {
  path?: string;
  advertised_portals?: string[];
  browsable: boolean;
  existing?: boolean;
  kind?: StorageKind;
  source?: StorageSource;
  device?: ZFSDevice;
  zfs_pool?: ZFSImportablePool;
  filesystem?: LocalFilesystem;
  recovery_record?: boolean;
};

type DiscoveryResponse = {
  status: string;
  error?: string;
  candidates?: BrowseCandidate[];
  iscsi_luns?: ISCSILUN[];
};

export function formatRate(bytesPerSecond?: number | null): string {
  return !bytesPerSecond || !Number.isFinite(bytesPerSecond) || bytesPerSecond <= 0
    ? "0 B/s"
    : formatRateBase(bytesPerSecond, "0 B/s");
}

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

export function storageCheckedLabel(value?: string): string {
  if (!value) return "Not checked";
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) || date.getUTCFullYear() <= 1
    ? "Not checked"
    : `Checked ${date.toLocaleString()}`;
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

export function storagePathsDegraded(s: Storage, hosts: Host[]): boolean {
  return storageHostAccessRows(s, hosts).some((r) => r.paths?.tone === "warn" || r.paths?.tone === "bad");
}

function memberAccessState(
  s: Storage,
  access: NonNullable<Storage["member_access"]>[number],
): string {
  if (access.repository_id !== s.id || access.generation !== s.generation || !access.identity) {
    return "pending";
  }
  if (access.error) return access.error;
  if (!storageObservationFresh(access.observed_at)) return "stale";
  return access.readable && access.writable && access.qemu_writable && access.locking
    ? "accessible"
    : "not accessible";
}

export function storageHostAccessRows(s: Storage, hosts: Host[]): HostAccessRow[] {
  const clusterHosts = hosts.filter((h) => h.cluster_id === s.cluster_id && !h.revoked);
  const owner = hosts.find((h) => h.id === s.host_id)?.hostname || s.host_id;
  const provisioned = s.kind === "zfs" && s.zfs_provisioned;

  return clusterHosts.map((host) => {
    const paths = iscsiPathSummary(
      s,
      host.id === s.host_id
        ? s.access?.iscsi_paths
        : s.member_access?.find((item) => item.host_id === host.id)?.iscsi_paths,
    );
    const row = (tone: HostAccessTone, label: string, detail = ""): HostAccessRow => ({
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
      const a = s.zfs_host_access?.find((item) => item.host_id === host.id);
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
    const member = s.member_access?.find((item) => item.host_id === host.id);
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

export function storageScopeBadge(
  s: Storage,
  hosts: Host[],
): { label: string; color: string } {
  const rows = storageHostAccessRows(s, hosts);
  const scope = storageScopeKind(s);
  if (scope === "Shared") {
    const active = rows.filter((r) => r.tone !== "neutral");
    const okCount = active.filter((r) => r.tone === "ok" || r.tone === "warn").length;
    const total = active.length;
    const color = total > 0 && okCount === total ? "nexBlue" : okCount > 0 ? "orange" : "gray";
    return { label: `Shared ${okCount}/${total} hosts`, color };
  }
  if (scope === "Per host") {
    const active = rows.filter((r) => r.tone !== "neutral");
    const okCount = active.filter((r) => r.tone === "ok" || r.tone === "warn").length;
    return { label: `Per-host · ${okCount}/${active.length} hosts`, color: "violet" };
  }
  const owner = hosts.find((h) => h.id === s.host_id)?.hostname || s.host_id;
  return { label: `Local · ${owner}`, color: "gray" };
}

export function hostStorageInitializations(
  host?: Host,
): StorageInitialization[] {
  const managed = host?.inventory?.managed as
    | { storage_initializations?: StorageInitialization[] | null }
    | null
    | undefined;
  return managed?.storage_initializations || [];
}

export function hostZFSProvisionOutcomes(
  hosts: Host[],
  clusterID: string,
): ZFSProvisionOutcome[] {
  return hosts.flatMap((host) => {
    const managed = host.inventory?.managed as
      | { zfs_provisions?: ZFSProvisionOutcome[] | null }
      | null
      | undefined;
    return (managed?.zfs_provisions || []).filter((item) => item.cluster_id === clusterID);
  });
}

export function hostInitiatorIQNs(hosts: Host[]): { host: Host; iqn: string }[] {
  return hosts.flatMap((host) => {
    const inv = host.inventory as
      | {
          iscsi_initiator_iqn?: string;
          initiator_iqn?: string;
          iscsi_initiator_name?: string;
          initiator_name?: string;
          managed?: {
            iscsi_initiator_iqn?: string;
            initiator_iqn?: string;
            iscsi_initiator_name?: string;
            initiator_name?: string;
          };
        }
      | null;
    const iqn = (
      inv?.iscsi_initiator_iqn ||
      inv?.initiator_iqn ||
      inv?.iscsi_initiator_name ||
      inv?.initiator_name ||
      inv?.managed?.iscsi_initiator_iqn ||
      inv?.managed?.initiator_iqn ||
      inv?.managed?.iscsi_initiator_name ||
      inv?.managed?.initiator_name ||
      ""
    ).trim();
    return iqn ? [{ host, iqn }] : [];
  });
}

export function zfsSizeBytes(value?: string): number {
  const parsed = /^\s*([\d.]+)\s*([KMGTPE]?)/.exec(value || "");
  if (!parsed) return NaN;
  return Number(parsed[1]) * 1024 ** "BKMGTPE".indexOf(parsed[2] || "B");
}

export function zfsScanProgress(scan: NonNullable<ZFSPoolStatus["scan"]>): string {
  const quantity = scan.issued ?? scan.examined;
  const done = zfsSizeBytes(quantity);
  const total = zfsSizeBytes(scan.to_examine);
  const percent = done >= 0 && total > 0 ? Math.min(100, Math.floor((done / total) * 100)) : NaN;
  return `${capitalize(scan.function.toLowerCase())} in progress${Number.isFinite(percent) ? ` · ${percent}%` : ""} (${quantity ?? "?"} of ${scan.to_examine ?? "?"})`;
}

const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

// ZFS keeps only the latest scan of a pool, so a resilver replaces what the last scrub found.
export function zfsLastScrub(scan: ZFSPoolStatus["scan"]): string {
  if (!scan) return "Not scrubbed yet. Nex scrubs every pool once a month.";
  const ended = scan.end_time && RFC3339_RE.test(scan.end_time) && Number.isFinite(Date.parse(scan.end_time))
    ? formatDate(scan.end_time, "")
    : "";
  if (scan.function === "RESILVER") {
    return scan.state === "FINISHED"
      ? `Resilver finished${ended ? ` ${ended}` : ""}. The date of the last scrub is not known.`
      : `The last resilver stopped early${ended ? ` on ${ended}` : ""}. The date of the last scrub is not known.`;
  }
  if (scan.function !== "SCRUB") return "The date of the last scrub is not known.";
  if (scan.state !== "FINISHED") return `The last scrub stopped early${ended ? ` on ${ended}` : ""}.`;
  const found = scan.errors && scan.errors !== "0" && scan.errors !== "-"
    ? `${scan.errors} ${scan.errors === "1" ? "error" : "errors"} could not be repaired. Restore the affected VMs from a backup.`
    : zfsSizeBytes(scan.processed) > 0 ? `${scan.processed} of damage was repaired.` : "No errors found.";
  return `Last scrubbed ${ended || "on an unknown date"}. ${found}`;
}

export function zfsFailedDevices(pool?: ZFSPoolStatus) {
  return (pool?.devices || [])
    .filter((device) => device.state !== "ONLINE")
    .map((device) => ({
      device: device.path || device.name,
      state: device.state,
      parent: device.parent,
    }));
}

export function zfsReplaceableDevices(pool?: ZFSPoolStatus) {
  return zfsFailedDevices(pool).filter(
    (device) => device.parent !== "replacing" && device.parent !== "spare",
  );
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

export function zfsLayoutValid(layout: string, devices: number): boolean {
  switch (layout) {
    case "auto":
      return true;
    case "single":
      return devices === 1;
    case "mirror":
      return devices === 2 || devices === 3;
    case "raidz1":
      return devices >= 3;
    case "striped_mirrors":
      return devices >= 4 && devices % 2 === 0;
    case "raidz2":
      return devices >= 4;
    case "raidz3":
      return devices >= 5;
    default:
      return false;
  }
}

export const zfsAutoLayout = (devices: number) =>
  devices <= 1 ? "single" : devices === 2 ? "mirror" : "raidz1";

export const zfsLayoutFor = (layout: string | undefined, devices: number) =>
  layout && zfsLayoutValid(layout, devices) ? layout : "auto";

export const zfsScope = (ticked: number, eligible: number, configuring: boolean) =>
  !configuring && ticked === 1 && eligible > 1 ? "host" : "cluster";

export const zfsDeviceUsable = (device: ZFSDevice) =>
  device.eligibility === "blank" || device.eligibility === "erase_required";

export const zfsDirty = (device: ZFSDevice) => device.eligibility === "erase_required";

export const zfsShortName = (device: ZFSDevice) =>
  device.by_id.replace("/dev/disk/by-id/", "");

export const zfsDiskOrder = (a: ZFSDevice, b: ZFSDevice) =>
  a.size_bytes - b.size_bytes || a.by_id.localeCompare(b.by_id);

const ZFS_LAYOUT_NAMES: Record<string, string> = {
  single: "Single disk",
  mirror: "Mirror",
  raidz1: "RAIDZ1",
  raidz2: "RAIDZ2",
  raidz3: "RAIDZ3",
  striped_mirrors: "Striped mirrors",
};

const ZFS_LAYOUT_RULES: Record<string, string> = {
  single: "one disk, no redundancy",
  mirror: "every disk holds the same data",
  raidz1: "one disk of parity",
  raidz2: "two disks of parity",
  raidz3: "three disks of parity",
  striped_mirrors: "mirrored pairs striped together",
};

const ZFS_LAYOUT_NEEDS: Record<string, string> = {
  single: "needs exactly one disk",
  mirror: "needs two or three disks",
  raidz1: "needs three disks or more",
  raidz2: "needs four disks or more",
  raidz3: "needs five disks or more",
  striped_mirrors: "needs an even number of disks, four or more",
};

const ZFS_OVERRIDES = ["single", "mirror", "raidz1", "raidz2", "raidz3", "striped_mirrors"] as const;

export function zfsLayoutSummary(
  layout: string,
  devices: { size_bytes: number }[],
  spares = 0,
): string {
  if (!devices.length) return "";
  const smallest = Math.min(...devices.map((d) => d.size_bytes));
  const count = devices.length;
  const failures = (n: number) => `${n} disk ${n === 1 ? "failure" : "failures"}`;
  let usable = smallest * count;
  let tolerates = "no disk failures";
  if (layout === "mirror") {
    usable = smallest;
    tolerates = failures(count - 1);
  } else if (layout === "raidz1") {
    usable = smallest * (count - 1);
    tolerates = failures(1);
  } else if (layout === "raidz2") {
    usable = smallest * (count - 2);
    tolerates = failures(2);
  } else if (layout === "raidz3") {
    usable = smallest * (count - 3);
    tolerates = failures(3);
  } else if (layout === "striped_mirrors") {
    usable = smallest * (count / 2);
    tolerates = "1 disk failure per mirrored pair";
  }
  const sparePart = spares ? ` + ${spares} hot ${spares === 1 ? "spare" : "spares"}` : "";
  return `${count} data ${count === 1 ? "disk" : "disks"}${sparePart} → ${ZFS_LAYOUT_NAMES[layout] || layout}, ~${formatBytes(usable)} usable, survives ${tolerates}`;
}

export function zfsBlockedSummary(devices: ZFSDevice[]): string {
  const counts = new Map<string, number>();
  for (const device of devices) {
    const key = device.eligibility || "not eligible";
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  return [...counts].map(([reason, count]) => `${count} ${reason}`).join(", ");
}

function zfsDeviceBody(device: ZFSDevice, confirmation: string) {
  return {
    by_id: device.by_id,
    serial: device.serial,
    size_bytes: device.size_bytes,
    fingerprint: device.fingerprint,
    ...(zfsDirty(device) ? { erase_confirmation: confirmation } : {}),
  };
}

// iSCSI helpers
export const iscsiInitializationCandidate = (lun?: ISCSILUN) =>
  Boolean(lun?.wwid && Number.isSafeInteger(lun.size_bytes) && (lun.size_bytes || 0) > 0);

export function iscsiExistingDataWarning(lun?: ISCSILUN): string {
  if (lun?.volume_group) {
    return `This LUN currently holds Nex shared storage (volume group ${lun.volume_group}) and every VM disk on it, which will be permanently erased.`;
  }
  if (lun?.filesystem_type) {
    return `This LUN currently holds ${lun.filesystem_type} data${lun.filesystem_uuid ? ` (filesystem UUID ${lun.filesystem_uuid})` : ""}, which will be permanently erased.`;
  }
  if (lun?.error?.startsWith("Multiple or ambiguous")) {
    return `This LUN currently holds data with multiple filesystem signatures${lun.filesystem_uuid ? ` (filesystem UUID ${lun.filesystem_uuid})` : ""}, which will be permanently erased.`;
  }
  return "";
}

export function iscsiImportLeaseWarning(lun?: ISCSILUN): string {
  if (!lun?.volume_group) return "";
  const held = lun.lease_host_ids || [];
  const risk = "Importing while another host uses it can corrupt data or cause data loss.";
  if (held.length) {
    return `${held.length === 1 ? "Host ID" : "Host IDs"} ${held.join(", ")} still ${held.length === 1 ? "holds" : "hold"} this storage's lock. Another host may still be using this LUN, or it was not shut down cleanly. ${risk}`;
  }
  return lun.leases_checked
    ? ""
    : `Nex could not check whether another host uses this LUN. ${risk}`;
}

export function iscsiLUNDetails(lun: ISCSILUN): string {
  const details = [
    lun.error ||
      (lun.volume_group
        ? `Existing Nex shared storage: volume group ${lun.volume_group}. Import keeps its data and VMs; initialization permanently erases them.`
        : lun.filesystem_type
          ? `Filesystem: ${lun.filesystem_type}${lun.filesystem_uuid ? ` · UUID ${lun.filesystem_uuid}` : ""}. Initialization permanently erases this data.`
          : "No filesystem detected. Core checks that the LUN is unused before initialization."),
  ];
  if (!lun.wwid) details.push("WWID was not detected.");
  if (lun.size_bytes !== undefined) details.push(`Size: ${formatBytes(lun.size_bytes)}.`);
  return details.join(" ");
}

export function iscsiInitializationAbandonable(s: {
  id?: string;
  kind?: string;
  status: string;
  operation_id: string;
}): boolean {
  return (
    s.status === "needs_attention" &&
    (!s.kind || s.kind === "iscsi") &&
    !s.id &&
    Boolean(s.operation_id)
  );
}

// ISO helpers
export function isoNameFromURL(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  let base = "";
  try {
    base = decodeURIComponent(new URL(trimmed).pathname.split("/").filter(Boolean).pop() || "");
  } catch {
    const match = trimmed.match(/\/([^/?#]+\.iso)(?:[?#]|$)/i);
    if (match) {
      try {
        base = decodeURIComponent(match[1]);
      } catch {
        base = match[1];
      }
    }
  }
  if (!base || base === "." || base === ".." || !/\.iso$/i.test(base)) return "";
  return base.slice(0, 100);
}

export const mediaDiscardable = (m: Media) =>
  m.status === "failed" || m.status === "needs_attention";

export const mediaRemovable = (m: Media) => m.status === "succeeded";

export function storeAcceptsISO(s: Storage, hosts: Host[]): boolean {
  return Boolean(
    s.status === "succeeded" &&
      storageServesData(s.access?.status) &&
      s.access?.writable &&
      s.capabilities?.iso &&
      storageOwnerFresh(s, hosts),
  );
}

// Storage registration and editing

type RegisterDraft = {
  name: string;
  host_id: string;
  kind: StorageKind;
  path: string;
  server: string;
  export: string;
  nfs_directory: string;
  pool: string;
  dataset: string;
  share: string;
  directory: string;
  portal: string;
  additional_portals: string[];
  target_iqn: string;
  lun: string;
  wwid: string;
  username: string;
  password: string;
  domain: string;
  // The discovered pool or unmounted filesystem chosen for Import existing data.
  import_pool: ZFSImportablePool | null;
  import_filesystem: LocalFilesystem | null;
  // The system Core named when it refused to import the storage until that system is powered off.
  former_host: string;
};

const BLANK_DRAFT: RegisterDraft = {
  name: "",
  host_id: "",
  kind: "nfs",
  path: "",
  server: "",
  export: "",
  nfs_directory: "",
  pool: "",
  dataset: "",
  share: "",
  directory: "",
  portal: "",
  additional_portals: [],
  target_iqn: "",
  lun: "",
  wwid: "",
  username: "",
  password: "",
  domain: "",
  import_pool: null,
  import_filesystem: null,
  former_host: "",
};

function draftFromStorage(s: Storage): RegisterDraft {
  const validKinds: StorageKind[] = ["local", "nfs", "zfs", "smb", "iscsi"];
  const kind: StorageKind = validKinds.includes(s.kind as StorageKind)
    ? (s.kind as StorageKind)
    : "local";
  if (kind === "nfs") {
    return {
      ...BLANK_DRAFT,
      name: s.name,
      host_id: s.host_id,
      kind,
      server: s.source?.nfs?.server || "",
      export: s.source?.nfs?.export || "",
      nfs_directory: s.source?.nfs?.directory || "",
    };
  }
  if (kind === "zfs") {
    return {
      ...BLANK_DRAFT,
      name: s.name,
      host_id: s.host_id,
      kind,
      pool: s.source?.zfs?.pool || "",
      dataset: s.source?.zfs?.dataset || "",
      path: s.path || s.source?.zfs?.mount_path || "",
    };
  }
  if (kind === "smb") {
    return {
      ...BLANK_DRAFT,
      name: s.name,
      host_id: s.host_id,
      kind,
      server: s.source?.smb?.server || "",
      share: s.source?.smb?.share || "",
      directory: s.source?.smb?.directory || "",
    };
  }
  if (kind === "iscsi") {
    return {
      ...BLANK_DRAFT,
      name: s.name,
      host_id: s.host_id,
      kind,
      portal: s.source?.iscsi?.portal || "",
      target_iqn: s.source?.iscsi?.target_iqn || "",
      lun: String(s.source?.iscsi?.lun ?? ""),
      wwid: s.source?.iscsi?.wwid || "",
    };
  }
  return { ...BLANK_DRAFT, name: s.name, host_id: s.host_id, kind: "local", path: s.path };
}

function buildStorageSource(d: RegisterDraft, importVolumeGroup = ""): StorageSource | undefined {
  switch (d.kind) {
    case "local":
      return undefined;
    case "nfs":
      return {
        nfs: {
          server: d.server.trim(),
          export: d.export.trim(),
          ...(d.nfs_directory.trim() ? { directory: d.nfs_directory.trim() } : {}),
        },
      };
    case "zfs":
      return {
        zfs: {
          pool: d.pool.trim(),
          dataset: d.dataset.trim(),
          mount_path: d.path.trim(),
        },
      };
    case "smb":
      return {
        smb: {
          server: d.server.trim(),
          share: d.share.trim(),
          ...(d.directory.trim() ? { directory: d.directory.trim() } : {}),
        },
      };
    case "iscsi":
      return {
        iscsi: {
          portal: d.portal.trim(),
          ...(d.additional_portals.length ? { additional_portals: d.additional_portals } : {}),
          target_iqn: d.target_iqn.trim(),
          lun: Number(d.lun),
          wwid: d.wwid.trim(),
          mode: "shared_lvm",
          ...(importVolumeGroup.trim() ? { volume_group: importVolumeGroup.trim() } : {}),
        },
      };
  }
}

const MAX_ADDITIONAL_PORTALS = 3;

function fileImportConfirmText(d: Pick<RegisterDraft, "kind" | "server" | "export" | "share">): string {
  return d.kind === "smb" ? `IMPORT //${d.server}/${d.share}` : `IMPORT ${d.server}:${d.export}`;
}

// Local and ZFS imports confirm the pool, the unmounted filesystem's UUID, or the mounted path.
function localImportConfirmText(d: Pick<RegisterDraft, "kind" | "pool" | "path" | "import_filesystem">): string {
  if (d.kind === "zfs") return `IMPORT ${d.pool.trim()}`;
  return `IMPORT ${d.import_filesystem ? d.import_filesystem.uuid : d.path.trim()}`;
}

function localFilesystemLabel(fs: LocalFilesystem): string {
  return [fs.type, fs.label, fs.size_bytes ? formatBytes(fs.size_bytes) : ""].filter(Boolean).join(" · ");
}

// Core refuses to register, as new, storage whose recovery record is not the registration's own
// (refuseUnclaimedFileRecord in internal/vmhost). Only the refusal that names Import existing data
// is solved by it; the others say what to do instead.
const HOLDS_NEX_DATA = /holds a Nex recovery record.*Use Import existing data/;

// The system to confirm is powered off before importing pool; empty when none has to be.
function poolFormerHost(pool: ZFSImportablePool | null | undefined, hostname = ""): string {
  if (!pool?.foreign || pool.same_machine) return "";
  const last = pool.last_hostname;
  if (!last) return "another system";
  return last.toLowerCase() === hostname.toLowerCase() ? `another installation named ${last}` : last;
}

function importedMessage(name: string, found: NonNullable<Storage["import_found"]>): string {
  if (found.record === "found") {
    return `${name} imported. Its recovery record holds ${found.vms} VM${found.vms === 1 ? "" : "s"}.`;
  }
  return found.record === "none"
    ? `${name} imported. It held no recovery record, so no VM can be brought back from it.`
    : `${name} imported. Core cannot use its recovery record. Restore its VMs from a backup.`;
}

export type RegisterStorageModalProps = {
  opened: boolean;
  onClose: () => void;
  clusters: Cluster[];
  operations: Operation[];
  defaultClusterID: string;
  hosts: Host[];
  storage: Storage[];
  access: Access;
  api: API;
  reload: () => Promise<void>;
  unavailable: boolean;
  onNotify: (message: string, tone?: "info" | "success" | "warning" | "error") => void;
  editTarget?: Storage | null;
  initialKind?: StorageKind;
};

export function RegisterStorageModal({
  opened,
  onClose,
  clusters,
  operations,
  defaultClusterID,
  hosts,
  storage,
  access,
  api,
  reload,
  unavailable,
  onNotify,
  editTarget = null,
  initialKind,
}: RegisterStorageModalProps) {
  const apiRef = useRef(api);
  apiRef.current = api;
  const reloadRef = useRef(reload);
  reloadRef.current = reload;

  const manageableClusters = useMemo(
    () =>
      clusters.filter((c) =>
        allows(access, "storage.manage", { cluster_id: c.id, site_id: c.site_id }),
      ),
    [clusters, access],
  );

  const [selectedClusterID, setSelectedClusterID] = useState(defaultClusterID);
  const [draft, setDraft] = useState<RegisterDraft>(BLANK_DRAFT);
  const [changeCredentials, setChangeCredentials] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  // A new registration stays open until Core answers, so a refusal shows here.
  const [pendingOperation, setPendingOperation] = useState("");
  const [holdsNexData, setHoldsNexData] = useState(false);
  const [spotlight, setSpotlight] = useState(false);

  // Discovery & probe states
  const discoveryAbortRef = useRef<AbortController | null>(null);
  const [discovering, setDiscovering] = useState(false);
  const [discovery, setDiscovery] = useState<DiscoveryResponse | null>(null);

  // iSCSI LUN inspection
  const inspectAbortRef = useRef<AbortController | null>(null);
  const [inspecting, setInspecting] = useState(false);
  const [inspectError, setInspectError] = useState("");
  const [inspectedLUNs, setInspectedLUNs] = useState<ISCSILUN[]>([]);
  const [selectedLUNIdx, setSelectedLUNIdx] = useState("");
  const [advertisedPortals, setAdvertisedPortals] = useState<string[]>([]);
  const [portalInput, setPortalInput] = useState("");
  const [portalError, setPortalError] = useState("");

  // Initialization & Import confirmation sub-modals
  const [confirmMode, setConfirmMode] = useState<"none" | "initialize" | "import">("none");
  const [confirmTyped, setConfirmTyped] = useState("");
  const [leaseAck, setLeaseAck] = useState(false);
  const [reviewedStorage, setReviewedStorage] = useState("");

  // Idempotent retry state for uncertain initialization/import
  const pendingInitRef = useRef<Record<string, unknown> | null>(null);
  const [initUnknown, setInitUnknown] = useState(false);

  useEffect(() => () => {
    discoveryAbortRef.current?.abort();
    inspectAbortRef.current?.abort();
  }, [opened]);

  // Initialize once per opening so inventory refreshes retain the form and pending request.
  const wasOpenedRef = useRef(false);
  useEffect(() => {
    if (!opened) {
      wasOpenedRef.current = false;
      return;
    }
    if (wasOpenedRef.current) return;
    wasOpenedRef.current = true;
    const targetClusterID =
      editTarget?.cluster_id ||
      (manageableClusters.some((c) => c.id === defaultClusterID)
        ? defaultClusterID
        : manageableClusters[0]?.id || clusters[0]?.id || "");
    setSelectedClusterID(targetClusterID);
    const cluster = clusters.find((c) => c.id === targetClusterID);
    const masterID = cluster?.master_host_id || "";
    if (editTarget) {
      setDraft(draftFromStorage(editTarget));
    } else {
      setDraft({
        ...BLANK_DRAFT,
        kind: initialKind || "nfs",
        host_id: masterID,
      });
    }
    setChangeCredentials(false);
    setError("");
    setPendingOperation("");
    setHoldsNexData(false);
    setSpotlight(false);
    setDiscovery(null);
    setDiscovering(false);
    shareBrowser.close();
    setInspecting(false);
    setInspectError("");
    setInspectedLUNs([]);
    setSelectedLUNIdx("");
    setAdvertisedPortals([]);
    setPortalInput("");
    setPortalError("");
    setConfirmMode("none");
    setConfirmTyped("");
    setLeaseAck(false);
    pendingInitRef.current = null;
    setInitUnknown(false);
  }, [opened, editTarget, defaultClusterID, initialKind, clusters, manageableClusters]);

  const pendingStatus = operations.find((o) => o.id === pendingOperation);
  useEffect(() => {
    if (!pendingStatus) return;
    if (pendingStatus.status === "succeeded") {
      const imported = storage.find((s) => s.id && s.operation_id === pendingStatus.id);
      // The host reports what the import found with the storage, which can follow the task's result.
      if (confirmMode === "import" && !imported) return;
      setPendingOperation("");
      const found = imported?.import_found;
      onNotify(
        found ? importedMessage(imported.name, found) : `Storage ${draft.name.trim()} registered.`,
        found?.record === "unusable" ? "warning" : "success",
      );
      onClose();
    } else if (pendingStatus.status === "failed" || pendingStatus.status === "needs_attention") {
      setPendingOperation("");
      const nexData = HOLDS_NEX_DATA.test(pendingStatus.error || "");
      setHoldsNexData(nexData);
      setSpotlight(nexData);
      setError(nexData ? "" : pendingStatus.error || "Nex Core could not register this storage.");
      const refused = /last used by (?:host )?(.+?)\. Confirm that host is powered off/.exec(pendingStatus.error || "");
      if (refused) {
        setDraft((prev) => ({ ...prev, former_host: refused[1] }));
        setLeaseAck(false);
      }
      // The password is not kept, so a refused SMB import goes back to the form that asks for it.
      if (draft.kind === "smb") setConfirmMode("none");
    }
  }, [pendingStatus, storage, draft.name, draft.kind, confirmMode, onNotify, onClose]);

  const activeCluster = clusters.find((c) => c.id === selectedClusterID);
  const masterHostID = activeCluster?.master_host_id || "";
  const clusterHosts = useMemo(
    () => hosts.filter((h) => h.cluster_id === selectedClusterID && !h.revoked),
    [hosts, selectedClusterID],
  );
  const master = clusterHosts.find((h) => h.id === masterHostID);
  const clusterStorage = useMemo(
    () => storage.filter((s) => s.cluster_id === selectedClusterID),
    [storage, selectedClusterID],
  );
  const place = clusterPlace({ clusters }, selectedClusterID);
  const manageWhy = allows(access, "storage.manage", place) ? "" : refusal("change storage");
  const eraseWhy =
    (allows(access, "storage.erase", place) ? "" : refusal("erase disks")) || manageWhy;

  const clusterAuthored = draft.kind === "nfs" || draft.kind === "smb" || draft.kind === "iscsi";
  const activeHosts = useMemo(
    () =>
      clusterHosts.filter(
        (h) =>
          !h.revoked &&
          h.connection === "fresh" &&
          (!clusterAuthored || h.id === masterHostID),
      ),
    [clusterHosts, clusterAuthored, masterHostID],
  );

  // Keep host_id valid when switching cluster or kind
  useEffect(() => {
    if (!opened || editTarget || initUnknown) return;
    if (clusterAuthored && draft.host_id !== masterHostID) {
      setDraft((d) => ({ ...d, host_id: masterHostID }));
    } else if (!clusterAuthored && !activeHosts.some((h) => h.id === draft.host_id)) {
      const next = activeHosts.some((h) => h.id === masterHostID)
        ? masterHostID
        : activeHosts[0]?.id || "";
      if (next && next !== draft.host_id) {
        setDraft((d) => ({ ...d, host_id: next }));
      }
    }
  }, [opened, editTarget, initUnknown, clusterAuthored, draft.host_id, masterHostID, activeHosts]);

  const browseHostID = draft.kind === "nfs" || draft.kind === "smb" ? masterHostID : draft.host_id;
  const browseHost = clusterHosts.find((h) => h.id === browseHostID);
  const browseReady = Boolean(
    !unavailable &&
      browseHost &&
      !browseHost.revoked &&
      browseHost.connection === "fresh",
  );

  const selectedLUN = selectedLUNIdx !== "" ? inspectedLUNs[Number(selectedLUNIdx)] : undefined;
  const initializableLUN =
    !editTarget &&
    iscsiInitializationCandidate(selectedLUN) &&
    selectedLUN?.wwid === draft.wwid &&
    String(selectedLUN?.lun) === draft.lun;
  const initializeSupported = Boolean(
    master?.capabilities?.includes("iscsi-shared-lvm") &&
      master.capabilities.includes("storage-iscsi-initialize-v1") &&
      master.capabilities.includes("storage-iscsi-inspect-v1"),
  );
  const initializing = initializableLUN && initializeSupported;
  const importVolumeGroup = initializableLUN ? selectedLUN?.volume_group || "" : "";
  const importRegistered =
    Boolean(importVolumeGroup) &&
    clusterStorage.some((s) => s.source?.iscsi?.volume_group === importVolumeGroup);
  const importSupported = Boolean(
    master?.capabilities?.includes("iscsi-shared-lvm") &&
      master.capabilities.includes("storage-iscsi-inspect-v1"),
  );
  const importableISCSI = Boolean(importVolumeGroup) && importSupported && !importRegistered;
  const fileImport =
    !editTarget &&
    (draft.kind === "nfs" || draft.kind === "smb") &&
    Boolean(draft.server.trim() && (draft.kind === "smb" ? draft.share.trim() : draft.export.trim()));
  // Local and ZFS imports run on the chosen host, which may be a member.
  const localImport =
    !editTarget &&
    ((draft.kind === "local" && Boolean(draft.path.trim() || draft.import_filesystem)) ||
      (draft.kind === "zfs" && Boolean(draft.pool.trim())));
  const importEnabled = fileImport || importableISCSI || localImport;
  const importExpected = fileImport
    ? fileImportConfirmText(draft)
    : localImport
      ? localImportConfirmText(draft)
      : `IMPORT ${draft.wwid}`;
  const initExpected = `INITIALIZE ${draft.wwid}`;
  const poolHost = poolFormerHost(
    draft.import_pool,
    clusterHosts.find((h) => h.id === draft.host_id)?.hostname,
  );
  const formerHost = localImport ? draft.former_host || poolHost : "";
  const leaseWarning = importVolumeGroup
    ? iscsiImportLeaseWarning(selectedLUN)
    : formerHost
      ? `This storage was last used by ${formerHost}. If that system is still running, importing it here can corrupt its data.`
      : "";

  const sendingCredentials = draft.kind === "smb" && (!editTarget || changeCredentials);
  const credentialsWhy = sendingCredentials
    ? allows(access, "storage.credentials", place)
      ? ""
      : refusal("submit storage credentials")
    : "";
  const submitWhy = (initializing && !editTarget ? eraseWhy : manageWhy) || credentialsWhy;
  const importWhy = manageWhy || (fileImport ? credentialsWhy : "");
  const storageReview = JSON.stringify([
    selectedClusterID, masterHostID, draft.host_id, draft.name.trim(), draft.kind,
    buildStorageSource(draft), selectedLUN, importExpected,
  ]);
  const draftHost = clusterHosts.find((h) => h.id === draft.host_id);
  const draftHostFresh = Boolean(
    draftHost?.connection === "fresh" && (!clusterAuthored || draftHost.id === masterHostID),
  );
  const storageReviewCurrent = reviewedStorage === storageReview && draftHostFresh;

  function reviewStorage(mode: "initialize" | "import") {
    setReviewedStorage(storageReview);
    setConfirmTyped("");
    setLeaseAck(false);
    setConfirmMode(mode);
  }
  const registerIssue = editTarget
    ? ""
    : draft.import_pool
      ? `Pool ${draft.import_pool.name} is not imported. Use Import existing data.`
      : draft.import_filesystem
        ? "This filesystem is not mounted. Use Import existing data."
        : draft.kind === "zfs" && !(draft.pool.trim() && draft.dataset.trim() && draft.path.trim())
          ? "To register, enter the pool, dataset and mount point."
          : "";
  const renameOnly = Boolean(
    editTarget && (draft.kind === "iscsi" || defaultLocalStorage(editTarget)),
  );
  const initiatorIQNs = useMemo(() => hostInitiatorIQNs(clusterHosts), [clusterHosts]);
  const multipathSupported = Boolean(master?.capabilities?.includes("storage-iscsi-multipath-v1"));
  const primaryPortal = iscsiPortal(draft.portal) || draft.portal.trim();
  const pathChoices = [
    ...new Set([
      ...advertisedPortals.filter((p) => p && p !== primaryPortal),
      ...draft.additional_portals,
    ]),
  ];
  const iscsiPaths = [draft.portal.trim(), ...draft.additional_portals];

  function setPath(portal: string, on: boolean) {
    setPortalError("");
    setDraft((prev) => ({
      ...prev,
      additional_portals: on
        ? [...prev.additional_portals, portal]
        : prev.additional_portals.filter((p) => p !== portal),
    }));
  }

  function addPortal() {
    const portal = iscsiPortal(portalInput);
    const why = !portal
      ? "Enter the portal as host or host:port."
      : portal === primaryPortal
        ? "That is the main portal. Enter a different one."
        : draft.additional_portals.includes(portal)
          ? "That portal is already added."
          : draft.additional_portals.length >= MAX_ADDITIONAL_PORTALS
            ? `You can add up to ${MAX_ADDITIONAL_PORTALS} more paths.`
            : "";
    setPortalError(why);
    if (why) return;
    setPath(portal, true);
    setPortalInput("");
  }

  function patchDraft(patch: Partial<RegisterDraft>) {
    const contextChanged =
      ("kind" in patch && patch.kind !== draft.kind) ||
      ("host_id" in patch && patch.host_id !== draft.host_id) ||
      ("portal" in patch && patch.portal !== draft.portal) ||
      ("target_iqn" in patch && patch.target_iqn !== draft.target_iqn);
    const lunChanged =
      ("lun" in patch && patch.lun !== draft.lun) ||
      ("wwid" in patch && patch.wwid !== draft.wwid);
    if (contextChanged) {
      discoveryAbortRef.current?.abort();
      inspectAbortRef.current?.abort();
      shareBrowser.close();
      setDiscovery(null);
      setDiscovering(false);
      setInspecting(false);
      setInspectError("");
      setInspectedLUNs([]);
      setSelectedLUNIdx("");
      setAdvertisedPortals([]);
      setPortalInput("");
      setPortalError("");
    }
    if (contextChanged || lunChanged) {
      setConfirmMode("none");
      setConfirmTyped("");
      setLeaseAck(false);
    }
    setDraft((prev) => ({
      ...prev,
      ...(contextChanged || lunChanged ? { lun: "", wwid: "" } : {}),
      ...(contextChanged
        ? { additional_portals: [], import_pool: null, import_filesystem: null, former_host: "" }
        : {}),
      ...("pool" in patch || "path" in patch ? { former_host: "" } : {}),
      ...("pool" in patch && patch.pool !== prev.import_pool?.name ? { import_pool: null } : {}),
      ...("path" in patch ? { import_filesystem: null } : {}),
      ...("kind" in patch && patch.kind !== prev.kind
        ? { username: "", password: "", domain: "" }
        : {}),
      ...patch,
    }));
  }

  function smbCredentialsPayload(d: RegisterDraft) {
    return {
      username: d.username,
      secret: d.password,
      ...(d.domain.trim() ? { domain: d.domain.trim() } : {}),
    };
  }

  const shareBrowser = useShareBrowser({
    api,
    clusterID: selectedClusterID,
    hostID: masterHostID,
    server: draft.server,
    credentials: smbCredentialsPayload(draft),
    onSelect: (kind, container, directory) =>
      patchDraft(
        kind === "smb"
          ? { share: container, directory }
          : { export: container, nfs_directory: directory },
      ),
  });

  // Local, ZFS and iSCSI discovery; NFS and SMB use shareBrowser.
  function makeDiscoveryBody() {
    return {
      request_id: crypto.randomUUID(),
      cluster_id: selectedClusterID,
      host_id: draft.kind === "iscsi" ? masterHostID : draft.host_id,
      kind: draft.kind,
      ...(draft.kind === "iscsi"
        ? { server: draft.portal.trim() }
        : draft.path
          ? { path: draft.path }
          : {}),
      ...(draft.kind === "local" || draft.kind === "zfs" ? { import: true } : {}),
    };
  }

  async function runDiscovery() {
    if (!draft.host_id && !masterHostID) {
      setError("Select a Core host before discovering storage.");
      return;
    }
    discoveryAbortRef.current?.abort();
    const abort = new AbortController();
    discoveryAbortRef.current = abort;
    setDiscovering(true);
    setError("");
    setDiscovery(null);
    if (draft.kind === "iscsi") {
      inspectAbortRef.current?.abort();
      setInspecting(false);
      setInspectedLUNs([]);
      setSelectedLUNIdx("");
      setDraft((prev) => ({ ...prev, lun: "", wwid: "" }));
    }
    try {
      const result = await apiRef.current<DiscoveryResponse>(
        "storage/discover",
        "POST",
        makeDiscoveryBody(),
        undefined,
        undefined,
        abort.signal,
      );
      if (!abort.signal.aborted) setDiscovery(result);
    } catch (e) {
      if (!abort.signal.aborted) setError((e as Error).message);
    } finally {
      if (discoveryAbortRef.current === abort) {
        discoveryAbortRef.current = null;
        setDiscovering(false);
      }
    }
  }

  async function runISCSIInspect(portalOverride?: string, targetOverride?: string) {
    const portal = (portalOverride ?? draft.portal).trim();
    const targetIQN = (targetOverride ?? draft.target_iqn).trim();
    if (!master || master.revoked || master.connection !== "fresh" || !portal || !targetIQN) return;
    inspectAbortRef.current?.abort();
    const abort = new AbortController();
    inspectAbortRef.current = abort;
    setInspecting(true);
    setInspectError("");
    setInspectedLUNs([]);
    setSelectedLUNIdx("");
    setDraft((prev) => ({ ...prev, lun: "", wwid: "" }));
    try {
      const result = await apiRef.current<DiscoveryResponse>(
        "storage/discover",
        "POST",
        {
          request_id: crypto.randomUUID(),
          cluster_id: selectedClusterID,
          host_id: master.id,
          kind: "iscsi",
          server: portal,
          target_iqn: targetIQN,
        },
        undefined,
        undefined,
        abort.signal,
      );
      if (abort.signal.aborted) return;
      if (result.status !== "succeeded") {
        setInspectError(
          result.error ||
            "Inspecting the LUN did not finish. Inspect the target again before initializing.",
        );
        return;
      }
      const luns = result.iscsi_luns || [];
      setInspectedLUNs(luns);
      if (result.error) {
        setInspectError(result.error);
      } else if (!luns.length) {
        setInspectError("Core reported no LUNs for this target. Check the target ACL and inspect again.");
      } else if (luns.length === 1 && !luns[0].error) {
        setSelectedLUNIdx("0");
        setDraft((prev) => ({
          ...prev,
          lun: String(luns[0].lun),
          wwid: luns[0].wwid || "",
        }));
      }
    } catch (e) {
      if (!abort.signal.aborted) setInspectError((e as Error).message);
    } finally {
      if (inspectAbortRef.current === abort) {
        inspectAbortRef.current = null;
        setInspecting(false);
      }
    }
  }

  async function sendIdempotentRegistration(body: Record<string, unknown>, isImport: boolean) {
    pendingInitRef.current = body;
    let reply: { operation_id?: string } | undefined;
    try {
      reply = await apiRef.current<{ operation_id?: string }>("storage", "POST", body);
    } catch (e) {
      const status = (e as Error & { status?: number }).status;
      if (status && status < 500 && status !== 408) {
        pendingInitRef.current = null;
        setInitUnknown(false);
        throw e;
      }
      setInitUnknown(true);
      throw new Error(
        isImport
          ? `It is not known whether the import started (${(e as Error).message}). Sending it again is safe; the storage is attached once and never erased.`
          : `It is not known whether initialization started (${(e as Error).message}). Sending it again is safe; the LUN is never formatted twice.`,
      );
    }
    pendingInitRef.current = null;
    setInitUnknown(false);
    const label = String(body.name || "storage");
    onNotify(
      isImport
        ? `Importing ${label}.`
        : `Initializing ${label}.`,
      "success",
    );
    return reply;
  }

  async function handleResendPending() {
    const body = pendingInitRef.current;
    if (!body || busy || unavailable || (body.import ? importWhy : eraseWhy)) return;
    setBusy(true);
    setError("");
    try {
      await sendIdempotentRegistration(body, Boolean(body.import));
      await reloadRef.current();
      onClose();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function executeSubmit(mode: "register" | "initialize" | "import") {
    if (busy || unavailable || initUnknown || pendingOperation) return;
    if (mode === "initialize" && (!storageReviewCurrent || !initializing || submitWhy)) return;
    if (mode === "import" && (!storageReviewCurrent || !importEnabled || importWhy ||
      !confirmMatches(confirmTyped, importExpected) || (leaseWarning && !leaseAck))) return;
    setBusy(true);
    setError("");
    try {
      const request_id = crypto.randomUUID();
      const registration = {
        name: draft.name.trim(),
        kind: draft.kind,
        ...(draft.kind === "local"
          ? { path: editTarget && defaultLocalStorage(editTarget) ? editTarget.path : draft.path.trim() }
          : { source: editTarget && draft.kind === "iscsi" ? editTarget.source : buildStorageSource(draft) }),
      };

      const credentials = sendingCredentials ? smbCredentialsPayload(draft) : undefined;
      if (credentials) setDraft((prev) => ({ ...prev, password: "" }));

      if (editTarget) {
        if (!storageOwnerFresh(editTarget, hosts)) {
          setError(storageBlockedReason(editTarget, hosts));
          return;
        }
        let credential_receipt = "";
        if (credentials) {
          const reply = await apiRef.current<{ receipt: string }>("storage/credentials", "POST", {
            request_id,
            cluster_id: selectedClusterID,
            host_id: draft.host_id,
            repository_id: editTarget.id,
            credentials,
          });
          credential_receipt = reply.receipt;
        }
        await apiRef.current(`storage/${encodeURIComponent(editTarget.id)}/update`, "POST", {
          request_id,
          cluster_id: selectedClusterID,
          host_id: draft.host_id,
          expected_generation: editTarget.generation,
          registration,
          ...(credential_receipt ? { credential_receipt } : {}),
        });
        onNotify(`Storage update submitted for ${registration.name}.`, "success");
      } else if (mode === "import") {
        let credential_receipt = "";
        if (credentials) {
          const reply = await apiRef.current<{ receipt: string }>("storage/credentials", "POST", {
            request_id: crypto.randomUUID(),
            registration_request_id: request_id,
            cluster_id: selectedClusterID,
            host_id: draft.host_id,
            credentials,
          });
          credential_receipt = reply.receipt;
        }
        const body: Record<string, unknown> = fileImport
          ? {
              request_id,
              cluster_id: selectedClusterID,
              host_id: draft.host_id,
              name: draft.name.trim(),
              kind: draft.kind,
              source: buildStorageSource(draft),
              ...(credential_receipt
                ? { credential_receipt, credential_request_id: request_id }
                : {}),
              import: { confirmation: confirmTyped },
            }
          : localImport
            ? {
                request_id,
                cluster_id: selectedClusterID,
                host_id: draft.host_id,
                name: draft.name.trim(),
                kind: draft.kind,
                ...(draft.kind === "zfs"
                  ? { source: { zfs: { pool: draft.pool.trim(), dataset: draft.dataset.trim(), mount_path: "" } } }
                  : draft.import_filesystem
                    ? {}
                    : { path: draft.path.trim() }),
                import: {
                  confirmation: confirmTyped,
                  ...(draft.import_filesystem ? { filesystem_uuid: draft.import_filesystem.uuid } : {}),
                  ...(formerHost ? { former_host_powered_off: true } : {}),
                },
              }
            : {
                request_id,
                cluster_id: selectedClusterID,
                host_id: draft.host_id,
                name: draft.name.trim(),
                kind: draft.kind,
                source: buildStorageSource(draft, importVolumeGroup),
                import: {
                  expected_size_bytes: selectedLUN!.size_bytes!,
                  confirmation: confirmTyped,
                },
              };
        const reply = await sendIdempotentRegistration(body, true);
        // Wait for the import, so what it found, or a refusal naming the former host, shows here.
        if (reply?.operation_id) {
          setPendingOperation(reply.operation_id);
          return;
        }
      } else {
        let credential_receipt = "";
        if (credentials) {
          const reply = await apiRef.current<{ receipt: string }>("storage/credentials", "POST", {
            request_id: crypto.randomUUID(),
            registration_request_id: request_id,
            cluster_id: selectedClusterID,
            host_id: draft.host_id,
            credentials,
          });
          credential_receipt = reply.receipt;
        }
        const body: Record<string, unknown> = {
          request_id,
          cluster_id: selectedClusterID,
          host_id: draft.host_id,
          ...registration,
          ...(credential_receipt ? { credential_receipt, credential_request_id: request_id } : {}),
        };
        if (mode === "initialize") {
          await sendIdempotentRegistration(
            {
              ...body,
              initialization: {
                expected_size_bytes: selectedLUN!.size_bytes!,
                confirmation: initExpected,
              },
            },
            false,
          );
        } else {
          const reply = await apiRef.current<{ operation_id?: string }>("storage", "POST", body);
          if (reply?.operation_id) {
            setHoldsNexData(false);
            setPendingOperation(reply.operation_id);
            return;
          }
          onNotify(
            `Registration requested for ${registration.name}.`,
            "success",
          );
        }
      }
      await reloadRef.current();
      onClose();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function handlePrimaryFormSubmit(e: FormEvent) {
    e.preventDefault();
    if (busy || unavailable || initUnknown || registerIssue || submitWhy) return;
    if (!editTarget && draft.kind === "iscsi") {
      if (!initializing) {
        setError("Inspect the target and select a valid LUN on a connected cluster master first.");
        return;
      }
      reviewStorage("initialize");
      return;
    }
    void executeSubmit("register");
  }

  const iscsiInspectUnsupported = Boolean(
    master && !master.capabilities?.includes("storage-iscsi-inspect-v1"),
  );
  const canInspectISCSI = Boolean(
    !unavailable &&
      master &&
      !master.revoked &&
      master.connection === "fresh" &&
      !iscsiInspectUnsupported &&
      draft.portal.trim() &&
      draft.target_iqn.trim(),
  );

  return (
    <>
      <Modal
        opened={opened && confirmMode === "none"}
        onClose={busy ? () => {} : onClose}
        title={editTarget ? `Edit storage · ${editTarget.name}` : "Register storage"}
        size="lg"
        radius="md"
        centered
        withCloseButton={!busy}
        closeOnClickOutside={!busy}
        closeOnEscape={!busy}
      >
        <form onSubmit={handlePrimaryFormSubmit} onPointerDownCapture={() => setSpotlight(false)}>
          <Stack gap="md">
            {error && (
              <InlineAlert tone="error">
                {error}
              </InlineAlert>
            )}

            {holdsNexData && (
              <InlineAlert tone="error" title="This storage already holds Nex data">
                <Text size="xs">
                  Another cluster or host used it, or this cluster detached it. Use Import existing data
                  below to keep what is on it. If none of it is needed, remove the .nex-recovery folder
                  from it and register it again.
                </Text>
              </InlineAlert>
            )}

            {initUnknown && (
              <InlineAlert tone="warn" title="Not sure the request arrived">
                <Stack gap="xs">
                  <Text size="xs">
                    Entries are locked so you do not start a second request for this LUN. Resend it
                    to find out what happened; it never runs twice.
                  </Text>
                  <Group>
                    <Button
                      size="xs"
                      color="orange"
                      loading={busy}
                      disabled={unavailable}
                      onClick={() => void handleResendPending()}
                    >
                      Resend the same request
                    </Button>
                  </Group>
                </Stack>
              </InlineAlert>
            )}

            {!editTarget && manageableClusters.length > 1 && (
              <Select
                label="Cluster"
                data={manageableClusters.map((c) => ({ value: c.id, label: c.name }))}
                value={selectedClusterID}
                onChange={(val) => {
                  if (val) setSelectedClusterID(val);
                }}
                disabled={busy || initUnknown}
                required
              />
            )}

            <TextInput
              label="Storage name"
              placeholder="e.g. nas-vmstore or san-lun0"
              maxLength={100}
              required
              value={draft.name}
              disabled={busy || initUnknown}
              onChange={(e) => patchDraft({ name: e.currentTarget.value })}
            />

            {renameOnly && editTarget ? (
              <InlineAlert tone="info">
                <Text size="xs">
                  {draft.kind === "iscsi"
                    ? "Shared iSCSI connection settings cannot be changed in place. You can rename this repository."
                    : "The host's default images directory cannot be changed. You can rename this repository."}
                </Text>
                <Code mt={4} fz="xs">
                  {storageSourceLabel(editTarget)}
                </Code>
              </InlineAlert>
            ) : (
              <>
                {!editTarget && (
                  <Box>
                    <Text size="xs" fw={600} mb={6}>
                      Storage type
                    </Text>
                    <Box style={{ overflowX: "auto", maxWidth: "100%" }}>
                      <SegmentedControl
                        fullWidth
                        style={{ minWidth: 420 }}
                        size="xs"
                        color="nexBlue"
                        value={draft.kind}
                        disabled={busy || initUnknown}
                        onChange={(val) =>
                          patchDraft({ kind: val as StorageKind, nfs_directory: "" })
                        }
                        data={[
                          { value: "nfs", label: "External NFS" },
                          { value: "iscsi", label: "Shared iSCSI" },
                          { value: "smb", label: "SMB3 Share" },
                          { value: "local", label: "Local Dir" },
                          { value: "zfs", label: "Existing ZFS" },
                        ]}
                      />
                    </Box>
                  </Box>
                )}

                {clusterAuthored ? (
                  <Text size="xs" c="dimmed">
                    Authored by cluster master{" "}
                    <Text span fw={600} style={{ color: "var(--nex-text)" }}>
                      {master?.hostname || "unavailable"}
                    </Text>
                    . Shared storage is recorded on the master and verified per host.
                  </Text>
                ) : (
                  <Select
                    label="Host"
                    description="Local and existing ZFS repositories remain assigned to one host and are never shared."
                    placeholder="Select an online host"
                    required
                    disabled={busy || Boolean(editTarget) || initUnknown}
                    value={draft.host_id}
                    onChange={(val) => patchDraft({ host_id: val || "" })}
                    data={activeHosts.map((h) => ({ value: h.id, label: h.hostname }))}
                  />
                )}

                {draft.kind === "local" && (
                  <Stack gap="xs">
                    <TextInput
                      label="Existing directory"
                      placeholder="/var/lib/libvirt/images"
                      required
                      disabled={busy || initUnknown}
                      readOnly={Boolean(editTarget && defaultLocalStorage(editTarget))}
                      value={draft.path}
                      onChange={(e) => patchDraft({ path: e.currentTarget.value })}
                    />
                    {!editTarget && (
                      <Group gap="xs">
                        <Button
                          type="button"
                          size="xs"
                          variant="light"
                          color="nexBlue"
                          leftSection={<IconSearch size={14} />}
                          loading={discovering}
                          disabled={busy || unavailable || !draft.host_id || Boolean(manageWhy)}
                          onClick={() => void runDiscovery()}
                        >
                          Discover safe existing sources
                        </Button>
                      </Group>
                    )}
                    {draft.import_filesystem && (
                      <InlineAlert tone="info">
                        <Group justify="space-between" wrap="nowrap" gap="xs" align="flex-start">
                          <Text size="xs">
                            Filesystem <Code fz="xs">{draft.import_filesystem.uuid}</Code> (
                            {localFilesystemLabel(draft.import_filesystem)}) is not mounted, so
                            Nex cannot tell yet whether it holds Nex data. Import existing data
                            mounts it and reads any recovery record on it.
                          </Text>
                          <Button
                            type="button"
                            size="compact-xs"
                            variant="subtle"
                            disabled={busy || initUnknown}
                            onClick={() => patchDraft({ path: "" })}
                          >
                            Clear
                          </Button>
                        </Group>
                      </InlineAlert>
                    )}
                  </Stack>
                )}

                {draft.kind === "nfs" && (
                  <Stack gap="xs">
                    <Group align="flex-end" gap="xs" wrap="wrap">
                      <TextInput
                        label="NFS server"
                        placeholder="nfs.example.test"
                        required
                        style={{ flex: "1 1 200px" }}
                        disabled={busy || initUnknown}
                        value={draft.server}
                        onChange={(e) => patchDraft({ server: e.currentTarget.value })}
                      />
                      <Button
                        type="button"
                        size="sm"
                        variant="light"
                        color="nexBlue"
                        leftSection={<IconFolderOpen size={14} />}
                        disabled={busy || !browseReady || !draft.server.trim() || initUnknown}
                        onClick={() => void shareBrowser.browse("nfs")}
                      >
                        Browse exports
                      </Button>
                    </Group>
                    <TextInput
                      label="Export path"
                      placeholder="/exports/vms"
                      required
                      disabled={busy || initUnknown}
                      value={draft.export}
                      onChange={(e) => patchDraft({ export: e.currentTarget.value })}
                    />
                    <TextInput
                      label="Existing directory within export (optional)"
                      placeholder="e.g. team/vms"
                      disabled={busy || initUnknown}
                      value={draft.nfs_directory}
                      onChange={(e) => patchDraft({ nfs_directory: e.currentTarget.value })}
                    />
                  </Stack>
                )}

                {draft.kind === "smb" && (
                  <Stack gap="xs">
                    <TextInput
                      label="SMB server"
                      placeholder="files.example.test"
                      required
                      disabled={busy || initUnknown}
                      value={draft.server}
                      onChange={(e) => patchDraft({ server: e.currentTarget.value })}
                    />
                    {editTarget && (
                      <Checkbox
                        label="Rotate stored SMB credentials"
                        checked={changeCredentials}
                        disabled={busy}
                        onChange={(e) => {
                          const next = e.currentTarget.checked;
                          setChangeCredentials(next);
                          if (!next) patchDraft({ username: "", password: "", domain: "" });
                        }}
                      />
                    )}
                    {(!editTarget || changeCredentials) && (
                      <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="xs">
                        <TextInput
                          label="Account"
                          placeholder="nex-vm"
                          required
                          disabled={busy || initUnknown}
                          value={draft.username}
                          onChange={(e) => patchDraft({ username: e.currentTarget.value })}
                        />
                        <TextInput
                          label="Password"
                          type="password"
                          autoComplete="new-password"
                          required
                          disabled={busy || initUnknown}
                          value={draft.password}
                          onChange={(e) => patchDraft({ password: e.currentTarget.value })}
                        />
                        <TextInput
                          label="Domain (optional)"
                          placeholder="Leave blank for local accounts"
                          disabled={busy || initUnknown}
                          value={draft.domain}
                          onChange={(e) => patchDraft({ domain: e.currentTarget.value })}
                        />
                        <Box style={{ display: "flex", alignItems: "flex-end" }}>
                          <Button
                            type="button"
                            size="sm"
                            variant="light"
                            color="nexBlue"
                            fullWidth
                            leftSection={<IconFolderOpen size={14} />}
                            disabled={
                              busy ||
                              !browseReady ||
                              !draft.server.trim() ||
                              !draft.username.trim() ||
                              !draft.password
                            }
                            onClick={() => void shareBrowser.browse("smb")}
                          >
                            Browse shared folders
                          </Button>
                        </Box>
                      </SimpleGrid>
                    )}
                    <TextInput
                      label="Share"
                      placeholder="vms"
                      required
                      disabled={busy || initUnknown}
                      value={draft.share}
                      onChange={(e) => patchDraft({ share: e.currentTarget.value })}
                    />
                    {draft.directory && (
                      <Text size="xs" c="dimmed">
                        Selected subfolder: <Code fz="xs">{draft.directory}</Code>
                      </Text>
                    )}
                  </Stack>
                )}

                {draft.kind === "zfs" && (
                  <Stack gap="xs">
                    <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="xs">
                      <TextInput
                        label="Imported pool"
                        placeholder="tank"
                        required
                        disabled={busy || initUnknown}
                        value={draft.pool}
                        onChange={(e) => patchDraft({ pool: e.currentTarget.value })}
                      />
                      <TextInput
                        label="Existing dataset"
                        placeholder="vms"
                        required
                        disabled={busy || initUnknown}
                        value={draft.dataset}
                        onChange={(e) => patchDraft({ dataset: e.currentTarget.value })}
                      />
                    </SimpleGrid>
                    <TextInput
                      label="Reported mount point"
                      placeholder="/tank/vms"
                      required
                      disabled={busy || initUnknown}
                      value={draft.path}
                      onChange={(e) => patchDraft({ path: e.currentTarget.value })}
                    />
                    <Text size="xs" c="dimmed">
                      Uses an already imported and mounted filesystem dataset. Never modifies ZFS
                      pool properties.
                    </Text>
                    {!editTarget && (
                      <Group>
                        <Button
                          type="button"
                          size="xs"
                          variant="light"
                          color="nexBlue"
                          leftSection={<IconSearch size={14} />}
                          loading={discovering}
                          disabled={busy || unavailable || !draft.host_id || Boolean(manageWhy)}
                          onClick={() => void runDiscovery()}
                        >
                          Discover existing ZFS datasets
                        </Button>
                      </Group>
                    )}
                    {draft.import_pool && (
                      <InlineAlert tone={poolHost ? "warn" : "info"}>
                        <Text size="xs">
                          Pool <Code fz="xs">{draft.import_pool.name}</Code> is not imported on
                          this host. Use Import existing data to import it and keep its data.
                          {poolHost && ` It was last used by ${poolHost}.`}
                        </Text>
                      </InlineAlert>
                    )}
                  </Stack>
                )}

                {/* Shared iSCSI uses shared LVM and sanlock. */}
                {draft.kind === "iscsi" && (
                  <Stack gap="xs">
                    {(!master || master.revoked || master.connection !== "fresh") && (
                      <InlineAlert tone="warn">
                        Reconnect the cluster master before discovering or initializing iSCSI
                        storage.
                      </InlineAlert>
                    )}
                    {!initializeSupported && master && master.connection === "fresh" && (
                      <InlineAlert tone="warn">
                        The cluster master has not finished enabling shared iSCSI LVM + sanlock
                        support.
                      </InlineAlert>
                    )}
                    {initiatorIQNs.length > 0 && (
                      <Paper p="xs" radius="md" withBorder>
                        <Text size="xs" fw={600} mb={4}>
                          Host initiator IQNs (for SAN ACLs)
                        </Text>
                        <Stack gap={4}>
                          {initiatorIQNs.map(({ host, iqn }) => (
                            <Group key={host.id} justify="space-between" wrap="nowrap" gap="xs">
                              <Text size="xs" truncate>
                                <Text span fw={600}>
                                  {host.hostname}:
                                </Text>{" "}
                                <Code fz="xs">{iqn}</Code>
                              </Text>
                              <CopyButton value={iqn} timeout={1800}>
                                {({ copied, copy }) => (
                                  <Tooltip label={copied ? "Copied" : "Copy IQN"} withArrow>
                                    <ActionIcon
                                      type="button"
                                      size="xs"
                                      variant="subtle"
                                      color={copied ? "teal" : "gray"}
                                      aria-label={
                                        copied
                                          ? `Copied IQN for ${host.hostname}`
                                          : `Copy IQN for ${host.hostname}`
                                      }
                                      onClick={copy}
                                    >
                                      {copied ? (
                                        <IconSuccess size={14} aria-hidden="true" />
                                      ) : (
                                        <IconCopy size={14} aria-hidden="true" />
                                      )}
                                    </ActionIcon>
                                  </Tooltip>
                                )}
                              </CopyButton>
                            </Group>
                          ))}
                        </Stack>
                      </Paper>
                    )}

                    <Group align="flex-end" gap="xs" wrap="wrap">
                      <TextInput
                        label="Target portal"
                        description="Defaults to port 3260 if omitted."
                        placeholder="storage.example.test:3260"
                        required
                        style={{ flex: "1 1 200px" }}
                        disabled={busy || initUnknown}
                        value={draft.portal}
                        onChange={(e) => patchDraft({ portal: e.currentTarget.value })}
                      />
                      <Button
                        type="button"
                        size="sm"
                        variant="light"
                        color="nexBlue"
                        leftSection={<IconSearch size={14} />}
                        loading={discovering}
                        disabled={busy || !browseReady || !draft.portal.trim() || initUnknown}
                        onClick={() => void runDiscovery()}
                      >
                        Discover targets
                      </Button>
                    </Group>

                    <Group align="flex-end" gap="xs" wrap="wrap">
                      <TextInput
                        label="Target IQN"
                        placeholder="iqn.2026-01.example.test:vm-storage"
                        required
                        style={{ flex: "1 1 200px" }}
                        disabled={busy || initUnknown}
                        value={draft.target_iqn}
                        onChange={(e) => patchDraft({ target_iqn: e.currentTarget.value })}
                      />
                      <Button
                        type="button"
                        size="sm"
                        variant="light"
                        color="nexBlue"
                        loading={inspecting}
                        disabled={busy || !canInspectISCSI || initUnknown}
                        onClick={() => void runISCSIInspect()}
                      >
                        Inspect LUNs
                      </Button>
                    </Group>

                    {iscsiInspectUnsupported && (
                      <Text size="xs" c="orange">
                        The cluster master cannot inspect iSCSI LUNs, which is required before
                        initialization.
                      </Text>
                    )}

                    {inspectError && (
                      <InlineAlert tone="warn">
                        {inspectError}
                      </InlineAlert>
                    )}

                    {inspectedLUNs.length > 0 && (
                      <Paper p="sm" radius="md" withBorder>
                        <Stack gap="xs">
                          <Text size="xs" fw={600}>
                            Inspected LUNs (read-only)
                          </Text>
                          {(inspectedLUNs.length > 1 || Boolean(inspectedLUNs[0].error)) && (
                            <Select
                              label="Select LUN"
                              placeholder="Choose a LUN"
                              value={selectedLUNIdx || null}
                              onChange={(val) => {
                                const idx = val ?? "";
                                setSelectedLUNIdx(idx);
                                const lun = idx !== "" ? inspectedLUNs[Number(idx)] : undefined;
                                setDraft((prev) => ({
                                  ...prev,
                                  lun: lun ? String(lun.lun) : "",
                                  wwid: lun?.wwid || "",
                                }));
                              }}
                              data={inspectedLUNs.map((lun, index) => ({
                                value: String(index),
                                label: `LUN ${lun.lun}${lun.volume_group ? ` · existing Nex VG ${lun.volume_group}` : lun.filesystem_type ? ` · ${lun.filesystem_type}` : " · blank / no filesystem"}${lun.size_bytes ? ` (${formatBytes(lun.size_bytes)})` : ""}`,
                              }))}
                            />
                          )}
                          {inspectedLUNs.map((lun) => (
                            <Box key={lun.lun}>
                              <Text size="xs">
                                <Text span fw={600}>
                                  LUN {lun.lun}:
                                </Text>{" "}
                                {iscsiLUNDetails(lun)}
                              </Text>
                              {lun.wwid && (
                                <Text size="xs" c="dimmed">
                                  WWID: <Code fz="xs">{lun.wwid}</Code>
                                </Text>
                              )}
                            </Box>
                          ))}
                        </Stack>
                      </Paper>
                    )}

                    {!editTarget && inspectedLUNs.length > 0 && (multipathSupported ? (
                      <Paper p="sm" radius="md" withBorder>
                        <Stack gap="xs">
                          <Box>
                            <Text size="xs" fw={600}>
                              Paths
                            </Text>
                            <Text size="xs" c="dimmed">
                              Main path: {primaryPortal}. Add other portals of this target so one
                              failed NIC, cable or switch does not stop VM disks. Up to{" "}
                              {MAX_ADDITIONAL_PORTALS} more.
                            </Text>
                          </Box>
                          {pathChoices.map((portal) => {
                            const checked = draft.additional_portals.includes(portal);
                            return (
                              <Checkbox
                                key={portal}
                                size="xs"
                                label={portal}
                                checked={checked}
                                disabled={
                                  busy ||
                                  initUnknown ||
                                  (!checked && draft.additional_portals.length >= MAX_ADDITIONAL_PORTALS)
                                }
                                onChange={(e) => setPath(portal, e.currentTarget.checked)}
                              />
                            );
                          })}
                          <Group align="flex-start" gap="xs" wrap="wrap">
                            <TextInput
                              size="xs"
                              aria-label="Portal to add"
                              placeholder="storage-b.example.test:3260"
                              style={{ flex: "1 1 200px" }}
                              disabled={busy || initUnknown}
                              value={portalInput}
                              error={portalError || undefined}
                              onChange={(e) => {
                                setPortalInput(e.currentTarget.value);
                                setPortalError("");
                              }}
                              onKeyDown={(e) => {
                                if (e.key === "Enter") {
                                  e.preventDefault();
                                  addPortal();
                                }
                              }}
                            />
                            <Button
                              type="button"
                              size="xs"
                              variant="light"
                              color="nexBlue"
                              disabled={busy || initUnknown || !portalInput.trim()}
                              onClick={addPortal}
                            >
                              Add portal
                            </Button>
                          </Group>
                        </Stack>
                      </Paper>
                    ) : (
                      <Text size="xs" c="dimmed">
                        More than one path needs multipath tools on the cluster master.
                      </Text>
                    ))}

                    {importVolumeGroup && (
                      <InlineAlert tone="info">
                        <Text size="xs">
                          This LUN already holds Nex shared LVM volume group{" "}
                          <Code fz="xs">{importVolumeGroup}</Code>.{" "}
                          {importRegistered
                            ? "It is already registered in this cluster."
                            : "Choose Import existing data to preserve its VM disks, or Initialize (erase) to format it clean."}
                        </Text>
                      </InlineAlert>
                    )}

                    <Text size="xs" c="dimmed">
                      Shared iSCSI uses shared LVM with sanlock locks (thick-provisioned VM disks
                      only; ISO images require a file-backed repository).
                    </Text>
                  </Stack>
                )}

                {shareBrowser.panel}

                {/* Discovery Results (Local / ZFS / iSCSI Targets) */}
                {discovery && (
                  <Paper p="sm" radius="md" withBorder>
                    <Stack gap="xs">
                      <Group justify="space-between">
                        <Text size="xs" fw={600}>
                          Discovered candidates
                        </Text>
                        <Button
                          type="button"
                          size="compact-xs"
                          variant="subtle"
                          onClick={() => setDiscovery(null)}
                        >
                          Dismiss
                        </Button>
                      </Group>
                      {discovery.candidates && discovery.candidates.length > 0 ? (
                        <Stack gap={4}>
                          {discovery.candidates.map((cand, idx) => {
                            const label =
                              cand.zfs_pool?.name ||
                              cand.filesystem?.uuid ||
                              cand.source?.iscsi?.target_iqn ||
                              cand.path ||
                              (cand.source?.zfs
                                ? `${cand.source.zfs.pool}/${cand.source.zfs.dataset}`
                                : "Candidate");
                            return (
                              <Group key={idx} justify="space-between" wrap="wrap" gap="xs">
                                <Group gap={6} wrap="wrap" style={{ minWidth: 0 }}>
                                  <Code fz="xs">{label}</Code>
                                  {cand.filesystem && (
                                    <Text size="xs" c="dimmed">
                                      {localFilesystemLabel(cand.filesystem)}
                                    </Text>
                                  )}
                                  {cand.zfs_pool && (
                                    <Badge size="xs" variant="light" color="gray">
                                      Not imported{cand.zfs_pool.state ? ` · ${cand.zfs_pool.state}` : ""}
                                    </Badge>
                                  )}
                                  {poolFormerHost(cand.zfs_pool, draftHost?.hostname) && (
                                    <Badge size="xs" variant="light" color="orange">
                                      Last used by {poolFormerHost(cand.zfs_pool, draftHost?.hostname)}
                                    </Badge>
                                  )}
                                  {cand.zfs_pool?.nex_repository_id && (
                                    <Badge size="xs" variant="light" color="teal">
                                      Nex storage
                                    </Badge>
                                  )}
                                  {cand.filesystem && (
                                    <Badge size="xs" variant="light" color="gray">
                                      Not mounted · Nex data unknown
                                    </Badge>
                                  )}
                                  {cand.recovery_record && (
                                    <Badge size="xs" variant="light" color="teal">
                                      Holds a recovery record
                                    </Badge>
                                  )}
                                </Group>
                                <Button
                                  type="button"
                                  size="compact-xs"
                                  variant="light"
                                  color="nexBlue"
                                  onClick={() => {
                                    const s = cand.source;
                                    if (s?.iscsi) {
                                      patchDraft({
                                        kind: "iscsi",
                                        portal: s.iscsi.portal,
                                        target_iqn: s.iscsi.target_iqn,
                                      });
                                      setAdvertisedPortals(cand.advertised_portals || []);
                                      void runISCSIInspect(s.iscsi.portal, s.iscsi.target_iqn);
                                    } else if (cand.zfs_pool) {
                                      patchDraft({
                                        pool: cand.zfs_pool.name,
                                        dataset: "",
                                        path: "",
                                        import_pool: cand.zfs_pool,
                                      });
                                    } else if (cand.filesystem) {
                                      patchDraft({ path: "", import_filesystem: cand.filesystem });
                                    } else if (s?.zfs) {
                                      patchDraft({
                                        kind: "zfs",
                                        pool: s.zfs.pool,
                                        dataset: s.zfs.dataset,
                                        path: s.zfs.mount_path,
                                      });
                                    } else if (cand.path) {
                                      patchDraft({ path: cand.path });
                                    }
                                    setDiscovery(null);
                                  }}
                                >
                                  Select
                                </Button>
                              </Group>
                            );
                          })}
                        </Stack>
                      ) : (
                        <Text size="xs" c="dimmed">
                          {discovery.error || "Nothing new to add was found."}
                        </Text>
                      )}
                    </Stack>
                  </Paper>
                )}
              </>
            )}

            <Divider />

            <Group justify="space-between" wrap="wrap" gap="xs">
              <Group gap="xs">
                {!editTarget && (importVolumeGroup || fileImport || localImport) && (
                  <Box className={spotlight ? "nex-import-spotlight" : undefined}>
                    {spotlight && (
                      <div className="nex-import-callout" role="status">
                        <Text size="sm" fw={700} c="teal">Your data is on this storage</Text>
                        <Text size="xs">
                          {draft.kind === "smb"
                            ? "Enter the password again, then import it. Nothing is erased."
                            : "Import it to keep it. Nothing is erased."}
                        </Text>
                        <IconArrowDown className="nex-import-callout-arrow" size={22} aria-hidden />
                      </div>
                    )}
                    <Tooltip
                      label={
                        importWhy ||
                        (!draftHostFresh
                          ? clusterAuthored
                            ? "Reconnect the cluster master before importing existing storage."
                            : "Choose a connected host before importing existing storage."
                          : !importEnabled
                            ? "This volume group is already added, or the cluster master cannot use shared iSCSI storage."
                            : "Attach existing Nex storage without erasing its data")
                      }
                      withArrow
                    >
                      <Button
                        type="button"
                        size="xs"
                        variant="light"
                        color="teal"
                        disabled={
                          busy ||
                          Boolean(pendingOperation) ||
                          unavailable ||
                          initUnknown ||
                          !importEnabled ||
                          !draftHostFresh ||
                          !draft.name.trim() ||
                          Boolean(importWhy)
                        }
                        onClick={() => reviewStorage("import")}
                      >
                        Import existing data…
                      </Button>
                    </Tooltip>
                  </Box>
                )}
              </Group>

              <Group gap="xs">
                <Button type="button" variant="default" disabled={busy} onClick={onClose}>
                  Cancel
                </Button>
                {registerIssue && (
                  <Text size="xs" c="dimmed">
                    {registerIssue}
                  </Text>
                )}
                <Tooltip label={submitWhy || undefined} disabled={!submitWhy} withArrow>
                  <Button
                    type="submit"
                    color={importVolumeGroup ? "red" : "nexBlue"}
                    loading={busy || Boolean(pendingOperation)}
                    disabled={
                      busy ||
                      Boolean(pendingOperation) ||
                      unavailable ||
                      initUnknown ||
                      !draft.name.trim() ||
                      (!editTarget && draft.kind === "iscsi" && !initializing) ||
                      (!renameOnly && !activeHosts.length) ||
                      Boolean(registerIssue || submitWhy)
                    }
                  >
                    {editTarget
                      ? renameOnly
                        ? "Rename storage"
                        : "Update storage"
                      : initializing
                        ? importVolumeGroup
                          ? "Initialize (erase)…"
                          : "Review initialization…"
                        : "Register storage"}
                  </Button>
                </Tooltip>
              </Group>
            </Group>
          </Stack>
        </form>
      </Modal>

      {/* Exact-target confirmation for iSCSI LUN Initialization (erase + shared LVM) */}
      <ConfirmModal
        opened={opened && confirmMode === "initialize"}
        onClose={() => setConfirmMode("none")}
        onConfirm={() => executeSubmit("initialize")}
        title="Initialize iSCSI LUN for shared LVM?"
        targetName={initExpected}
        targetNoun="initialization confirmation"
        confirmLabel="Erase LUN & initialize shared LVM"
        confirmColor="red"
        busy={busy}
        disabled={unavailable || !storageReviewCurrent || !initializing || Boolean(submitWhy)}
        error={!storageReviewCurrent ? "The storage target changed. Review it again before continuing." : error || undefined}
        description={
          <Stack gap="xs">
            <Text size="sm">
              This permanently erases the selected LUN and creates a Nex shared LVM volume group
              with sanlock locking across this cluster.
            </Text>
            {iscsiExistingDataWarning(selectedLUN) && (
              <InlineAlert tone="error">
                {iscsiExistingDataWarning(selectedLUN)}
              </InlineAlert>
            )}
            <Paper p="xs" radius="sm" withBorder>
              <Stack gap={2}>
                <Text size="xs">
                  <Text span fw={600}>{iscsiPaths.length > 1 ? "Paths:" : "Portal:"}</Text>{" "}
                  {iscsiPaths.join(", ")}
                </Text>
                <Text size="xs">
                  <Text span fw={600}>Target IQN:</Text> <Code fz="xs">{draft.target_iqn}</Code>
                </Text>
                <Text size="xs">
                  <Text span fw={600}>LUN / WWID:</Text> LUN {draft.lun} ·{" "}
                  <Code fz="xs">{draft.wwid}</Code>
                </Text>
                <Text size="xs">
                  <Text span fw={600}>Inspected capacity:</Text>{" "}
                  {selectedLUN?.size_bytes ? formatBytes(selectedLUN.size_bytes) : "Unknown"}
                </Text>
              </Stack>
            </Paper>
          </Stack>
        }
      />

      {/* Exact-target confirmation for Importing existing storage (NFS/SMB/iSCSI/Local/ZFS) */}
      <Modal
        opened={opened && confirmMode === "import"}
        onClose={busy ? () => {} : () => setConfirmMode("none")}
        title={fileImport || localImport ? "Import existing storage?" : "Import existing iSCSI shared storage?"}
        centered
        radius="md"
        withCloseButton={!busy}
        closeOnClickOutside={!busy}
        closeOnEscape={!busy}
      >
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (confirmMatches(confirmTyped, importExpected) && (!leaseWarning || leaseAck)) {
              void executeSubmit("import");
            }
          }}
        >
          <Stack gap="md">
            <Text size="sm" c="dimmed">
              {fileImport || localImport
                ? "Nex keeps all files untouched, reads the recovery record, and restores repository identity. Recorded VMs stay stopped until you import them."
                : "Nex keeps all data on this LUN untouched and attaches its existing shared LVM volume group. Recorded VMs stay stopped."}
            </Text>

            {localImport && (
              <Text size="xs">
                <Text span fw={600}>Host:</Text> {draftHost?.hostname || draft.host_id}
                {draft.import_filesystem
                  ? ". Nex mounts the filesystem there first."
                  : draft.import_pool
                    ? ". Nex imports the pool there first."
                    : ""}
              </Text>
            )}

            {!fileImport && !localImport && (
              <Text size="xs">
                <Text span fw={600}>{iscsiPaths.length > 1 ? "Paths:" : "Portal:"}</Text>{" "}
                {iscsiPaths.join(", ")}
              </Text>
            )}

            {leaseWarning && (
              <InlineAlert tone="warn" role="alert">
                <Stack gap="xs">
                  <Text size="xs" fw={600}>
                    {leaseWarning}
                  </Text>
                  <Checkbox
                    size="xs"
                    label={
                      formerHost
                        ? `I confirm ${formerHost} is powered off`
                        : "I understand the risk and confirm no other host is using this LUN"
                    }
                    checked={leaseAck}
                    disabled={busy}
                    onChange={(e) => setLeaseAck(e.currentTarget.checked)}
                  />
                </Stack>
              </InlineAlert>
            )}

            <Stack gap={6}>
              <Group gap="xs" align="center">
                <Text size="xs" fw={600}>
                  Type exact confirmation:
                </Text>
                <Code fz="xs">{importExpected}</Code>
                <CopyButton value={importExpected} timeout={1800}>
                  {({ copied, copy }) => (
                    <ActionIcon
                      type="button"
                      variant="subtle"
                      size="sm"
                      color={copied ? "teal" : "gray"}
                      aria-label={copied ? "Copied confirmation" : "Copy confirmation"}
                      onClick={copy}
                    >
                      {copied ? (
                        <IconSuccess size={14} aria-hidden="true" />
                      ) : (
                        <IconCopy size={14} aria-hidden="true" />
                      )}
                    </ActionIcon>
                  )}
                </CopyButton>
              </Group>
              <TextInput
                aria-label={`Type ${importExpected} to confirm`}
                value={confirmTyped}
                onChange={(e) => setConfirmTyped(e.currentTarget.value)}
                placeholder={importExpected}
                autoComplete="off"
                spellCheck={false}
                disabled={busy}
              />
            </Stack>

            {error && (
              <InlineAlert tone="error">
                {error}
              </InlineAlert>
            )}

            <Group justify="flex-end" gap="sm">
              <Button
                type="button"
                variant="default"
                disabled={busy}
                onClick={() => setConfirmMode("none")}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                color="nexBlue"
                loading={busy || Boolean(pendingOperation)}
                disabled={
                  busy ||
                  Boolean(pendingOperation) ||
                  unavailable ||
                  !storageReviewCurrent ||
                  !importEnabled ||
                  !confirmMatches(confirmTyped, importExpected) ||
                  Boolean(leaseWarning && !leaseAck) ||
                  Boolean(importWhy)
                }
              >
                Import and register
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </>
  );
}

// ZFS pool creation and disk erase confirmation

type ChosenZFSDisk = {
  host_id: string;
  device: ZFSDevice;
  confirmation: string;
  spare?: boolean;
};

export type CreateZFSPoolModalProps = {
  opened: boolean;
  onClose: () => void;
  clusters: Cluster[];
  defaultClusterID: string;
  hosts: Host[];
  access: Access;
  api: API;
  reload: () => Promise<void>;
  unavailable: boolean;
  onNotify: (message: string, tone?: "info" | "success" | "warning" | "error") => void;
  repositoryID?: string;
  initialName?: string;
  initialHostID?: string;
  excludeHostIDs?: string[];
};

export function CreateZFSPoolModal({
  opened,
  onClose,
  clusters,
  defaultClusterID,
  hosts,
  access,
  api,
  reload,
  unavailable,
  onNotify,
  repositoryID = "",
  initialName = "",
  initialHostID = "",
  excludeHostIDs = [],
}: CreateZFSPoolModalProps) {
  const apiRef = useRef(api);
  apiRef.current = api;
  const reloadRef = useRef(reload);
  reloadRef.current = reload;

  const eligibleClusters = useMemo(
    () =>
      clusters.filter((c) => {
        const p = { cluster_id: c.id, site_id: c.site_id };
        return allows(access, "storage.manage", p) && allows(access, "storage.erase", p);
      }),
    [clusters, access],
  );

  const [selectedClusterID, setSelectedClusterID] = useState(defaultClusterID);
  const [step, setStep] = useState<0 | 1>(0);
  const [name, setName] = useState(initialName);
  const [hostIDs, setHostIDs] = useState<string[]>([]);
  const [devices, setDevices] = useState<Record<string, ZFSDevice[]>>({});
  const [deviceErrors, setDeviceErrors] = useState<Record<string, string>>({});
  const [selections, setSelections] = useState<Record<string, ChosenZFSDisk>>({});
  const [layouts, setLayouts] = useState<Record<string, string>>({});
  const [poolConfirmTyped, setPoolConfirmTyped] = useState("");
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [expandedBlocked, setExpandedBlocked] = useState<Record<string, boolean>>({});

  const discoveryAbort = useRef<AbortController | null>(null);
  const requestIDRef = useRef("");
  const submittedSigRef = useRef("");

  const clusterHosts = useMemo(
    () => hosts.filter((h) => h.cluster_id === selectedClusterID && !h.revoked),
    [hosts, selectedClusterID],
  );

  const liveHosts = useMemo(
    () =>
      clusterHosts.filter(
        (h) =>
          h.connection === "fresh" &&
          !excludeHostIDs.includes(h.id) &&
          (!repositoryID || h.id === initialHostID),
      ),
    [clusterHosts, excludeHostIDs, repositoryID, initialHostID],
  );

  const [eligibleHosts, setEligibleHosts] = useState<Host[]>([]);
  const [discoveredScope, setDiscoveredScope] = useState("");
  const [reviewScope, setReviewScope] = useState("");
  const discoveryScope = JSON.stringify([
    selectedClusterID, repositoryID, initialName, initialHostID,
    eligibleClusters.find((c) => c.id === selectedClusterID)?.master_host_id || "",
    liveHosts.map((h) => h.id).sort(),
  ]);
  const activeScope = useRef("");
  activeScope.current = opened && !unavailable ? discoveryScope : "";
  useEffect(() => () => { activeScope.current = ""; }, []);
  const discoveryCurrent = Boolean(activeScope.current && discoveredScope === activeScope.current);

  async function discoverDisks(targetClusterID: string, targets: Host[], resetHosts = false) {
    discoveryAbort.current?.abort();
    const controller = new AbortController();
    discoveryAbort.current = controller;
    const { signal } = controller;
    setEligibleHosts(targets);
    setDiscoveredScope(discoveryScope);
    setHostIDs((prev) => targets.filter((h) => resetHosts || prev.includes(h.id)).map((h) => h.id));
    setReviewScope("");
    setPoolConfirmTyped("");
    setStep(0);
    setLoading(true);
    setError("");
    setDevices({});
    setDeviceErrors({});
    setSelections({});
    if (!targets.length) {
      setLoading(false);
      setError("No connected host in this cluster supports ZFS pool provisioning.");
      return;
    }
    await Promise.allSettled(
      targets.map(async (host) => {
        try {
          const result = await apiRef.current<DiscoveryResponse>("storage/discover", "POST", {
            request_id: crypto.randomUUID(),
            cluster_id: targetClusterID,
            host_id: host.id,
            kind: "zfs-device",
          }, undefined, undefined, signal);
          if (result.status !== "succeeded") {
            throw new Error(result.error || "Core could not list disks.");
          }
          const found =
            result.candidates?.flatMap((c) => (c.device ? [c.device] : [])) || [];
          if (!signal.aborted) {
            setDevices((prev) => ({ ...prev, [host.id]: found }));
          }
        } catch (e) {
          if (!signal.aborted) {
            setDeviceErrors((prev) => ({ ...prev, [host.id]: (e as Error).message }));
          }
        }
      }),
    );
    if (!signal.aborted) setLoading(false);
  }

  // Reset on open so SSE updates and polls preserve ZFS wizard progress and the request ID.
  const zfsWasOpenedRef = useRef(false);
  useEffect(() => {
    if (!opened) {
      zfsWasOpenedRef.current = false;
      return;
    }
    if (zfsWasOpenedRef.current) return;
    zfsWasOpenedRef.current = true;
    const cid = repositoryID || eligibleClusters.some((c) => c.id === defaultClusterID)
      ? defaultClusterID
      : eligibleClusters[0]?.id || "";
    setSelectedClusterID(cid);
    setStep(0);
    setName(initialName);
    setLayouts({});
    setPoolConfirmTyped("");
    setError("");
    requestIDRef.current = "";
    submittedSigRef.current = "";
  }, [opened, defaultClusterID, initialName, clusters, eligibleClusters]);

  useEffect(() => {
    if (!opened || !selectedClusterID) return;
    void discoverDisks(selectedClusterID, liveHosts, true);
    return () => discoveryAbort.current?.abort();
  }, [opened, selectedClusterID, repositoryID, initialHostID]);

  useEffect(() => {
    if (step !== 1 || reviewScope === activeScope.current) return;
    setReviewScope("");
    setPoolConfirmTyped("");
    setSelections((prev) => Object.fromEntries(
      Object.entries(prev).map(([key, item]) => [key, { ...item, confirmation: "" }]),
    ));
    setError("The available hosts or the cluster master changed. Refresh disks and check the selection again.");
    setStep(0);
  }, [discoveryScope, unavailable, step, reviewScope]);

  const selectedHosts = eligibleHosts.filter((h) => hostIDs.includes(h.id));
  const selected = Object.values(selections);
  const needsErase = selected.filter((item) => zfsDirty(item.device));
  const scope = zfsScope(selectedHosts.length, eligibleHosts.length, Boolean(repositoryID));

  const countFor = (hostID: string) =>
    selected.filter((item) => item.host_id === hostID && !item.spare).length;
  const sparesFor = (hostID: string) =>
    selected.filter((item) => item.host_id === hostID && item.spare).length;

  function toggleHost(host: Host, checked: boolean) {
    setHostIDs((prev) => (checked ? [...prev, host.id] : prev.filter((id) => id !== host.id)));
    if (!checked) {
      setSelections((prev) =>
        Object.fromEntries(Object.entries(prev).filter(([, item]) => item.host_id !== host.id)),
      );
    }
  }

  function toggleDisk(host: Host, device: ZFSDevice, checked: boolean) {
    const key = `${host.id}\n${device.by_id}`;
    setSelections((prev) => {
      const next = { ...prev };
      if (checked) {
        next[key] = { host_id: host.id, device, confirmation: "" };
      } else {
        delete next[key];
      }
      const dataCount = Object.values(next).filter(
        (item) => item.host_id === host.id && !item.spare,
      ).length;
      if (dataCount < 2) {
        for (const [k, item] of Object.entries(next)) {
          if (item.host_id === host.id && item.spare) {
            next[k] = { ...item, spare: false };
          }
        }
      }
      return next;
    });
    setError("");
  }

  function toggleSpare(host: Host, device: ZFSDevice, checked: boolean) {
    if (checked && countFor(host.id) < 3) {
      setError(
        `Keep at least two data disks on ${host.hostname} before holding a disk back as a hot spare.`,
      );
      return;
    }
    setError("");
    const key = `${host.id}\n${device.by_id}`;
    setSelections((prev) => ({
      ...prev,
      [key]: { ...prev[key], spare: checked },
    }));
  }

  function autofillAllBlankDisks(host: Host) {
    const usable = (devices[host.id] || []).filter(zfsDeviceUsable).sort(zfsDiskOrder);
    const blankOnly = usable.filter((d) => !zfsDirty(d));
    const toSelect = blankOnly.length ? blankOnly : usable;
    setSelections((prev) => {
      const next = { ...prev };
      for (const device of toSelect) {
        const key = `${host.id}\n${device.by_id}`;
        if (!next[key]) next[key] = { host_id: host.id, device, confirmation: "" };
      }
      return next;
    });
    setError("");
  }

  function goToConfirm(e: FormEvent) {
    e.preventDefault();
    if (loading || !discoveryCurrent) {
      setError("Refresh disks to review current host eligibility.");
      return;
    }
    if (!name.trim()) {
      setError("Enter a storage pool name.");
      return;
    }
    if (!selected.length) {
      setError("Select at least one disk to build a ZFS pool.");
      return;
    }
    const spareOnly = selectedHosts.filter((h) => sparesFor(h.id) && !countFor(h.id));
    if (spareOnly.length) {
      setError(
        `Select at least one data disk on ${spareOnly.map((h) => h.hostname).join(", ")}.`,
      );
      return;
    }
    const nonRedundant = selectedHosts.filter((h) => sparesFor(h.id) && countFor(h.id) < 2);
    if (nonRedundant.length) {
      setError(
        `Keep at least two data disks on ${nonRedundant.map((h) => h.hostname).join(", ")} when using a hot spare.`,
      );
      return;
    }
    setError("");
    setPoolConfirmTyped("");
    setSelections((prev) => Object.fromEntries(
      Object.entries(prev).map(([key, item]) => [key, { ...item, confirmation: "" }]),
    ));
    setReviewScope(discoveryScope);
    setStep(1);
  }

  const dirtyConfirmOk = needsErase.every((item) => item.confirmation === item.device.by_id);
  const poolConfirmOk = confirmMatches(poolConfirmTyped, name.trim());

  const readyToProvision = step === 1 && discoveryCurrent && reviewScope === discoveryScope;
  async function handleProvisionSubmit() {
    if (!readyToProvision || submitting || loading) return;
    if (!dirtyConfirmOk) {
      setError("Type each displayed by-id device name before erasing disks with existing data.");
      return;
    }
    if (!poolConfirmOk) {
      setError(`Type the exact storage name "${name.trim()}" to confirm erasing selected disks.`);
      return;
    }
    setSubmitting(true);
    setError("");
    try {
      const provisionHosts = selectedHosts.flatMap((host) => {
        const bodies = (spare: boolean) =>
          selected
            .filter((item) => item.host_id === host.id && Boolean(item.spare) === spare)
            .map((item) => zfsDeviceBody(item.device, item.confirmation))
            .sort((a, b) => a.by_id.localeCompare(b.by_id));
        const dataDevices = bodies(false);
        const spareDevices = dataDevices.length >= 2 ? bodies(true) : [];
        if (!dataDevices.length) return [];
        const layout = zfsLayoutFor(layouts[host.id], dataDevices.length);
        return [
          {
            host_id: host.id,
            ...(layout !== "auto" ? { layout } : {}),
            devices: dataDevices,
            ...(spareDevices.length ? { spares: spareDevices } : {}),
          },
        ];
      });
      const payload = {
        ...(repositoryID ? { repository_id: repositoryID } : {}),
        cluster_id: selectedClusterID,
        name: name.trim(),
        scope,
        hosts: provisionHosts,
      };
      const encoded = JSON.stringify(payload);
      const digest = Array.from(
        new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(encoded))),
        (b) => b.toString(16).padStart(2, "0"),
      ).join("");
      if (activeScope.current !== reviewScope) {
        throw new Error("Host eligibility changed. Refresh disks before submitting.");
      }
      if (submittedSigRef.current !== digest) {
        requestIDRef.current = crypto.randomUUID();
        submittedSigRef.current = digest;
      }
      await apiRef.current("storage/zfs/provision", "POST", {
        request_id: requestIDRef.current,
        ...payload,
      });
      await reloadRef.current();
      onNotify(
        `ZFS provisioning submitted for ${name.trim()}.`,
        "success",
      );
      onClose();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Modal
      opened={opened}
      onClose={submitting ? () => {} : onClose}
      title={repositoryID ? `Add host to ZFS pool · ${initialName}` : "Create ZFS storage pool"}
      size="xl"
      radius="md"
      centered
      withCloseButton={!submitting}
      closeOnClickOutside={!submitting}
      closeOnEscape={!submitting}
    >
      <Stack gap="md">
        <Box style={{ overflowX: "auto", maxWidth: "100%" }}>
          <Stepper active={step} size="xs" color="nexBlue" style={{ minWidth: 340 }}>
            <Stepper.Step label="Choose disks & topology" description="Discover & select disks" />
            <Stepper.Step label="Review & erase" description="Confirm permanent wipe" />
          </Stepper>
        </Box>

        {error && (
          <InlineAlert tone="error">
            {error}
          </InlineAlert>
        )}

        {step === 0 ? (
          <form onSubmit={goToConfirm}>
            <Stack gap="md">
              <SimpleGrid cols={{ base: 1, sm: eligibleClusters.length > 1 && !repositoryID ? 2 : 1 }} spacing="sm">
                {!repositoryID && eligibleClusters.length > 1 && (
                  <Select
                    label="Cluster"
                    data={eligibleClusters.map((c) => ({ value: c.id, label: c.name }))}
                    value={selectedClusterID}
                    disabled={loading || submitting}
                    onChange={(val) => {
                      if (val) setSelectedClusterID(val);
                    }}
                  />
                )}
                <TextInput
                  label="Storage name"
                  placeholder="e.g. zfs-nvme"
                  maxLength={100}
                  required
                  readOnly={Boolean(repositoryID)}
                  disabled={submitting}
                  value={name}
                  onChange={(e) => setName(e.currentTarget.value)}
                />
              </SimpleGrid>

              <InlineAlert tone="info">
                <Text size="xs">
                  Each host builds its own local ZFS pool from its own disks. This is not shared
                  storage: migrating a VM to another host copies its disks.
                </Text>
              </InlineAlert>

              {loading && Object.keys(devices).length === 0 && (
                <Group gap="xs" py="sm">
                  <Loader size="sm" color="nexBlue" />
                  <Text size="xs" c="dimmed">
                    Discovering candidate disks from connected hosts…
                  </Text>
                </Group>
              )}

              {eligibleHosts.map((host) => {
                const ticked = hostIDs.includes(host.id);
                const hostDevices = devices[host.id] || [];
                const usable = hostDevices.filter(zfsDeviceUsable).sort(zfsDiskOrder);
                const blocked = hostDevices.filter((d) => !zfsDeviceUsable(d));
                const dataCount = countFor(host.id);
                const spareCount = sparesFor(host.id);
                const spareColumn = dataCount >= 3 || spareCount > 0;
                const dataDisks = selected
                  .filter((i) => i.host_id === host.id && !i.spare)
                  .map((i) => i.device);
                const selectedLayout = zfsLayoutFor(layouts[host.id], dataCount);
                const effectiveLayout =
                  selectedLayout === "auto" ? zfsAutoLayout(dataCount) : selectedLayout;
                const hostLoading = loading && !devices[host.id] && !deviceErrors[host.id];
                const showBlocked = Boolean(expandedBlocked[host.id]);

                return (
                  <Paper key={host.id} p="sm" radius="md" withBorder>
                    <Stack gap="xs">
                      <Group justify="space-between" wrap="wrap" gap="xs">
                        {repositoryID ? (
                          <Group gap={6}>
                            <IconHosts size={15} />
                            <Text size="sm" fw={600}>
                              {host.hostname}
                            </Text>
                          </Group>
                        ) : (
                          <Checkbox
                            label={
                              <Text size="sm" fw={600}>
                                {host.hostname}
                              </Text>
                            }
                            checked={ticked}
                            disabled={hostLoading || submitting}
                            onChange={(e) => toggleHost(host, e.currentTarget.checked)}
                          />
                        )}
                        {ticked && usable.length > 0 && (
                          <Button
                            type="button"
                            size="compact-xs"
                            variant="light"
                            color="nexBlue"
                            disabled={submitting}
                            onClick={() => autofillAllBlankDisks(host)}
                          >
                            Auto-select available disks
                          </Button>
                        )}
                      </Group>

                      {!ticked ? (
                        <Text size="xs" c="dimmed">
                          Excluded from this pool. Keep ticked with no disks selected if you plan to
                          add this host later.
                        </Text>
                      ) : hostLoading ? (
                        <Group gap="xs">
                          <Loader size="xs" color="nexBlue" />
                          <Text size="xs" c="dimmed">
                            Scanning disks on {host.hostname}…
                          </Text>
                        </Group>
                      ) : deviceErrors[host.id] ? (
                        <InlineAlert tone="error">
                          {deviceErrors[host.id]}
                        </InlineAlert>
                      ) : (
                        <>
                          {usable.length > 0 ? (
                            <Table.ScrollContainer minWidth={540}>
                              <Table className="nex-table" verticalSpacing="xs">
                                <Table.Thead>
                                  <Table.Tr>
                                    <Table.Th>Use</Table.Th>
                                    <Table.Th>Size</Table.Th>
                                    <Table.Th>Type</Table.Th>
                                    <Table.Th>Model</Table.Th>
                                    <Table.Th>Serial / ID</Table.Th>
                                    <Table.Th>State</Table.Th>
                                    {spareColumn && <Table.Th>Hot spare</Table.Th>}
                                  </Table.Tr>
                                </Table.Thead>
                                <Table.Tbody>
                                  {usable.map((device) => {
                                    const key = `${host.id}\n${device.by_id}`;
                                    const chosen = selections[key];
                                    const hasOld = zfsDirty(device);
                                    return (
                                      <Table.Tr key={device.by_id}>
                                        <Table.Td>
                                          <Checkbox
                                            aria-label={`Use ${device.by_id}`}
                                            checked={Boolean(chosen)}
                                            disabled={submitting}
                                            onChange={(e) =>
                                              toggleDisk(host, device, e.currentTarget.checked)
                                            }
                                          />
                                        </Table.Td>
                                        <Table.Td>
                                          <Text size="xs" fw={600}>
                                            {formatBytes(device.size_bytes)}
                                          </Text>
                                        </Table.Td>
                                        <Table.Td>
                                          <Badge size="xs" variant="light" color="gray">
                                            {device.rotational ? "HDD" : "SSD"}
                                          </Badge>
                                        </Table.Td>
                                        <Table.Td>
                                          <Text size="xs">{device.model || "-"}</Text>
                                        </Table.Td>
                                        <Table.Td>
                                          <Tooltip label={device.by_id} withArrow>
                                            <Code fz="xs">{device.serial || zfsShortName(device)}</Code>
                                          </Tooltip>
                                        </Table.Td>
                                        <Table.Td>
                                          {hasOld ? (
                                            <Badge size="xs" variant="light" color="orange">
                                              Has old data (will erase)
                                            </Badge>
                                          ) : (
                                            <Badge size="xs" variant="light" color="teal">
                                              Blank
                                            </Badge>
                                          )}
                                        </Table.Td>
                                        {spareColumn && (
                                          <Table.Td>
                                            {chosen ? (
                                              <Checkbox
                                                aria-label={`Hold ${device.by_id} as hot spare`}
                                                checked={Boolean(chosen.spare)}
                                                disabled={submitting}
                                                onChange={(e) =>
                                                  toggleSpare(host, device, e.currentTarget.checked)
                                                }
                                              />
                                            ) : (
                                              <Text size="xs" c="dimmed">
                                                -
                                              </Text>
                                            )}
                                          </Table.Td>
                                        )}
                                      </Table.Tr>
                                    );
                                  })}
                                </Table.Tbody>
                              </Table>
                            </Table.ScrollContainer>
                          ) : (
                            <Text size="xs" c="dimmed">
                              No eligible disks on {host.hostname}
                              {blocked.length ? ` (${zfsBlockedSummary(blocked)})` : ""}.
                            </Text>
                          )}

                          {blocked.length > 0 && (
                            <Box>
                              <Button
                                type="button"
                                size="compact-xs"
                                variant="subtle"
                                color="gray"
                                leftSection={
                                  showBlocked ? (
                                    <IconChevronDown size={13} />
                                  ) : (
                                    <IconChevronRight size={13} />
                                  )
                                }
                                onClick={() =>
                                  setExpandedBlocked((prev) => ({
                                    ...prev,
                                    [host.id]: !prev[host.id],
                                  }))
                                }
                              >
                                {blocked.length} unavailable {blocked.length === 1 ? "disk" : "disks"}
                              </Button>
                              <Collapse in={showBlocked}>
                                <Stack gap={3} mt={4} pl="sm">
                                  {blocked.map((d, idx) => (
                                    <Text key={d.by_id || idx} size="xs" c="dimmed">
                                      {formatBytes(d.size_bytes)} ·{" "}
                                      {d.serial || zfsShortName(d) || "system disk"} ·{" "}
                                      {d.eligibility || "not eligible"}
                                    </Text>
                                  ))}
                                </Stack>
                              </Collapse>
                            </Box>
                          )}

                          {dataCount > 0 && (
                            <Paper p="xs" radius="sm" withBorder>
                              <Stack gap="xs">
                                <Group justify="space-between" wrap="wrap" gap="xs">
                                  <Text size="xs" fw={600}>
                                    {zfsLayoutSummary(
                                      effectiveLayout,
                                      dataDisks,
                                      spareCount,
                                    )}
                                  </Text>
                                  {dataCount === 1 && (
                                    <Badge size="xs" variant="light" color="orange">
                                      No redundancy
                                    </Badge>
                                  )}
                                </Group>
                                <Radio.Group
                                  label="Topology"
                                  value={selectedLayout}
                                  onChange={(val) =>
                                    setLayouts((prev) => ({ ...prev, [host.id]: val }))
                                  }
                                >
                                  <SimpleGrid cols={{ base: 1, sm: 2 }} spacing={6} mt={4}>
                                    <Radio
                                      size="xs"
                                      value="auto"
                                      label={`Automatic (Core default: ${ZFS_LAYOUT_NAMES[zfsAutoLayout(dataCount)]})`}
                                    />
                                    {ZFS_OVERRIDES.map((layout) => {
                                      const valid = zfsLayoutValid(layout, dataCount);
                                      return (
                                        <Radio
                                          key={layout}
                                          size="xs"
                                          value={layout}
                                          disabled={!valid}
                                          label={`${ZFS_LAYOUT_NAMES[layout]}: ${valid ? ZFS_LAYOUT_RULES[layout] : ZFS_LAYOUT_NEEDS[layout]}`}
                                        />
                                      );
                                    })}
                                  </SimpleGrid>
                                </Radio.Group>
                              </Stack>
                            </Paper>
                          )}
                        </>
                      )}
                    </Stack>
                  </Paper>
                );
              })}

              {clusterHosts
                .filter((h) => !excludeHostIDs.includes(h.id) && !repositoryID && !eligibleHosts.some((e) => e.id === h.id))
                .map((h) => (
                  <Text key={h.id} size="xs" c="dimmed">
                    {h.hostname} is unavailable:{" "}
                    {h.connection !== "fresh"
                      ? "not connected"
                      : "its disks have not been read yet"}
                  </Text>
                ))}

              <Group justify="space-between" mt="xs">
                <Button
                  type="button"
                  size="xs"
                  variant="light"
                  color="nexBlue"
                  leftSection={<IconRefresh size={14} />}
                  loading={loading}
                  disabled={submitting || unavailable}
                  onClick={() => void discoverDisks(selectedClusterID, liveHosts, !discoveryCurrent)}
                >
                  Refresh disks
                </Button>
                <Group gap="xs">
                  <Button type="button" variant="default" disabled={submitting} onClick={onClose}>
                    Cancel
                  </Button>
                  <Button
                    type="submit"
                    color="nexBlue"
                    disabled={loading || submitting || !discoveryCurrent || !selected.length || !name.trim()}
                  >
                    Review and erase
                  </Button>
                </Group>
              </Group>
            </Stack>
          </form>
        ) : (
          <Stack gap="md">
            <InlineAlert tone="error" title="Permanent disk erasure warning">
              Everything on the selected disks below will be permanently erased. Nex Core rechecks
              each disk&apos;s by-id path, serial, and size before acting and touches no other disk.
            </InlineAlert>

            <Paper p="sm" radius="md" withBorder>
              <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="xs">
                <Box>
                  <Text size="xs" c="dimmed">Storage pool name</Text>
                  <Text size="sm" fw={700}>{name.trim()}</Text>
                </Box>
                <Box>
                  <Text size="xs" c="dimmed">Scope</Text>
                  <Text size="sm" fw={600}>
                    {scope === "host"
                      ? `Host-only (${selectedHosts[0]?.hostname})`
                      : `${selectedHosts.filter((h) => countFor(h.id) > 0).map((h) => h.hostname).join(", ")} (other hosts can join later)`}
                  </Text>
                </Box>
              </SimpleGrid>
            </Paper>

            {selectedHosts.map((host) => {
              const rows = selected.filter((item) => item.host_id === host.id);
              if (!rows.length) return null;
              const layout = zfsLayoutFor(layouts[host.id], countFor(host.id));
              const resolved = layout === "auto" ? zfsAutoLayout(countFor(host.id)) : layout;
              return (
                <Paper key={host.id} p="sm" radius="md" withBorder>
                  <Stack gap="xs">
                    <Group justify="space-between">
                      <Text size="sm" fw={600}>
                        {host.hostname}
                      </Text>
                      <Badge size="xs" variant="light" color="violet">
                        {ZFS_LAYOUT_NAMES[resolved]}
                        {sparesFor(host.id) > 0 ? ` + ${sparesFor(host.id)} spare` : ""}
                      </Badge>
                    </Group>
                    {rows.map((item) => {
                      const key = `${host.id}\n${item.device.by_id}`;
                      const isDirty = zfsDirty(item.device);
                      return (
                        <Box key={item.device.by_id}>
                          <Group justify="space-between" wrap="wrap" gap="xs">
                            <Group gap={6} wrap="wrap">
                              <Code fz="xs">{item.device.by_id}</Code>
                              <Text size="xs" c="dimmed">
                                {item.device.serial} · {formatBytes(item.device.size_bytes)} ·{" "}
                                {item.spare ? "hot spare" : "data disk"}
                              </Text>
                            </Group>
                            {isDirty && (
                              <CopyButton value={item.device.by_id} timeout={1800}>
                                {({ copied, copy }) => (
                                  <Button
                                    type="button"
                                    size="compact-xs"
                                    variant="subtle"
                                    color={copied ? "teal" : "gray"}
                                    onClick={copy}
                                  >
                                    {copied ? "Copied" : "Copy by-id"}
                                  </Button>
                                )}
                              </CopyButton>
                            )}
                          </Group>
                          {isDirty && (
                            <TextInput
                              mt={6}
                              size="xs"
                              label="Type exact by-id device path to confirm erasing existing data"
                              placeholder={item.device.by_id}
                              required
                              autoComplete="off"
                              spellCheck={false}
                              disabled={submitting}
                              value={item.confirmation}
                              onChange={(e) => {
                                const val = e.currentTarget.value;
                                setSelections((prev) => ({
                                  ...prev,
                                  [key]: { ...item, confirmation: val },
                                }));
                              }}
                            />
                          )}
                        </Box>
                      );
                    })}
                  </Stack>
                </Paper>
              );
            })}

            <Stack gap={6}>
              <Group gap="xs" align="center">
                <Text size="xs" fw={600}>
                  Type the pool name to confirm erasing selected disks:
                </Text>
                <Code fz="xs">{name.trim()}</Code>
                <CopyButton value={name.trim()} timeout={1800}>
                  {({ copied, copy }) => (
                    <ActionIcon
                      type="button"
                      size="sm"
                      variant="subtle"
                      color={copied ? "teal" : "gray"}
                      aria-label={copied ? "Copied pool name" : "Copy pool name"}
                      onClick={copy}
                    >
                      {copied ? (
                        <IconSuccess size={14} aria-hidden="true" />
                      ) : (
                        <IconCopy size={14} aria-hidden="true" />
                      )}
                    </ActionIcon>
                  )}
                </CopyButton>
              </Group>
              <TextInput
                aria-label={`Type ${name.trim()} to confirm erasing selected disks`}
                value={poolConfirmTyped}
                onChange={(e) => setPoolConfirmTyped(e.currentTarget.value)}
                placeholder={name.trim()}
                autoComplete="off"
                spellCheck={false}
                disabled={submitting}
              />
            </Stack>

            <Group justify="space-between">
              <Button
                type="button"
                variant="default"
                disabled={submitting}
                onClick={() => setStep(0)}
              >
                Back
              </Button>
              <Button
                type="button"
                color="red"
                loading={submitting}
                disabled={submitting || !readyToProvision || !dirtyConfirmOk || !poolConfirmOk}
                onClick={() => void handleProvisionSubmit()}
              >
                Erase disks and create ZFS pool
              </Button>
            </Group>
          </Stack>
        )}
      </Stack>
    </Modal>
  );
}

// Failed ZFS disk replacement

export type ZFSReplaceDiskModalProps = {
  opened: boolean;
  onClose: () => void;
  clusterID: string;
  repositoryID: string;
  repositoryName: string;
  host: Host;
  pool?: ZFSPoolStatus;
  api: API;
  reload: () => Promise<void>;
  unavailable: boolean;
  onNotify: (message: string, tone?: "info" | "success" | "warning" | "error") => void;
};

export function ZFSReplaceDiskModal({
  opened,
  onClose,
  clusterID,
  repositoryID,
  repositoryName,
  host,
  pool,
  api,
  reload,
  unavailable,
  onNotify,
}: ZFSReplaceDiskModalProps) {
  const apiRef = useRef(api);
  apiRef.current = api;
  const reloadRef = useRef(reload);
  reloadRef.current = reload;

  const failed = useMemo(() => zfsReplaceableDevices(pool), [pool]);
  const [oldDevice, setOldDevice] = useState("");
  const [devices, setDevices] = useState<ZFSDevice[] | null>(null);
  const [chosen, setChosen] = useState<ZFSDevice | null>(null);
  const [confirmation, setConfirmation] = useState("");
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const requestIDRef = useRef("");
  const submittedSigRef = useRef("");

  const discoveryRef = useRef<AbortController | null>(null);
  async function loadReplacementDisks() {
    discoveryRef.current?.abort();
    const controller = new AbortController();
    discoveryRef.current = controller;
    setLoading(true);
    setError("");
    setDevices(null);
    setChosen(null);
    setConfirmation("");
    try {
      const result = await apiRef.current<DiscoveryResponse>("storage/discover", "POST", {
        request_id: crypto.randomUUID(),
        cluster_id: clusterID,
        host_id: host.id,
        kind: "zfs-device",
      }, undefined, undefined, controller.signal);
      if (result.status !== "succeeded") {
        throw new Error(result.error || "Core could not list replacement disks.");
      }
      if (controller.signal.aborted) return;
      setDevices(result.candidates?.flatMap((c) => (c.device ? [c.device] : [])) || []);
    } catch (e) {
      if (controller.signal.aborted) return;
      setError((e as Error).message);
      setDevices([]);
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }

  useEffect(() => {
    if (!opened) return;
    setOldDevice("");
    requestIDRef.current = "";
    submittedSigRef.current = "";
    void loadReplacementDisks();
    return () => discoveryRef.current?.abort();
  }, [opened, clusterID, repositoryID, host.id]);

  const selectedFailed = failed.some((item) => item.device === oldDevice) ? oldDevice : "";
  const usable = (devices || []).filter(zfsDeviceUsable).sort(zfsDiskOrder);
  const blocked = (devices || []).filter((d) => !zfsDeviceUsable(d));
  const needsByIDConfirm = chosen ? zfsDirty(chosen) : false;
  useEffect(() => {
    if (unavailable || (oldDevice && !selectedFailed)) {
      setOldDevice("");
      setChosen(null);
      setConfirmation("");
    }
  }, [unavailable, oldDevice, selectedFailed]);
  const ready = Boolean(
    !unavailable && !loading && selectedFailed && chosen && (!needsByIDConfirm || confirmation === chosen.by_id),
  );

  async function submitReplace() {
    if (!selectedFailed || !chosen || !ready || submitting) return;
    setSubmitting(true);
    setError("");
    try {
      const sig = JSON.stringify([selectedFailed, zfsDeviceBody(chosen, confirmation)]);
      if (submittedSigRef.current !== sig) {
        requestIDRef.current = crypto.randomUUID();
        submittedSigRef.current = sig;
      }
      await apiRef.current("storage/zfs/replace", "POST", {
        request_id: requestIDRef.current,
        repository_id: repositoryID,
        cluster_id: clusterID,
        host_id: host.id,
        old_device: selectedFailed,
        device: zfsDeviceBody(chosen, confirmation),
      });
      await reloadRef.current();
      onNotify(
        `Disk replacement requested for ${repositoryName} on ${host.hostname}.`,
        "success",
      );
      onClose();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Modal
      opened={opened}
      onClose={submitting ? () => {} : onClose}
      title={`Replace failed ZFS disk · ${host.hostname}`}
      size="lg"
      radius="md"
      centered
      withCloseButton={!submitting}
      closeOnClickOutside={!submitting}
      closeOnEscape={!submitting}
    >
      <Stack gap="md">
        {error && (
          <InlineAlert tone="error">
            {error}
          </InlineAlert>
        )}

        <Paper p="sm" radius="md" withBorder>
          <Text size="xs" fw={600} mb="xs">
            1. Select failed disk to replace
          </Text>
          {failed.length ? (
            <Radio.Group value={selectedFailed} onChange={(value) => { setOldDevice(value); setConfirmation(""); }}>
              <Stack gap={6}>
                {failed.map((item) => (
                  <Radio
                    key={item.device}
                    size="xs"
                    value={item.device}
                    disabled={loading || submitting}
                    label={
                      <Group gap={6}>
                        <Code fz="xs">{item.device}</Code>
                        <StatusBadge status={item.state} size="xs" />
                      </Group>
                    }
                  />
                ))}
              </Stack>
            </Radio.Group>
          ) : (
            <Text size="xs" c="dimmed">
              This host no longer reports a replaceable failed disk.
            </Text>
          )}
        </Paper>

        <Paper p="sm" radius="md" withBorder>
          <Group justify="space-between" mb="xs">
            <Text size="xs" fw={600}>
              2. Select replacement disk
            </Text>
            <Button
              type="button"
              size="compact-xs"
              variant="light"
              color="nexBlue"
              leftSection={<IconRefresh size={14} />}
              loading={loading}
              disabled={submitting || unavailable}
              onClick={() => void loadReplacementDisks()}
            >
              Refresh disks
            </Button>
          </Group>

          {loading && !devices ? (
            <Group gap="xs">
              <Loader size="xs" color="nexBlue" />
              <Text size="xs" c="dimmed">
                Discovering disks on {host.hostname}…
              </Text>
            </Group>
          ) : usable.length > 0 ? (
            <Table.ScrollContainer minWidth={480}>
              <Table className="nex-table" verticalSpacing="xs">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Select</Table.Th>
                    <Table.Th>Size</Table.Th>
                    <Table.Th>Type</Table.Th>
                    <Table.Th>Serial / ID</Table.Th>
                    <Table.Th>State</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {usable.map((device) => (
                    <Table.Tr key={device.by_id}>
                      <Table.Td>
                        <Radio
                          aria-label={`Replace with ${device.by_id}`}
                          checked={chosen?.by_id === device.by_id}
                          disabled={submitting}
                          onChange={() => {
                            setChosen(device);
                            setConfirmation("");
                          }}
                        />
                      </Table.Td>
                      <Table.Td>
                        <Text size="xs" fw={600}>{formatBytes(device.size_bytes)}</Text>
                      </Table.Td>
                      <Table.Td>
                        <Badge size="xs" variant="light" color="gray">
                          {device.rotational ? "HDD" : "SSD"}
                        </Badge>
                      </Table.Td>
                      <Table.Td>
                        <Code fz="xs">{device.serial || zfsShortName(device)}</Code>
                      </Table.Td>
                      <Table.Td>
                        <Badge size="xs" variant="light" color={zfsDirty(device) ? "orange" : "teal"}>
                          {zfsDirty(device) ? "Has old data (will erase)" : "Blank"}
                        </Badge>
                      </Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </Table.ScrollContainer>
          ) : (
            <Text size="xs" c="dimmed">
              No eligible replacement disks found
              {blocked.length ? ` (${zfsBlockedSummary(blocked)})` : ""}.
            </Text>
          )}

          {chosen && needsByIDConfirm && (
            <Stack gap={6} mt="sm">
              <Group gap="xs">
                <Text size="xs" fw={600}>
                  Type by-id path to erase existing data:
                </Text>
                <Code fz="xs">{chosen.by_id}</Code>
                <CopyButton value={chosen.by_id} timeout={1800}>
                  {({ copied, copy }) => (
                    <ActionIcon
                      type="button"
                      size="xs"
                      variant="subtle"
                      color={copied ? "teal" : "gray"}
                      aria-label={copied ? "Copied device path" : "Copy device path"}
                      onClick={copy}
                    >
                      {copied ? (
                        <IconSuccess size={14} aria-hidden="true" />
                      ) : (
                        <IconCopy size={14} aria-hidden="true" />
                      )}
                    </ActionIcon>
                  )}
                </CopyButton>
              </Group>
              <TextInput
                size="xs"
                aria-label={`Type ${chosen.by_id} to confirm erasing existing data`}
                value={confirmation}
                onChange={(e) => setConfirmation(e.currentTarget.value)}
                placeholder={chosen.by_id}
                autoComplete="off"
                spellCheck={false}
                disabled={submitting}
              />
            </Stack>
          )}
        </Paper>

        <Text size="xs" c="dimmed">
          Core verifies both disks before erasing the replacement and starting the resilver. VMs
          continue running throughout; ZFS retires the old disk automatically once resilvering
          finishes.
        </Text>

        <Group justify="flex-end" gap="xs">
          <Button type="button" variant="default" disabled={submitting} onClick={onClose}>
            Cancel
          </Button>
          <Button
            type="button"
            color="red"
            loading={submitting}
            disabled={loading || submitting || unavailable || !ready}
            onClick={() => void submitReplace()}
          >
            {chosen ? `Erase ${zfsShortName(chosen)} and replace` : "Erase disk and replace"}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}

// Detaching storage requires an exact target match.

export type DeleteStorageModalProps = {
  target: Storage | null;
  hosts: Host[];
  api: API;
  reload: () => Promise<void>;
  unavailable: boolean;
  onClose: () => void;
  onNotify: (message: string, tone?: "info" | "success" | "warning" | "error") => void;
};

export function DeleteStorageModal({
  target,
  hosts,
  api,
  reload,
  unavailable,
  onClose,
  onNotify,
}: DeleteStorageModalProps) {
  const apiRef = useRef(api);
  apiRef.current = api;
  const reloadRef = useRef(reload);
  reloadRef.current = reload;

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const heldRef = useRef({ id: "", signature: "" });

  useEffect(() => {
    setError("");
  }, [target?.id]);

  const ownerFresh = target ? storageOwnerFresh(target, hosts) : false;
  const isDefault = target ? defaultLocalStorage(target) : false;
  const blocker = !target
    ? ""
    : isDefault
      ? "Default host storage (/var/lib/libvirt/images) cannot be detached."
      : !ownerFresh
        ? storageBlockedReason(target, hosts)
        : "";

  async function handleDetach() {
    if (!target || busy || unavailable || blocker) return;
    setBusy(true);
    setError("");
    try {
      const signature = `${target.id}:${target.generation ?? 0}`;
      const request_id = heldRequestID(heldRef.current, signature);
      await apiRef.current(`storage/${encodeURIComponent(target.id)}/detach`, "POST", {
        request_id,
        cluster_id: target.cluster_id,
        host_id: target.host_id,
        expected_generation: target.generation,
      });
      heldRef.current = { id: "", signature: "" };
      await reloadRef.current();
      onNotify(
        `Detach requested for ${target.name}.`,
        "success",
      );
      onClose();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <ConfirmModal
      opened={Boolean(target)}
      onClose={onClose}
      onConfirm={handleDetach}
      title={target ? `Detach ${target.name}?` : "Detach storage?"}
      targetName={target?.name || ""}
      targetNoun="storage repository"
      confirmLabel="Detach storage"
      confirmColor="red"
      busy={busy}
      disabled={unavailable || Boolean(blocker)}
      error={error || blocker || undefined}
      description={
        <Stack gap="xs">
          <Text size="sm">
            Removes Nex&apos;s storage registration from the cluster. Existing files, VM disks, ZFS
            datasets, NFS exports, and iSCSI volume groups are{" "}
            <Text span fw={700}>
              not erased
            </Text>
            .
          </Text>
          {target && (
            <Code fz="xs">{storageSourceLabel(target)}</Code>
          )}
        </Stack>
      }
    />
  );
}

// ISO transfers and deletion

export type UploadISOModalProps = {
  opened: boolean;
  onClose: () => void;
  storage: Storage[];
  hosts: Host[];
  clusters: Cluster[];
  access: Access;
  upload: Upload | null;
  startIsoUpload: <T>(path: string, file: File) => Promise<T>;
  reload: () => Promise<void>;
  unavailable: boolean;
  onNotify: (message: string, tone?: "info" | "success" | "warning" | "error") => void;
};

export function UploadISOModal({
  opened,
  onClose,
  storage,
  hosts,
  clusters,
  access,
  upload,
  startIsoUpload,
  reload,
  unavailable,
  onNotify,
}: UploadISOModalProps) {
  const startRef = useRef(startIsoUpload);
  startRef.current = startIsoUpload;
  const reloadRef = useRef(reload);
  reloadRef.current = reload;

  const isoStores = useMemo(
    () =>
      storage.filter((s) => {
        const p = clusterPlace({ clusters }, s.cluster_id);
        return allows(access, "media.manage", p) && storeAcceptsISO(s, hosts);
      }),
    [storage, hosts, clusters, access],
  );

  const [storageID, setStorageID] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const heldRef = useRef({ id: "", signature: "" });

  const uploadWasOpenedRef = useRef(false);
  useEffect(() => {
    if (!opened) {
      uploadWasOpenedRef.current = false;
      return;
    }
    if (!uploadWasOpenedRef.current) {
      uploadWasOpenedRef.current = true;
      setFile(null);
      setError("");
    }
    setStorageID((prev) =>
      isoStores.some((s) => s.id === prev) ? prev : isoStores[0]?.id || "",
    );
  }, [opened, isoStores]);

  const uploading = upload?.state === "uploading";

  function chooseFile(next: File | null) {
    setError("");
    if (!next) {
      setFile(null);
      return;
    }
    if (!/\.iso$/i.test(next.name) || next.size < 32774) {
      setFile(null);
      setError("Choose an ISO image ending in .iso of at least 32 KiB.");
      return;
    }
    setFile(next);
  }

  async function handleUpload(e: FormEvent) {
    e.preventDefault();
    if (!storageID || !file || uploading || submitting || unavailable) return;
    setSubmitting(true);
    setError("");
    try {
      const signature = JSON.stringify({
        storage_id: storageID,
        name: file.name,
        size: file.size,
        modified: file.lastModified,
      });
      const request_id = heldRequestID(heldRef.current, signature);
      const query = new URLSearchParams({
        storage_id: storageID,
        name: file.name,
        request_id,
      });
      onClose();
      await startRef.current<Media>(`media?${query}`, file);
      heldRef.current = { id: "", signature: "" };
      await reloadRef.current();
      onNotify(`${file.name} uploaded. Copying it to storage.`, "success");
    } catch (err) {
      const e2 = err as Error & { cancelled?: boolean };
      if (!e2.cancelled) {
        onNotify(sentence(e2.message), "error");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Modal
      opened={opened}
      onClose={submitting ? () => {} : onClose}
      title="Upload ISO image"
      size="md"
      radius="md"
      centered
      withCloseButton={!submitting}
      closeOnClickOutside={!submitting}
      closeOnEscape={!submitting}
    >
      <form onSubmit={handleUpload}>
        <Stack gap="md">
          {error && (
            <InlineAlert tone="error">
              {error}
            </InlineAlert>
          )}

          {isoStores.length === 0 ? (
            <InlineAlert tone="warn">
              No connected, writable ISO-capable storage repository is available. Block iSCSI
              storage cannot hold ISO images; register or reconnect a local, NFS, SMB, or ZFS
              repository first.
            </InlineAlert>
          ) : (
            <Select
              label="Destination storage"
              placeholder="Choose ISO-capable storage"
              required
              disabled={submitting || uploading}
              value={storageID}
              onChange={(val) => setStorageID(val || "")}
              data={isoStores.map((s) => ({
                value: s.id,
                label: `${s.name} (${storageKindMeta(s.kind).label}${s.access?.available_bytes !== undefined ? ` · ${formatBytes(s.access.available_bytes)} free` : ""})`,
              }))}
            />
          )}

          <Paper
            p="md"
            radius="md"
            withBorder
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault();
              if (e.dataTransfer.files.length !== 1) {
                setError("Drop one ISO image at a time.");
                return;
              }
              chooseFile(e.dataTransfer.files[0]);
            }}
          >
            <Stack align="center" gap="xs">
              <IconIso size={24} />
              <Text size="xs" c="dimmed" ta="center">
                Drop a single <Code fz="xs">.iso</Code> file here, or choose one from your computer.
              </Text>
              <FileButton
                onChange={chooseFile}
                accept=".iso,application/x-iso9660-image"
                disabled={submitting || uploading}
              >
                {(props) => (
                  <Button
                    {...props}
                    type="button"
                    size="xs"
                    variant="light"
                    color="nexBlue"
                    leftSection={<IconUpload size={14} />}
                  >
                    Choose .iso file
                  </Button>
                )}
              </FileButton>
              {file && (
                <Text size="xs" fw={600}>
                  {file.name} · {formatBytes(file.size)}
                </Text>
              )}
            </Stack>
          </Paper>

          <Group justify="flex-end" gap="xs">
            <Button type="button" variant="default" onClick={onClose}>
              Cancel
            </Button>
            <Button
              type="submit"
              color="nexBlue"
              loading={submitting}
              disabled={!storageID || !file || uploading || unavailable}
              leftSection={<IconUpload size={14} />}
            >
              Upload ISO
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

export type DownloadISOModalProps = {
  opened: boolean;
  onClose: () => void;
  storage: Storage[];
  hosts: Host[];
  clusters: Cluster[];
  access: Access;
  api: API;
  reload: () => Promise<void>;
  unavailable: boolean;
  onNotify: (message: string, tone?: "info" | "success" | "warning" | "error") => void;
};

export function DownloadISOModal({
  opened,
  onClose,
  storage,
  hosts,
  clusters,
  access,
  api,
  reload,
  unavailable,
  onNotify,
}: DownloadISOModalProps) {
  const apiRef = useRef(api);
  apiRef.current = api;
  const reloadRef = useRef(reload);
  reloadRef.current = reload;

  const isoStores = useMemo(
    () =>
      storage.filter((s) => {
        const p = clusterPlace({ clusters }, s.cluster_id);
        return allows(access, "media.manage", p) && storeAcceptsISO(s, hosts);
      }),
    [storage, hosts, clusters, access],
  );

  const [storageID, setStorageID] = useState("");
  const [url, setUrl] = useState("");
  const [isoName, setIsoName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const heldRef = useRef({ id: "", signature: "" });

  const downloadWasOpenedRef = useRef(false);
  useEffect(() => {
    if (!opened) {
      downloadWasOpenedRef.current = false;
      return;
    }
    if (!downloadWasOpenedRef.current) {
      downloadWasOpenedRef.current = true;
      setUrl("");
      setIsoName("");
      setError("");
    }
    setStorageID((prev) =>
      isoStores.some((s) => s.id === prev) ? prev : isoStores[0]?.id || "",
    );
  }, [opened, isoStores]);

  const targetStore = isoStores.find((s) => s.id === storageID);
  const downloadHost = hosts.find((h) => h.id === targetStore?.host_id);
  const canDownload = Boolean(
    downloadHost &&
      !downloadHost.revoked &&
      downloadHost.connection === "fresh",
  );

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!storageID || !canDownload || !url.trim() || !isoName.trim() || busy || unavailable) return;
    setBusy(true);
    setError("");
    try {
      const payload = {
        storage_id: storageID,
        name: isoName.trim(),
        url: url.trim(),
      };
      const request_id = heldRequestID(heldRef.current, JSON.stringify(payload));
      await apiRef.current<Media>("media/download", "POST", { ...payload, request_id });
      heldRef.current = { id: "", signature: "" };
      await reloadRef.current();
      onNotify(
        `Downloading ${payload.name} on ${downloadHost?.hostname || "the host"}.`,
        "success",
      );
      onClose();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      opened={opened}
      onClose={busy ? () => {} : onClose}
      title="Download ISO from URL"
      size="md"
      radius="md"
      centered
      withCloseButton={!busy}
      closeOnClickOutside={!busy}
      closeOnEscape={!busy}
    >
      <form onSubmit={handleSubmit}>
        <Stack gap="md">
          {error && (
            <InlineAlert tone="error">
              {error}
            </InlineAlert>
          )}

          {isoStores.length === 0 ? (
            <InlineAlert tone="warn">
              No connected, writable ISO-capable storage repository is available.
            </InlineAlert>
          ) : (
            <Select
              label="Destination storage"
              required
              disabled={busy}
              value={storageID}
              onChange={(val) => setStorageID(val || "")}
              data={isoStores.map((s) => ({
                value: s.id,
                label: `${s.name} (${storageKindMeta(s.kind).label}${s.access?.available_bytes !== undefined ? ` · ${formatBytes(s.access.available_bytes)} free` : ""})`,
              }))}
            />
          )}

          {targetStore && !canDownload && (
            <InlineAlert tone="warn">
              The assigned host for {targetStore.name} is offline.
            </InlineAlert>
          )}

          <TextInput
            label="Public ISO URL"
            type="url"
            placeholder="https://downloads.example.org/installer.iso"
            maxLength={4096}
            required
            disabled={busy}
            value={url}
            onChange={(e) => {
              const nextURL = e.currentTarget.value;
              const prevSuggested = isoNameFromURL(url);
              const nextSuggested = isoNameFromURL(nextURL);
              setUrl(nextURL);
              setIsoName((prev) =>
                !prev.trim() || prev === prevSuggested ? nextSuggested || prev : prev,
              );
            }}
          />

          <TextInput
            label="ISO filename"
            placeholder="installer.iso"
            description="Must end in .iso. Nex Core downloads and validates the image directly on the host."
            maxLength={100}
            required
            disabled={busy}
            value={isoName}
            onChange={(e) => setIsoName(e.currentTarget.value)}
          />

          <Group justify="flex-end" gap="xs">
            <Button type="button" variant="default" disabled={busy} onClick={onClose}>
              Cancel
            </Button>
            <Button
              type="submit"
              color="nexBlue"
              loading={busy}
              disabled={
                busy ||
                unavailable ||
                !storageID ||
                !canDownload ||
                !url.trim() ||
                !/\.iso$/i.test(isoName.trim())
              }
              leftSection={<IconDownload size={14} />}
            >
              Download ISO
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

export type DeleteISOModalProps = {
  target: Media | null;
  storageName: string;
  api: API;
  reload: () => Promise<void>;
  unavailable: boolean;
  onClose: () => void;
  onNotify: (message: string, tone?: "info" | "success" | "warning" | "error") => void;
};

export function DeleteISOModal({
  target,
  storageName,
  api,
  reload,
  unavailable,
  onClose,
  onNotify,
}: DeleteISOModalProps) {
  const apiRef = useRef(api);
  apiRef.current = api;
  const reloadRef = useRef(reload);
  reloadRef.current = reload;

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const heldRef = useRef({ id: "", signature: "" });

  useEffect(() => {
    setError("");
  }, [target?.id]);

  const isDiscard = target ? mediaDiscardable(target) : false;

  async function handleConfirm() {
    if (!target || busy || unavailable) return;
    setBusy(true);
    setError("");
    try {
      if (isDiscard) {
        try {
          await apiRef.current(`media/${encodeURIComponent(target.id)}`, "DELETE");
        } catch (err) {
          let current: Media[];
          try {
            current = await apiRef.current<Media[]>("media");
          } catch {
            throw err;
          }
          if (current.some((entry) => entry.id === target.id)) throw err;
        }
        await reloadRef.current();
        onNotify(`Discarded failed ISO import ${target.name}.`, "success");
      } else {
        const request_id = heldRequestID(heldRef.current, `remove:${target.id}`);
        await apiRef.current(`media/${encodeURIComponent(target.id)}`, "DELETE", { request_id });
        heldRef.current = { id: "", signature: "" };
        await reloadRef.current();
        onNotify(
          `Removal requested for ${target.name}.`,
          "success",
        );
      }
      onClose();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <ConfirmModal
      opened={Boolean(target)}
      onClose={onClose}
      onConfirm={handleConfirm}
      title={
        target
          ? isDiscard
            ? `Discard failed import ${target.name}?`
            : `Delete ISO ${target.name}?`
          : "Delete ISO?"
      }
      targetName={target?.name || ""}
      targetNoun="ISO"
      confirmLabel={isDiscard ? "Discard import" : "Delete ISO"}
      confirmColor="red"
      busy={busy}
      disabled={unavailable}
      error={error || undefined}
      description={
        isDiscard
          ? "Removes the failed import record and any Controller staging bytes. Task and audit history are kept."
          : "Permanently deletes this ISO image from cluster storage via Nex Core. VMs currently attached to it cannot boot from it afterward."
      }
    >
      {target && !isDiscard && (
        <Text size="sm">
          {storageName || target.storage_id}: <Code>{target.file || target.name}</Code>
        </Text>
      )}
    </ConfirmModal>
  );
}

