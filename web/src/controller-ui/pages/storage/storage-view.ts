// SPDX-License-Identifier: AGPL-3.0-only
// Rows, filters, sorting, grouping and remembered view choices for the Storage page lists.
import { allows, refusal } from "../../../access";
import { readPreference, writePreference } from "../../../dock";
import { badgeTone, statusLabel, type Tone } from "../../../labels";
import type { Media, Storage, VM } from "../../../managed";
import type { ShellContext } from "../../../shell-types";
import {
  defaultLocalStorage,
  indexHosts,
  isSharedStorage,
  storageAccess,
  storageBlockedReason,
  storageBrowsable,
  storageHostAccessRows,
  storageImportVMsBlocker,
  storageKindMeta,
  storageLifecycleReady,
  storageOwnerFresh,
  storagePoolProblems,
  storageScopeKind,
  storageSourceLabel,
  zfsPoolSummary,
  type HostAccessRow,
} from "../../../storage-model";
import type { Cluster, Data, Host } from "../../../types";

export type Sort<K extends string> = { by: K; desc: boolean };
export type RepositorySortKey = "name" | "type" | "free" | "vms" | "status";
export type ISOSortKey = "name" | "repository" | "size" | "status";
export type GroupBy = "scope" | "type" | "none";

export type RepositoryRow = {
  key: string;
  store: Storage;
  scope: ReturnType<typeof storageScopeKind>;
  /** Where the repository lives, which tells same-named repositories apart. */
  place: string;
  clusterName: string;
  hostName: string;
  kind: string;
  type: string;
  source: string;
  shortSource: string;
  fresh: boolean;
  state: string;
  reason: string;
  /** What the status column and filter show: the state, unless a specific problem says more. */
  flags: string[];
  attention: string[];
  access: HostAccessRow[];
  capacity: { total: number; free: number; used: number; percent: number } | null;
  vms: VM[];
  pendingVMs: number;
  search: string;
};

export type RepositoryFilters = { type: string[]; status: string[]; host: string[] };
export type ISOFilters = { repository: string[]; status: string[] };
export const NO_REPOSITORY_FILTERS: RepositoryFilters = { type: [], status: [], host: [] };
export const NO_ISO_FILTERS: ISOFilters = { repository: [], status: [] };
export const filtersActive = (filters: RepositoryFilters | ISOFilters) =>
  Object.values(filters).some((values) => values.length > 0);

export type FilterOption = { value: string; label: string; count: number };

const FLAG_LABELS: Record<string, string> = {
  stale: "Unknown",
  access: "Host access problem",
  paths: "Paths degraded",
  record: "Recovery record problem",
  import: "VMs awaiting import",
};
export const flagLabel = (flag: string) => FLAG_LABELS[flag] ?? statusLabel(flag);

function statusTone(status: string): Tone {
  const key = status.trim().toLowerCase().replaceAll(/[\s-]+/g, "_");
  if (!key) return "neutral";
  if (
    key === "nearly_full" ||
    key === "partial" ||
    key === "maintenance" ||
    key === "backing_up" ||
    key === "draining" ||
    key === "evacuating"
  ) {
    return "warn";
  }
  if (
    key === "in_progress" ||
    key === "downloading" ||
    key === "dispatched" ||
    key === "migrating" ||
    key === "updating" ||
    key === "starting" ||
    key === "restarting" ||
    key === "rebalancing" ||
    key === "scheduled" ||
    key === "cluster_master"
  ) {
    return "info";
  }
  if (key === "completed" || key === "active") return "ok";
  if (
    key === "unreachable" ||
    key === "corrupt" ||
    key === "will_not_converge" ||
    key === "refuses_join"
  ) {
    return "bad";
  }
  return badgeTone(key);
}

function shortSource(store: Storage): string {
  const iscsi = store.source?.iscsi;
  return iscsi ? `${iscsi.portal.replace(/:3260$/, "")} · LUN ${iscsi.lun}` : storageSourceLabel(store);
}

function problemReason(store: Storage, access: HostAccessRow[], refused?: HostAccessRow): string {
  const pool = storagePoolProblems(store)[0]?.pool;
  return (
    store.access?.error ||
    (pool && zfsPoolSummary(pool).text) ||
    store.recovery_manifest?.error ||
    (refused && `${refused.host.hostname}: ${refused.detail}`) ||
    access.find((item) => item.paths?.tone === "warn" || item.paths?.tone === "bad")?.paths?.text ||
    ""
  );
}

const collator = new Intl.Collator(undefined, { numeric: true });
const compareText = (a: string, b: string) => collator.compare(a, b);

export function repositoryRows(
  data: Pick<Data, "vms" | "hosts" | "clusters">,
  stores: Storage[],
  unavailable: boolean,
): RepositoryRow[] {
  const vmsByStore = new Map<string, VM[]>();
  for (const vm of data.vms) {
    for (const id of new Set(vm.spec?.disks?.map((disk) => disk.storage_id))) {
      if (!id) continue;
      const key = `${vm.cluster_id}:${id}`;
      const list = vmsByStore.get(key);
      if (list) list.push(vm);
      else vmsByStore.set(key, [vm]);
    }
  }
  const clusterNames = new Map(data.clusters.map((cluster) => [cluster.id, cluster.name]));
  // Without a current inventory every host is one that is not reporting.
  const hosts = unavailable ? data.hosts.map((host) => ({ ...host, connection: "stale" })) : data.hosts;
  const hostIndex = indexHosts(hosts);

  return stores.map((store) => {
    const fresh = storageOwnerFresh(store, hostIndex.byId);
    const state = fresh ? storageAccess(store) : "stale";
    const scope = storageScopeKind(store);
    const access = storageHostAccessRows(store, hosts, hostIndex).filter((item) => item.tone !== "neutral");
    const hostName = hostIndex.byId.get(store.host_id)?.hostname || store.host_id;
    const clusterName = clusterNames.get(store.cluster_id) || store.cluster_id;
    const type = storageKindMeta(store.kind).label;
    const source = storageSourceLabel(store);
    const briefSource = shortSource(store);
    const vms = store.id ? vmsByStore.get(`${store.cluster_id}:${store.id}`) ?? [] : [];
    const pendingVMs = store.id ? store.recovery_manifest?.pending?.length || 0 : 0;

    // A worse repository state already says that hosts cannot use it.
    const refused = statusTone(state) === "bad" ? undefined : access.find((item) => item.tone === "bad");
    const problems: string[] = [];
    if (refused) problems.push("access");
    if (access.some((item) => item.paths?.tone === "warn" || item.paths?.tone === "bad")) problems.push("paths");
    if (store.recovery_manifest?.error) problems.push("record");
    if (pendingVMs) problems.push("import");
    const sound = statusTone(state) === "ok" || statusTone(state) === "info";
    // "Healthy" would hide degraded paths, and "Needs attention" says less than the record problem behind it.
    const replaced =
      (sound && problems.some((flag) => flag !== "import")) ||
      (state === "needs_attention" && problems.includes("record"));

    const total = store.access?.total_bytes ?? 0;
    const free = store.access?.available_bytes;
    const used = Math.max(0, total - (free ?? 0));

    return {
      key: `${store.cluster_id}:${store.id || store.operation_id}`,
      store,
      scope,
      place: scope === "Shared" ? "Shared" : scope === "Per host" ? "Every host" : hostName,
      clusterName,
      hostName,
      kind: store.kind || "local",
      type,
      source,
      shortSource: briefSource,
      fresh,
      state,
      reason: unavailable ? "" : fresh ? problemReason(store, access, refused) : `${hostName} is not reporting`,
      flags: replaced ? problems : [state, ...problems],
      attention: sound || replaced ? problems : [state, ...problems],
      access,
      capacity:
        total > 0 && free !== undefined && free >= 0
          ? { total, free, used, percent: Math.min(100, Math.round((used / total) * 100)) }
          : null,
      vms,
      pendingVMs,
      search: [
        store.name, type, store.kind || "local", store.path, source, briefSource, hostName, clusterName, state,
        ...vms.map((vm) => vm.name),
      ].join(" ").toLowerCase(),
    };
  });
}

// Registrations of one export or share, in several folders or clusters, report the same space.
function capacityKey(row: RepositoryRow): string {
  const { nfs, smb } = row.store.source ?? {};
  return nfs ? `nfs:${nfs.server}:${nfs.export}` : smb ? `smb:${smb.server}/${smb.share}` : row.key;
}

export function capacitySummary(rows: RepositoryRow[]) {
  const counted = new Set<string>();
  let total = 0;
  let free = 0;
  let missing = 0;
  for (const row of rows) {
    if (row.fresh && row.capacity) {
      const key = capacityKey(row);
      if (counted.has(key)) continue;
      counted.add(key);
      total += row.capacity.total;
      free += row.capacity.free;
    } else missing += 1;
  }
  return { total, free, missing };
}

export function attentionItems(rows: RepositoryRow[]): { flag: string; label: string; names: string }[] {
  const byFlag = new Map<string, RepositoryRow[]>();
  for (const row of rows) {
    for (const flag of row.attention) {
      const list = byFlag.get(flag);
      if (list) list.push(row);
      else byFlag.set(flag, [row]);
    }
  }
  const severity = (flag: string) => (statusTone(flag) === "bad" ? 0 : 1);
  return [...byFlag].sort(([a], [b]) => severity(a) - severity(b)).map(([flag, hit]) => {
    const vms = hit.reduce((sum, row) => sum + row.pendingVMs, 0);
    const label =
      flag === "import"
        ? `${vms} ${vms === 1 ? "VM" : "VMs"} awaiting import`
        : flag === "access"
          ? `${hit.length} with a host access problem`
          : flag === "paths"
            ? `${hit.length} with degraded paths`
            : flag === "record"
              ? `${hit.length} with a recovery record problem`
              : `${hit.length} ${flagLabel(flag).toLowerCase()}`;
    return { flag, label, names: hit.map((row) => `${row.store.name} (${row.place})`).join(", ") };
  });
}

// Options come from what is listed, so a filter never offers a choice with nothing behind it.
export function countOptions(values: { value: string; label: string }[]): FilterOption[] {
  const options = new Map<string, FilterOption>();
  for (const { value, label } of values) {
    const option = options.get(value);
    if (option) option.count += 1;
    else options.set(value, { value, label, count: 1 });
  }
  return [...options.values()].sort((a, b) => collator.compare(a.label, b.label));
}

const picked = (chosen: string[], values: string[]) =>
  chosen.length === 0 || values.some((value) => chosen.includes(value));

export const filterRepositories = (rows: RepositoryRow[], query: string, filters: RepositoryFilters) =>
  rows.filter(
    (row) =>
      (!query || row.search.includes(query)) &&
      (filters.type.length === 0 || filters.type.includes(row.kind)) &&
      picked(filters.status, row.flags) &&
      (filters.host.length === 0 ||
        filters.host.includes(row.store.host_id) ||
        row.access.some((item) => filters.host.includes(item.host.id))),
  );

const TONE_RANK = { bad: 0, warn: 1, neutral: 2, info: 3, ok: 4 };
const statusRank = (row: RepositoryRow) =>
  row.attention.length ? Math.min(1, TONE_RANK[statusTone(row.state)]) : TONE_RANK[statusTone(row.state)];

export function sortRepositories(rows: RepositoryRow[], { by, desc }: Sort<RepositorySortKey>): RepositoryRow[] {
  return [...rows].sort((a, b) => {
    // Repositories with no reported capacity stay last in both directions.
    if (by === "free" && Boolean(a.capacity) !== Boolean(b.capacity)) return a.capacity ? -1 : 1;
    const order =
      by === "type" ? compareText(a.type, b.type)
        : by === "free" ? (a.capacity?.free ?? 0) - (b.capacity?.free ?? 0)
          : by === "vms" ? a.vms.length - b.vms.length
            : by === "status" ? statusRank(a) - statusRank(b)
              : compareText(a.store.name, b.store.name);
    return (desc ? -order : order) || compareText(a.store.name, b.store.name) || compareText(a.place, b.place);
  });
}

type RepositoryGroup = { key: string; label: string; rows: RepositoryRow[] };

export function groupRepositories(rows: RepositoryRow[], by: GroupBy, showCluster: boolean): RepositoryGroup[] {
  if (by === "none") return rows.length ? [{ key: "all", label: "", rows }] : [];
  const groups = new Map<string, RepositoryGroup & { rank: number }>();
  for (const row of rows) {
    const local = by === "scope" && row.scope === "One host";
    const key = by === "type" ? row.kind : local ? row.store.host_id : row.scope;
    const group = groups.get(key);
    if (group) {
      group.rows.push(row);
      continue;
    }
    const label = by === "type" ? row.type : local && showCluster ? `${row.place} · ${row.clusterName}` : row.place;
    const rank = by === "type" ? 0 : row.scope === "Shared" ? 0 : row.scope === "Per host" ? 1 : 2;
    groups.set(key, { key, label, rank, rows: [row] });
  }
  return [...groups.values()]
    .sort((a, b) => a.rank - b.rank || compareText(a.label, b.label))
    .map(({ key, label, rows: groupRows }) => ({ key, label, rows: groupRows }));
}

export type RepositoryBlockerContext = Pick<ShellContext, "access" | "unavailable" | "busy"> & {
  data: Pick<Data, "clusters" | "hosts">;
};

// Why each action is off for this repository, or "" when it is available.
export function repositoryBlockers(
  store: Storage,
  ctx: RepositoryBlockerContext,
  lookup?: { clusters: Map<string, Cluster>; hosts: Map<string, Host> },
) {
  const { clusters, hosts } = ctx.data;
  const cluster = lookup?.clusters.get(store.cluster_id) ?? clusters.find((c) => c.id === store.cluster_id);
  const place = { cluster_id: store.cluster_id, site_id: cluster?.site_id };
  const canManage = allows(ctx.access, "storage.manage", place);
  const canDelete = allows(ctx.access, "storage.delete", place);
  const hostSource = lookup?.hosts ?? hosts;
  const settingUp = "Wait for this repository to finish setting up.";
  const lifecycle = !storageOwnerFresh(store, hostSource)
    ? storageBlockedReason(store, hostSource)
    : !store.id || !storageLifecycleReady(store)
      ? settingUp
      : "";
  const unavailable = ctx.unavailable ? "Storage inventory is unavailable." : "";
  const waiting = unavailable || (ctx.busy ? "Wait for the current request to finish." : "");
  const removed = store.tombstone ? "This repository is already marked for removal." : "";
  const masterID = cluster?.master_host_id;
  const master = masterID ? lookup?.hosts.get(masterID) ?? hosts.find((host) => host.id === masterID) : undefined;
  return {
    inspect: store.id ? "" : settingUp,
    browse:
      (canManage ? "" : storageBrowsable(store) ? refusal("browse files") : refusal("list storage volumes")) ||
      lifecycle ||
      removed ||
      unavailable,
    recheck: (canManage ? "" : refusal("recheck storage")) || lifecycle || waiting,
    edit: (canManage ? "" : refusal("change storage")) || lifecycle || removed || waiting,
    detach:
      (canDelete ? "" : refusal("detach storage")) ||
      (defaultLocalStorage(store) ? "Default host storage cannot be detached." : "") ||
      lifecycle ||
      removed ||
      waiting,
    importVMs: storageImportVMsBlocker(store, master, canManage ? "" : refusal("change storage")) || waiting,
  };
}

export type RepositoryBlockers = ReturnType<typeof repositoryBlockers>;

export function buildRepositoryBlockers(
  rows: RepositoryRow[],
  ctx: RepositoryBlockerContext,
): Map<string, RepositoryBlockers> {
  const lookup = {
    clusters: new Map(ctx.data.clusters.map((cluster) => [cluster.id, cluster])),
    hosts: new Map(ctx.data.hosts.map((host) => [host.id, host])),
  };
  return new Map(rows.map((row) => [row.key, repositoryBlockers(row.store, ctx, lookup)]));
}

export function isoSummaryByStore(media: Media[]): Map<string, { count: number; bytes: number }> {
  const summary = new Map<string, { count: number; bytes: number }>();
  for (const item of media) {
    if (!item.storage_id) continue;
    const entry = summary.get(item.storage_id);
    const bytes = item.size_bytes || 0;
    if (entry) {
      entry.count += 1;
      entry.bytes += bytes;
    } else {
      summary.set(item.storage_id, { count: 1, bytes });
    }
  }
  return summary;
}

export const isoStateLabel = (state: string) => (state === "succeeded" ? "Ready" : flagLabel(state));

export type ISORow = {
  media: Media;
  repository: string;
  place: string;
  folder: string;
  state: string;
  hostName: string;
  search: string;
};

export function isoRows(
  data: Pick<Data, "storage" | "hosts">,
  media: Media[],
  unavailable: boolean,
): ISORow[] {
  const stores = new Map(data.storage.map((store) => [store.id, store]));
  const hosts = new Map(data.hosts.map((host) => [host.id, host]));
  return media.map((item) => {
    const store = stores.get(item.storage_id);
    const host = hosts.get(item.host_id);
    const hostName = host?.hostname || item.host_id;
    const hostFresh = !unavailable && Boolean(host && !host.revoked && host.connection === "fresh");
    const repository = store?.name || item.storage_id;
    const file = item.file || "";
    return {
      media: item,
      repository,
      place: store && isSharedStorage(store) ? "Shared" : hostName,
      folder: file.endsWith(`/${item.name}`) ? file.slice(0, -item.name.length - 1) : file === item.name ? "" : file,
      state: item.status === "succeeded" && !hostFresh ? "stale" : item.status,
      hostName,
      search: [item.name, file, repository, hostName, item.status].join(" ").toLowerCase(),
    };
  });
}

export const filterISOs = (rows: ISORow[], query: string, filters: ISOFilters) =>
  rows.filter(
    (row) =>
      (!query || row.search.includes(query)) &&
      (filters.repository.length === 0 || filters.repository.includes(row.media.storage_id)) &&
      (filters.status.length === 0 || filters.status.includes(row.state)),
  );

export function sortISOs(rows: ISORow[], { by, desc }: Sort<ISOSortKey>): ISORow[] {
  return [...rows].sort((a, b) => {
    const aSize = (a.media.size_bytes || 0) > 0 ? a.media.size_bytes : 0;
    const bSize = (b.media.size_bytes || 0) > 0 ? b.media.size_bytes : 0;
    // ISOs with unknown size stay last in both directions.
    if (by === "size" && (aSize > 0) !== (bSize > 0)) return aSize > 0 ? -1 : 1;
    const order =
      by === "size" ? aSize - bSize
        : by === "repository" ? compareText(a.repository, b.repository) || compareText(a.place, b.place)
          : by === "status" ? TONE_RANK[statusTone(a.state)] - TONE_RANK[statusTone(b.state)]
            : compareText(a.media.name, b.media.name);
    return (desc ? -order : order) || compareText(a.media.name, b.media.name) || compareText(a.folder, b.folder);
  });
}

export type StorageView = { group: GroupBy; sort: Sort<RepositorySortKey>; isoSort: Sort<ISOSortKey> };

const VIEW_KEY = "nex.storage.view";
const REPOSITORY_SORTS: RepositorySortKey[] = ["name", "type", "free", "vms", "status"];
const ISO_SORTS: ISOSortKey[] = ["name", "repository", "size", "status"];

function savedSort<K extends string>(saved: Partial<Sort<K>> | undefined, keys: K[], fallback: K): Sort<K> {
  const by = keys.find((key) => key === saved?.by);
  return by ? { by, desc: saved?.desc === true } : { by: fallback, desc: false };
}

export function readStorageView(): StorageView {
  let saved: Partial<StorageView> | null = null;
  try {
    saved = JSON.parse(readPreference(VIEW_KEY) || "null");
  } catch {
    /* an unreadable preference falls back to the defaults */
  }
  return {
    group: saved?.group === "type" || saved?.group === "none" ? saved.group : "scope",
    sort: savedSort(saved?.sort, REPOSITORY_SORTS, "status"),
    isoSort: savedSort(saved?.isoSort, ISO_SORTS, "name"),
  };
}

export const writeStorageView = (view: StorageView) => writePreference(VIEW_KEY, JSON.stringify(view));
