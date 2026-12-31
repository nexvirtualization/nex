// SPDX-License-Identifier: AGPL-3.0-only
import type { API, Data, Host } from "./types";

export const emptyInventory: Data = {
  sites: [], clusters: [], hosts: [], operations: [], audit: [],
  vms: [], storage: [], networks: [], media: [],
};

type StateSnapshot = Omit<Data, "audit">;

export type PaginationMeta = {
  hasMore?: boolean;
  nextCursor?: string;
  operationsHasMore?: boolean;
  operationsNextCursor?: string;
};

const PAGINATION_META = Symbol.for("nex.paginationMeta");

export function attachPaginationMeta<T>(value: T, meta: PaginationMeta): T {
  if (value && typeof value === "object") {
    Object.defineProperty(value, PAGINATION_META, { value: meta, configurable: true, enumerable: false });
  }
  return value;
}

export function readPaginationMeta(value: unknown): PaginationMeta | undefined {
  if (!value || typeof value !== "object") return undefined;
  return (value as Record<symbol, PaginationMeta | undefined>)[PAGINATION_META];
}

// Top-level keys owned by summarizeInventory (internal/controller/http_perf.go);
// detail-only keys (disks, cpu_models, cpu_baseline, vms, and full management_network spec/current)
// are omitted or serialized as null in summary responses and must never overwrite loaded detail.
const SUMMARY_TOP_KEYS = [
  "current_usage",
  "observed_at",
  "hostname",
  "cpu_model",
  "cpu_count",
  "memory_bytes",
  "virtualization",
  "os_version",
  "agent_version",
  "nics",
  "uptime_seconds",
  "checks",
  "image",
] as const;

// Keys owned by summarizeInventory (internal/controller/http_perf.go); absence in a summary
// poll means the operation completed and must clear any previously loaded value.
const SUMMARY_MANAGED_KEYS = [
  "disk_migrations",
  "iso_downloads",
  "cluster_vm_migrations",
  "cluster_vm_cross_site",
  "cluster_convergence",
  "storage_initializations",
  "bond_network_operations",
] as const;

function hasFullInventoryDetail(inv: Host["inventory"] | null | undefined): boolean {
  if (!inv) return false;
  const raw = inv as Record<string, unknown>;
  const managed = (inv.managed ?? null) as Record<string, unknown> | null;
  const mn = raw.management_network as { current?: unknown; spec?: unknown } | null | undefined;
  return Boolean(
    (Array.isArray(inv.disks) && inv.disks.length)
    || (Array.isArray(raw.cpu_models) && raw.cpu_models.length)
    || Boolean(raw.cpu_baseline)
    || (Array.isArray(raw.vms) && raw.vms.length)
    || Boolean(mn?.current || mn?.spec)
    || Boolean(managed?.membership)
    || (Array.isArray(managed?.private_transports) && managed.private_transports.length)
    || (Array.isArray(managed?.bond_member_choices) && managed.bond_member_choices.length)
    || (Array.isArray(managed?.zfs_provisions) && managed.zfs_provisions.length)
    || (Array.isArray(managed?.outcomes) && managed.outcomes.length)
  );
}

// Preserve previously loaded full host inventory (disks, cpu_models, cpu_baseline, vms, and
// detail-only managed fields) when a summary poll arrives while always applying every
// summary-owned field and clearing absent summary fields/progress entries.
export function mergeSummaryHosts(next: Host[], prev?: Host[]): Host[] {
  if (!prev?.length) return next;
  const prevByID = new Map(prev.map(h => [h.id, h]));
  let changed = false;
  const merged = next.map(h => {
    const old = prevByID.get(h.id);
    if (!old?.inventory || !h.inventory) return h;
    // If the incoming host already carries full detail (e.g. legacy /hosts fallback), use it directly.
    if (hasFullInventoryDetail(h.inventory)) return h;
    if (!hasFullInventoryDetail(old.inventory)) return h;
    changed = true;
    const nextInv = h.inventory as Record<string, unknown>;
    const combinedInv: Record<string, unknown> = { ...(old.inventory as Record<string, unknown>) };
    for (const k of SUMMARY_TOP_KEYS) {
      if (nextInv[k] !== undefined) {
        combinedInv[k] = nextInv[k];
      } else {
        delete combinedInv[k];
      }
    }
    const nextMN = h.inventory.management_network;
    const oldMN = old.inventory.management_network;
    if (nextMN) {
      combinedInv.management_network = oldMN && oldMN.operation_id === nextMN.operation_id
        ? { ...oldMN, ...nextMN }
        : nextMN;
    } else if (oldMN?.stage === "applied") {
      delete combinedInv.management_network;
    }
    const oldManaged = (old.inventory.managed ?? null) as Record<string, unknown> | null;
    if (oldManaged) {
      const nextManaged = (h.inventory.managed ?? null) as Record<string, unknown> | null;
      const combinedManaged: Record<string, unknown> = { ...oldManaged };
      for (const k of SUMMARY_MANAGED_KEYS) {
        if (nextManaged && nextManaged[k] !== undefined) {
          combinedManaged[k] = nextManaged[k];
        } else {
          delete combinedManaged[k];
        }
      }
      if (nextManaged) {
        for (const [k, v] of Object.entries(nextManaged)) {
          if (v !== undefined) combinedManaged[k] = v;
        }
      }
      combinedInv.managed = combinedManaged;
    } else if (h.inventory.managed !== undefined) {
      combinedInv.managed = h.inventory.managed;
    } else {
      delete combinedInv.managed;
    }
    return {
      ...h,
      inventory: combinedInv as Host["inventory"],
    };
  });
  return changed ? merged : next;
}

// Both consoles consume the same snapshot: the batched GET /api/v1/state endpoint (summary hosts,
// latest 50 operations, no audit) with ETag 304 support.
export async function readInventory(api: API, prev?: Data): Promise<Data> {
  const snap = await api<StateSnapshot>("state?operations_limit=50");
  const hosts = snap.hosts ?? [];
  const operations = snap.operations ?? [];
  const snapMeta = readPaginationMeta(snap);
  if (snapMeta && (snapMeta.operationsHasMore !== undefined || snapMeta.operationsNextCursor !== undefined)) {
    attachPaginationMeta(operations, {
      hasMore: snapMeta.operationsHasMore,
      nextCursor: snapMeta.operationsNextCursor,
    });
  }
  if (
    prev
    && prev.sites === snap.sites
    && prev.clusters === snap.clusters
    && prev.hosts === hosts
    && prev.vms === snap.vms
    && prev.storage === snap.storage
    && prev.networks === snap.networks
    && prev.media === snap.media
    && prev.operations === operations
  ) {
    return prev;
  }
  return {
    sites: snap.sites ?? [],
    clusters: snap.clusters ?? [],
    hosts,
    operations,
    audit: prev?.audit ?? [],
    vms: snap.vms ?? [],
    storage: snap.storage ?? [],
    networks: snap.networks ?? [],
    media: snap.media ?? [],
  };
}

export async function loadFullHosts(api: API, hostID?: string): Promise<Host[]> {
  const path = hostID ? `hosts?id=${encodeURIComponent(hostID)}&include=inventory` : "hosts?include=inventory";
  return (await api<Host[] | null>(path)) ?? [];
}
