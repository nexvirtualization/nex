// SPDX-License-Identifier: AGPL-3.0-only
// Unit tests for Storage page view helpers: rows, capacity, filters, sorting, grouping, blockers and preferences.
import assert from "node:assert/strict";
import { bundleExports, fullAccess } from "./test-helpers.mjs";

const {
  NO_ISO_FILTERS,
  NO_REPOSITORY_FILTERS,
  attentionItems,
  buildRepositoryBlockers,
  capacitySummary,
  countOptions,
  filterISOs,
  filterRepositories,
  filtersActive,
  flagLabel,
  groupRepositories,
  isoRows,
  isoStateLabel,
  isoSummaryByStore,
  readStorageView,
  repositoryBlockers,
  repositoryRows,
  sortISOs,
  sortRepositories,
  writeStorageView,
} = await bundleExports(`
  export * from "./controller-ui/pages/storage/storage-view";
`, "storage-view");

const now = new Date().toISOString();
const clusterA = { id: "c-a", name: "Alpha", site_id: "s-1", master_host_id: "h-1" };
const clusterB = { id: "c-b", name: "Beta", site_id: "s-1", master_host_id: "h-4" };
const host = (id, hostname, extra = {}) => ({
  id,
  hostname,
  cluster_id: clusterA.id,
  connection: "fresh",
  revoked: false,
  capabilities: ["iscsi-shared-lvm", "storage-iscsi-inspect-v1"],
  ...extra,
});
const h1 = host("h-1", "alpha");
const h2 = host("h-2", "01-node");
const h3 = host("h-3", "2-node");
const hStale = host("h-stale", "offline-node", { connection: "stale" });

const store = (id, name, extra = {}) => ({
  id,
  cluster_id: clusterA.id,
  host_id: h1.id,
  name,
  kind: "local",
  path: `/srv/${id || "pending"}`,
  status: "succeeded",
  generation: 1,
  access: {
    status: "healthy",
    readable: true,
    writable: true,
    observed_at: now,
    total_bytes: 1000,
    available_bytes: 400,
  },
  ...extra,
});

const baseData = (overrides = {}) => ({
  clusters: [clusterA],
  hosts: [h1, h2],
  storage: [],
  vms: [],
  ...overrides,
});

const makeCtx = (overrides = {}) => ({
  data: {
    clusters: overrides.data?.clusters ?? [clusterA],
    hosts: overrides.data?.hosts ?? [h1, h2],
  },
  access: overrides.access ?? fullAccess,
  busy: overrides.busy ?? false,
  unavailable: overrides.unavailable ?? false,
});

const scopedAccess = (permissions) => ({
  full_access: false,
  access: [{ scope: { cluster_id: clusterA.id }, permissions }],
});

// capacitySummary: NFS/SMB deduplication, stale-host exclusion, missing capacity, unavailable inventory.
{
  const nfs1 = store("nfs-1", "Media", {
    kind: "nfs",
    source: { nfs: { server: "nas.local", export: "/export/vms", directory: "a" } },
    access: { status: "healthy", readable: true, writable: true, observed_at: now, total_bytes: 1000, available_bytes: 600 },
  });
  const nfs2 = store("nfs-2", "Media sub", {
    kind: "nfs",
    cluster_id: clusterB.id,
    host_id: h2.id,
    source: { nfs: { server: "nas.local", export: "/export/vms", directory: "b" } },
    access: { status: "healthy", readable: true, writable: true, observed_at: now, total_bytes: 1000, available_bytes: 600 },
  });
  const nfsOther = store("nfs-3", "Other export", {
    kind: "nfs",
    source: { nfs: { server: "nas.local", export: "/export/iso" } },
    access: { status: "healthy", readable: true, writable: true, observed_at: now, total_bytes: 500, available_bytes: 200 },
  });
  const smb1 = store("smb-1", "Share 1", {
    kind: "smb",
    source: { smb: { server: "files.local", share: "vmstore", directory: "one" } },
    access: { status: "healthy", readable: true, writable: true, observed_at: now, total_bytes: 800, available_bytes: 300 },
  });
  const smb2 = store("smb-2", "Share 2", {
    kind: "smb",
    source: { smb: { server: "files.local", share: "vmstore", directory: "two" } },
    access: { status: "healthy", readable: true, writable: true, observed_at: now, total_bytes: 800, available_bytes: 300 },
  });
  const staleStore = store("stale-1", "Offline local", {
    host_id: hStale.id,
    access: { status: "healthy", readable: true, writable: true, observed_at: now, total_bytes: 9999, available_bytes: 8888 },
  });
  const noCapacity = store("nocap-1", "No cap", {
    access: { status: "healthy", readable: true, writable: true, observed_at: now },
  });

  const allStores = [nfs1, nfs2, nfsOther, smb1, smb2, staleStore, noCapacity];
  const data = baseData({ clusters: [clusterA, clusterB], hosts: [h1, h2, hStale] });
  const rows = repositoryRows(data, allStores, false);
  assert.deepEqual(capacitySummary(rows), {
    total: 1000 + 500 + 800,
    free: 600 + 200 + 300,
    missing: 2,
  });

  const unavailableRows = repositoryRows(data, allStores, true);
  assert.deepEqual(capacitySummary(unavailableRows), {
    total: 0,
    free: 0,
    missing: allStores.length,
  });
}

// repositoryRows: VM attribution, falsy disk storage_id, empty store.id gating, flags, and attentionItems.
{
  const ready = store("s-1", "Fast NVMe", {
    recovery_manifest: { written_at: now, vms: 2, pending: [{ vm_id: "p1", name: "app-1" }, { vm_id: "p2", name: "app-2" }] },
  });
  const initializing = store("", "Setting up", {
    operation_id: "op-init-1",
    status: "running",
    recovery_manifest: { written_at: now, vms: 1, pending: [{ vm_id: "p3", name: "ghost" }] },
  });
  const recordBroken1 = store("s-rec-1", "Archive A", {
    recovery_manifest: { written_at: "0001-01-01T00:00:00Z", vms: 0, error: "checksum mismatch" },
  });
  const recordBroken2 = store("s-rec-2", "Archive B", {
    host_id: h2.id,
    recovery_manifest: { written_at: "0001-01-01T00:00:00Z", vms: 0, error: "unreadable" },
  });
  const down = store("s-down", "Down NAS", {
    kind: "nfs",
    source: { nfs: { server: "10.0.0.9", export: "/down" } },
    access: { status: "unavailable", readable: false, writable: false, error: "mount timed out", observed_at: now },
    member_access: [
      { repository_id: "s-down", host_id: h2.id, generation: 1, identity: "id", readable: false, writable: false, qemu_writable: false, locking: false, observed_at: now },
    ],
  });
  const iscsi = store("s-iscsi", "SAN LUN", {
    kind: "iscsi",
    source: { iscsi: { portal: "10.0.0.10:3260", additional_portals: ["10.0.0.11:3260"], target_iqn: "iqn.san", lun: 2, wwid: "wwid-1", mode: "shared_lvm" } },
    access: {
      status: "healthy",
      readable: true,
      writable: true,
      observed_at: now,
      iscsi_paths: [{ portal: "10.0.0.10:3260", state: "active" }, { portal: "10.0.0.11:3260", state: "failed" }],
    },
    member_access: [
      {
        repository_id: "s-iscsi",
        host_id: h2.id,
        generation: 1,
        identity: "id",
        readable: true,
        writable: true,
        qemu_writable: true,
        locking: true,
        observed_at: now,
        iscsi_paths: [{ portal: "10.0.0.10:3260", state: "active" }, { portal: "10.0.0.11:3260", state: "active" }],
      },
    ],
  });

  const vms = [
    { id: "vm-1", name: "web-01", cluster_id: clusterA.id, spec: { disks: [{ storage_id: "s-1" }, { storage_id: "s-1" }, { storage_id: "" }, { storage_id: undefined }] } },
    { id: "vm-2", name: "other-cluster", cluster_id: clusterB.id, spec: { disks: [{ storage_id: "s-1" }] } },
    { id: "vm-3", name: "empty-disk-id", cluster_id: clusterA.id, spec: { disks: [{ storage_id: "" }] } },
  ];

  const data = baseData({ clusters: [clusterA, clusterB], hosts: [h1, h2], vms });
  const rows = repositoryRows(data, [ready, initializing, recordBroken1, recordBroken2, down, iscsi], false);
  const byID = new Map(rows.map((r) => [r.store.id || r.store.operation_id, r]));

  // VM attribution deduplicates per-VM disks, respects cluster_id, and ignores falsy storage_id.
  assert.deepEqual(byID.get("s-1").vms.map((v) => v.id), ["vm-1"]);
  assert.equal(byID.get("s-1").pendingVMs, 2);
  assert.deepEqual(byID.get("s-1").flags, ["healthy", "import"]);
  assert.deepEqual(byID.get("s-1").attention, ["import"]);

  // Empty store.id gates vms and pendingVMs to empty / 0.
  assert.deepEqual(byID.get("op-init-1").vms, []);
  assert.equal(byID.get("op-init-1").pendingVMs, 0);

  // Record problem replaces needs_attention with the specific "record" flag.
  assert.deepEqual(byID.get("s-rec-1").flags, ["record"]);
  assert.deepEqual(byID.get("s-rec-1").attention, ["record"]);

  // Unavailable store does not duplicate "access" alongside "unavailable".
  assert.deepEqual(byID.get("s-down").flags, ["unavailable"]);
  assert.equal(byID.get("s-down").reason, "mount timed out");

  // iSCSI strips default :3260 port in shortSource and replaces healthy with paths flag when degraded.
  assert.equal(byID.get("s-iscsi").shortSource, "10.0.0.10 · LUN 2");
  assert.deepEqual(byID.get("s-iscsi").flags, ["paths"]);
  assert.deepEqual(byID.get("s-iscsi").attention, ["paths"]);

  // attentionItems groups multiple rows under one flag and puts bad severity first.
  const items = attentionItems(rows);
  assert.equal(items[0].flag, "unavailable");
  assert.equal(items[0].label, "1 unavailable");
  assert.equal(items[0].names, "Down NAS (Shared)");
  const recordItem = items.find((i) => i.flag === "record");
  assert.equal(recordItem.label, "2 with a recovery record problem");
  assert.equal(recordItem.names, "Archive A (alpha), Archive B (01-node)");
  const importItem = items.find((i) => i.flag === "import");
  assert.equal(importItem.label, "2 VMs awaiting import");
  const pathsItem = items.find((i) => i.flag === "paths");
  assert.equal(pathsItem.label, "1 with degraded paths");

  // Singular pending VM wording.
  const singlePending = store("s-one", "One pending", {
    recovery_manifest: { written_at: now, vms: 1, pending: [{ vm_id: "p1", name: "solo" }] },
  });
  assert.equal(attentionItems(repositoryRows(data, [singlePending], false))[0].label, "1 VM awaiting import");
  assert.equal(flagLabel("stale"), "Unknown");
  assert.equal(flagLabel("record"), "Recovery record problem");
}

// filterRepositories, filtersActive, countOptions.
{
  const nfs = store("s-nfs", "Shared NFS", {
    kind: "nfs",
    host_id: h1.id,
    source: { nfs: { server: "nas", export: "/vms" } },
    member_access: [
      { repository_id: "s-nfs", host_id: h2.id, generation: 1, identity: "id", readable: true, writable: true, qemu_writable: true, locking: true, observed_at: now },
    ],
  });
  const local = store("s-loc", "Local SSD", {
    kind: "local",
    host_id: h2.id,
  });
  const broken = store("s-bad", "Broken ZFS", {
    kind: "zfs",
    host_id: h1.id,
    source: { zfs: { pool: "tank", dataset: "tank/vms", mount_path: "/tank/vms" } },
    access: { status: "unavailable", readable: false, writable: false, error: "pool faulted", observed_at: now },
  });
  const data = baseData({
    hosts: [h1, h2],
    vms: [{ id: "vm-db", name: "postgres-prod", cluster_id: clusterA.id, spec: { disks: [{ storage_id: "s-loc" }] } }],
  });
  const rows = repositoryRows(data, [nfs, local, broken], false);

  assert.equal(filtersActive(NO_REPOSITORY_FILTERS), false);
  assert.equal(filtersActive({ ...NO_REPOSITORY_FILTERS, type: ["nfs"] }), true);

  assert.equal(filterRepositories(rows, "", NO_REPOSITORY_FILTERS).length, 3);
  assert.deepEqual(filterRepositories(rows, "postgres", NO_REPOSITORY_FILTERS).map((r) => r.store.id), ["s-loc"]);
  assert.deepEqual(filterRepositories(rows, "", { ...NO_REPOSITORY_FILTERS, type: ["zfs"] }).map((r) => r.store.id), ["s-bad"]);
  assert.deepEqual(filterRepositories(rows, "", { ...NO_REPOSITORY_FILTERS, status: ["unavailable"] }).map((r) => r.store.id), ["s-bad"]);
  // Host filter matches both owner host_id and member access hosts.
  assert.deepEqual(filterRepositories(rows, "", { ...NO_REPOSITORY_FILTERS, host: [h2.id] }).map((r) => r.store.id), ["s-nfs", "s-loc"]);
  // Combined query + type + status + host filters.
  assert.deepEqual(
    filterRepositories(rows, "shared", { type: ["nfs"], status: ["healthy"], host: [h2.id] }).map((r) => r.store.id),
    ["s-nfs"],
  );
  assert.deepEqual(
    filterRepositories(rows, "shared", { type: ["local"], status: ["healthy"], host: [h2.id] }),
    [],
  );

  assert.deepEqual(
    countOptions([
      { value: "b", label: "Node 10" },
      { value: "a", label: "Node 2" },
      { value: "a", label: "Node 2" },
    ]),
    [
      { value: "a", label: "Node 2", count: 2 },
      { value: "b", label: "Node 10", count: 1 },
    ],
  );
}

// sortRepositories: name, type, free (unreported pinned last in asc & desc), vms, status, and place tiebreak.
{
  const aHost1 = store("a1", "Data", {
    kind: "local",
    host_id: h2.id,
    access: { status: "healthy", readable: true, writable: true, observed_at: now, total_bytes: 1000, available_bytes: 200 },
  });
  const aHost2 = store("a2", "Data", {
    kind: "local",
    host_id: h1.id,
    access: { status: "healthy", readable: true, writable: true, observed_at: now, total_bytes: 1000, available_bytes: 800 },
  });
  const noCap = store("nc", "Zeta", {
    kind: "nfs",
    host_id: h1.id,
    source: { nfs: { server: "nas", export: "/z" } },
    access: { status: "unavailable", readable: false, writable: false, observed_at: now },
  });
  const mid = store("md", "Beta", {
    kind: "zfs",
    host_id: h1.id,
    source: { zfs: { pool: "p", dataset: "p/d", mount_path: "/p/d" } },
    access: { status: "degraded", readable: true, writable: true, observed_at: now, total_bytes: 1000, available_bytes: 500 },
  });
  const data = baseData({
    hosts: [h1, h2],
    vms: [
      { id: "v1", name: "v1", cluster_id: clusterA.id, spec: { disks: [{ storage_id: "a1" }] } },
      { id: "v2", name: "v2", cluster_id: clusterA.id, spec: { disks: [{ storage_id: "a1" }] } },
      { id: "v3", name: "v3", cluster_id: clusterA.id, spec: { disks: [{ storage_id: "md" }] } },
    ],
  });
  const rows = repositoryRows(data, [noCap, aHost2, mid, aHost1], false);

  // Name sort uses place tiebreaker when names match ("01-node" before "alpha").
  assert.deepEqual(sortRepositories(rows, { by: "name", desc: false }).map((r) => r.store.id), ["md", "a1", "a2", "nc"]);
  assert.deepEqual(sortRepositories(rows, { by: "name", desc: true }).map((r) => r.store.id), ["nc", "a1", "a2", "md"]);

  // Type sort ("External NFS" < "Local" < "ZFS Pool").
  assert.deepEqual(sortRepositories(rows, { by: "type", desc: false }).map((r) => r.store.id), ["nc", "a1", "a2", "md"]);
  assert.deepEqual(sortRepositories(rows, { by: "type", desc: true }).map((r) => r.store.id), ["md", "a1", "a2", "nc"]);

  // Free capacity sort pins unreported capacity last in BOTH ascending and descending order.
  assert.deepEqual(sortRepositories(rows, { by: "free", desc: false }).map((r) => r.store.id), ["a1", "md", "a2", "nc"]);
  assert.deepEqual(sortRepositories(rows, { by: "free", desc: true }).map((r) => r.store.id), ["a2", "md", "a1", "nc"]);

  // VM count sort.
  assert.deepEqual(sortRepositories(rows, { by: "vms", desc: true }).map((r) => r.store.id), ["a1", "md", "a2", "nc"]);
  assert.deepEqual(sortRepositories(rows, { by: "vms", desc: false }).map((r) => r.store.id), ["a2", "nc", "md", "a1"]);

  // Status sort: unavailable (bad) < degraded (warn) < healthy (ok).
  assert.deepEqual(sortRepositories(rows, { by: "status", desc: false }).map((r) => r.store.id), ["nc", "md", "a1", "a2"]);
  assert.deepEqual(sortRepositories(rows, { by: "status", desc: true }).map((r) => r.store.id), ["a1", "a2", "md", "nc"]);
}

// groupRepositories: "none", "type", and "scope" with numeric-prefixed hostnames after Shared & Per host.
{
  const shared = store("g-nfs", "Cluster NFS", {
    kind: "nfs",
    host_id: h1.id,
    source: { nfs: { server: "nas", export: "/shared" } },
  });
  const perHost = store("g-zfs", "Cluster ZFS", {
    kind: "zfs",
    host_id: h1.id,
    zfs_provisioned: true,
    zfs_scope: "cluster",
    source: { zfs: { pool: "nex-pool", dataset: "nex-pool/vms", mount_path: "/nex" } },
  });
  const on01 = store("g-h2", "Local 01", { kind: "local", host_id: h2.id });
  const on2 = store("g-h3", "Local 2", { kind: "local", host_id: h3.id });
  const onAlpha = store("g-h1", "Local alpha", { kind: "local", host_id: h1.id });

  const data = baseData({ hosts: [h1, h2, h3] });
  const rows = repositoryRows(data, [onAlpha, on2, on01, perHost, shared], false);

  assert.deepEqual(groupRepositories([], "none", false), []);
  const noneGroups = groupRepositories(rows, "none", false);
  assert.equal(noneGroups.length, 1);
  assert.equal(noneGroups[0].key, "all");
  assert.equal(noneGroups[0].label, "");
  assert.equal(noneGroups[0].rows.length, 5);

  const byType = groupRepositories(rows, "type", false);
  assert.deepEqual(byType.map((g) => g.label), ["External NFS", "Local", "ZFS Pool"]);
  assert.equal(byType[1].rows.length, 3);

  const byScope = groupRepositories(rows, "scope", false);
  assert.deepEqual(
    byScope.map((g) => g.label),
    ["Shared", "Every host", "01-node", "2-node", "alpha"],
  );

  const byScopeWithCluster = groupRepositories(rows, "scope", true);
  assert.deepEqual(
    byScopeWithCluster.map((g) => g.label),
    ["Shared", "Every host", "01-node · Alpha", "2-node · Alpha", "alpha · Alpha"],
  );
}

// repositoryBlockers & buildRepositoryBlockers: permissions, unavailable, iSCSI vs file-backed, default local, tombstone, busy, importVMs master check.
{
  const regular = store("b-local", "Extra local", { kind: "local", path: "/srv/extra" });
  const defaultLocal = store("b-def", "Default", { kind: "local", path: "/var/lib/libvirt/images" });
  const iscsiStore = store("b-iscsi", "SAN", {
    kind: "iscsi",
    source: { iscsi: { portal: "10.0.0.10:3260", target_iqn: "iqn.san", lun: 0, wwid: "w1", mode: "shared_lvm" } },
  });
  const tombstoned = store("b-tomb", "Removing", { tombstone: true });
  const pending = store("", "Setting up", { operation_id: "op-setup", status: "running" });

  // Full access on healthy fresh cluster allows every action on a non-default local store.
  const clear = repositoryBlockers(regular, makeCtx());
  assert.deepEqual(clear, { inspect: "", browse: "", recheck: "", edit: "", detach: "", importVMs: "" });

  // Missing storage.manage differentiates browse refusal text for file-backed vs iSCSI.
  const readOnlyCtx = makeCtx({ access: scopedAccess([]) });
  const fileBlocked = repositoryBlockers(regular, readOnlyCtx);
  assert.equal(fileBlocked.inspect, "");
  assert.equal(fileBlocked.browse, "You don't have permission to browse files.");
  assert.equal(fileBlocked.recheck, "You don't have permission to recheck storage.");
  assert.equal(fileBlocked.edit, "You don't have permission to change storage.");
  assert.equal(fileBlocked.detach, "You don't have permission to detach storage.");
  assert.equal(fileBlocked.importVMs, "You don't have permission to change storage.");

  const iscsiBlocked = repositoryBlockers(iscsiStore, readOnlyCtx);
  assert.equal(iscsiBlocked.browse, "You don't have permission to list storage volumes.");

  // Having storage.manage without storage.delete blocks only detach.
  const manageOnly = repositoryBlockers(regular, makeCtx({ access: scopedAccess(["storage.manage"]) }));
  assert.equal(manageOnly.browse, "");
  assert.equal(manageOnly.edit, "");
  assert.equal(manageOnly.detach, "You don't have permission to detach storage.");

  // Default local storage cannot be detached even with full access.
  const defBlockers = repositoryBlockers(defaultLocal, makeCtx());
  assert.equal(defBlockers.detach, "Default host storage cannot be detached.");
  assert.equal(defBlockers.edit, "");

  // Tombstone blocks browse, edit, and detach.
  const tombBlockers = repositoryBlockers(tombstoned, makeCtx());
  assert.equal(tombBlockers.browse, "This repository is already marked for removal.");
  assert.equal(tombBlockers.edit, "This repository is already marked for removal.");
  assert.equal(tombBlockers.detach, "This repository is already marked for removal.");
  assert.equal(tombBlockers.recheck, "");

  // Setting up (missing id) blocks inspect and lifecycle actions.
  const setupBlockers = repositoryBlockers(pending, makeCtx());
  assert.equal(setupBlockers.inspect, "Wait for this repository to finish setting up.");
  assert.equal(setupBlockers.browse, "Wait for this repository to finish setting up.");
  assert.equal(setupBlockers.detach, "Wait for this repository to finish setting up.");

  // ctx.unavailable blocks browse as well as mutating actions.
  const unavailableBlockers = repositoryBlockers(regular, makeCtx({ unavailable: true }));
  assert.equal(unavailableBlockers.inspect, "");
  assert.equal(unavailableBlockers.browse, "Storage inventory is unavailable.");
  assert.equal(unavailableBlockers.recheck, "Storage inventory is unavailable.");
  assert.equal(unavailableBlockers.edit, "Storage inventory is unavailable.");
  assert.equal(unavailableBlockers.detach, "Storage inventory is unavailable.");
  assert.equal(unavailableBlockers.importVMs, "Storage inventory is unavailable.");

  // ctx.busy blocks recheck, edit, detach, importVMs, while inspect and browse remain allowed.
  const busyBlockers = repositoryBlockers(regular, makeCtx({ busy: true }));
  assert.equal(busyBlockers.inspect, "");
  assert.equal(busyBlockers.browse, "");
  assert.equal(busyBlockers.recheck, "Wait for the current request to finish.");
  assert.equal(busyBlockers.edit, "Wait for the current request to finish.");
  assert.equal(busyBlockers.detach, "Wait for the current request to finish.");
  assert.equal(busyBlockers.importVMs, "Wait for the current request to finish.");

  // importVMs checks master freshness and iSCSI capabilities on the master host.
  const staleMasterCtx = makeCtx({ data: { hosts: [{ ...h1, connection: "stale" }, h2] } });
  assert.equal(
    repositoryBlockers(store("b-member", "Member local", { host_id: h2.id }), staleMasterCtx).importVMs,
    "Reconnect the cluster master before importing VMs.",
  );
  const noIscsiCapsCtx = makeCtx({ data: { hosts: [{ ...h1, capabilities: [] }, h2] } });
  assert.equal(
    repositoryBlockers(iscsiStore, noIscsiCapsCtx).importVMs,
    "The cluster master's iSCSI tools are not ready, so it cannot import VMs from iSCSI storage yet.",
  );
  assert.equal(repositoryBlockers(iscsiStore, makeCtx()).importVMs, "");

  // buildRepositoryBlockers keys every row by row.key.
  const ctx = makeCtx();
  const rows = repositoryRows({ vms: [], clusters: ctx.data.clusters, hosts: ctx.data.hosts }, [regular, defaultLocal], false);
  const map = buildRepositoryBlockers(rows, ctx);
  assert.equal(map.size, 2);
  assert.deepEqual(map.get(rows[0].key), repositoryBlockers(regular, ctx));
  assert.deepEqual(map.get(rows[1].key), repositoryBlockers(defaultLocal, ctx));
}

// isoSummaryByStore, isoRows, isoStateLabel, filterISOs, sortISOs.
{
  const mediaList = [
    { id: "m-1", cluster_id: clusterA.id, host_id: h1.id, storage_id: "iso-nfs", name: "ubuntu.iso", file: "isos/ubuntu.iso", size_bytes: 500, status: "succeeded" },
    { id: "m-2", cluster_id: clusterA.id, host_id: h1.id, storage_id: "iso-nfs", name: "alpine.iso", file: "alpine.iso", size_bytes: 100, status: "succeeded" },
    { id: "m-3", cluster_id: clusterA.id, host_id: h2.id, storage_id: "iso-loc", name: "empty.iso", file: "sub/empty.iso", size_bytes: 0, status: "failed", error: "bad hash" },
    { id: "m-4", cluster_id: clusterA.id, host_id: hStale.id, storage_id: "iso-stale", name: "unknown-size.iso", file: "unknown-size.iso", size_bytes: undefined, status: "succeeded" },
    { id: "m-orphan", cluster_id: clusterA.id, host_id: h1.id, storage_id: "", name: "ignored.iso", size_bytes: 999, status: "succeeded" },
  ];

  const summary = isoSummaryByStore(mediaList);
  assert.deepEqual(summary.get("iso-nfs"), { count: 2, bytes: 600 });
  assert.deepEqual(summary.get("iso-loc"), { count: 1, bytes: 0 });
  assert.deepEqual(summary.get("iso-stale"), { count: 1, bytes: 0 });
  assert.equal(summary.has(""), false);

  assert.equal(isoStateLabel("succeeded"), "Ready");
  assert.equal(isoStateLabel("stale"), "Unknown");
  assert.equal(isoStateLabel("failed"), "Failed");

  const stores = [
    store("iso-nfs", "Shared ISOs", { kind: "nfs", source: { nfs: { server: "nas", export: "/iso" } } }),
    store("iso-loc", "Local ISOs", { kind: "local", host_id: h2.id }),
    store("iso-stale", "Offline ISOs", { kind: "local", host_id: hStale.id }),
  ];
  const data = baseData({ hosts: [h1, h2, hStale], storage: stores });
  const rows = isoRows(data, mediaList.slice(0, 4), false);

  assert.equal(rows[0].place, "Shared");
  assert.equal(rows[0].folder, "isos");
  assert.equal(rows[0].state, "succeeded");
  assert.equal(rows[1].folder, "");
  assert.equal(rows[2].place, "01-node");
  assert.equal(rows[2].state, "failed");
  // Succeeded ISO on a stale host becomes stale; when inventory is unavailable all succeeded ISOs become stale.
  assert.equal(rows[3].state, "stale");
  const unavailISOs = isoRows(data, mediaList.slice(0, 4), true);
  assert.deepEqual(unavailISOs.map((r) => r.state), ["stale", "stale", "failed", "stale"]);

  // filterISOs
  assert.equal(filtersActive(NO_ISO_FILTERS), false);
  assert.equal(filterISOs(rows, "", NO_ISO_FILTERS).length, 4);
  assert.deepEqual(filterISOs(rows, "isos/ubuntu", NO_ISO_FILTERS).map((r) => r.media.id), ["m-1"]);
  assert.deepEqual(filterISOs(rows, "", { ...NO_ISO_FILTERS, repository: ["iso-nfs"] }).map((r) => r.media.id), ["m-1", "m-2"]);
  assert.deepEqual(filterISOs(rows, "", { ...NO_ISO_FILTERS, status: ["stale"] }).map((r) => r.media.id), ["m-4"]);
  assert.deepEqual(
    filterISOs(rows, "alpine", { repository: ["iso-nfs"], status: ["succeeded"] }).map((r) => r.media.id),
    ["m-2"],
  );

  // sortISOs: name, repository, status, and size with 0 / undefined pinned last in both directions.
  assert.deepEqual(sortISOs(rows, { by: "name", desc: false }).map((r) => r.media.id), ["m-2", "m-3", "m-1", "m-4"]);
  assert.deepEqual(sortISOs(rows, { by: "repository", desc: false }).map((r) => r.media.id), ["m-3", "m-4", "m-2", "m-1"]);
  assert.deepEqual(sortISOs(rows, { by: "status", desc: false }).map((r) => r.media.id), ["m-3", "m-4", "m-2", "m-1"]);
  assert.deepEqual(sortISOs(rows, { by: "size", desc: false }).map((r) => r.media.id), ["m-2", "m-1", "m-3", "m-4"]);
  assert.deepEqual(sortISOs(rows, { by: "size", desc: true }).map((r) => r.media.id), ["m-1", "m-2", "m-3", "m-4"]);
}

// readStorageView & writeStorageView: defaults, malformed/non-object JSON, allowlist validation, round-trip.
{
  const defaults = {
    group: "scope",
    sort: { by: "status", desc: false },
    isoSort: { by: "name", desc: false },
  };
  const bag = new Map();
  let throwOnRead = false;
  let throwOnWrite = false;
  const prevLocalStorage = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    value: {
      getItem(key) {
        if (throwOnRead) throw new Error("storage blocked");
        return bag.has(key) ? bag.get(key) : null;
      },
      setItem(key, value) {
        if (throwOnWrite) throw new Error("quota exceeded");
        bag.set(key, String(value));
      },
    },
  });

  try {
    // Missing preference -> defaults.
    assert.deepEqual(readStorageView(), defaults);

    // Corrupted JSON and non-object JSON values -> defaults.
    for (const raw of ["{bad json", "null", "42", '"scope"', "[]", "true"]) {
      bag.set("nex.storage.view", raw);
      assert.deepEqual(readStorageView(), defaults, raw);
    }

    // Invalid keys/values fall back per field while valid fields are kept.
    bag.set(
      "nex.storage.view",
      JSON.stringify({
        group: "host",
        sort: { by: "unknown", desc: true },
        isoSort: { by: "size", desc: "yes" },
      }),
    );
    assert.deepEqual(readStorageView(), {
      group: "scope",
      sort: { by: "status", desc: false },
      isoSort: { by: "size", desc: false },
    });

    // Valid round-trip via writeStorageView + readStorageView.
    const saved = {
      group: "type",
      sort: { by: "free", desc: true },
      isoSort: { by: "repository", desc: true },
    };
    writeStorageView(saved);
    assert.deepEqual(readStorageView(), saved);

    const noneGroup = {
      group: "none",
      sort: { by: "vms", desc: false },
      isoSort: { by: "status", desc: false },
    };
    writeStorageView(noneGroup);
    assert.deepEqual(readStorageView(), noneGroup);

    // Storage access errors are tolerated without throwing.
    throwOnRead = true;
    assert.deepEqual(readStorageView(), defaults);
    throwOnRead = false;
    throwOnWrite = true;
    assert.doesNotThrow(() => writeStorageView(saved));
  } finally {
    if (prevLocalStorage) Object.defineProperty(globalThis, "localStorage", prevLocalStorage);
    else delete globalThis.localStorage;
  }
}

console.log("Storage view helper checks passed");
