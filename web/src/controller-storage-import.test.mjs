// SPDX-License-Identifier: AGPL-3.0-only
// Register storage -> Import existing data for Local and ZFS, and the storage drawer's record status.
import assert from "node:assert/strict";
import React from "react";
import { bundleExports, fullAccess } from "./test-helpers.mjs";
import { mountUI, uiNodes } from "./ui-state-test-helpers.mjs";

const { ISOLibrary, RegisterStorageModal, UploadISOModal, FilterChip, StorageDrawer, StoragePage, recoveryRecordText, storageAccess } = await bundleExports(`
  export { ISOLibrary } from "./controller-ui/pages/storage/ISOLibrary";
  export { RegisterStorageModal, UploadISOModal } from "./controller-ui/pages/storage/StorageModals";
  export { FilterChip } from "./controller-ui/pages/storage/StorageListParts";
  export { StorageDrawer, recoveryRecordText } from "./controller-ui/pages/storage/StorageDrawer";
  export { StoragePage } from "./controller-ui/pages/storage/StoragePage";
  export { storageAccess } from "./storage-model";
`, "controller-storage-import");

globalThis.window = globalThis;
const cluster = { id: "cluster-a", name: "Alpha", site_id: "site-a", master_host_id: "host-a" };
const master = { id: "host-a", hostname: "alpha-01.example.test", cluster_id: cluster.id, connection: "fresh" };
const member = { id: "host-b", hostname: "alpha-02.example.test", cluster_id: cluster.id, connection: "fresh" };
const event = { preventDefault() {} };
const input = (value) => ({ currentTarget: { value } });
const text = (n) => [].concat(n.props?.children ?? []).filter((part) => typeof part === "string" || typeof part === "number").join("");
const find = (view, props) => view.nodes().find(({ props: actual }) => Object.entries(props).every(([k, v]) => Object.is(actual[k], v)));
const node = (view, props) => {
  const result = find(view, props);
  assert.ok(result, `Missing control ${JSON.stringify(props)}`);
  return result;
};

const filesystem = { uuid: "3f6c0b9e-1d2a-4c8e-9b7a-5e4d3c2b1a00", type: "ext4", label: "vmdata2", size_bytes: 4398046511104 };
const candidates = {
  local: [
    { kind: "local", path: "/srv/vmdata", browsable: true, recovery_record: true },
    { kind: "local", browsable: false, filesystem },
  ],
  zfs: [
    { kind: "zfs", browsable: false, zfs_pool: { name: "nex-pool", guid: "1", state: "ONLINE", nex_repository_id: "pool" } },
    { kind: "zfs", browsable: false, zfs_pool: { name: "moved-pool", guid: "2", state: "ONLINE", foreign: true, last_hostname: "old-node.example.test" } },
  ],
};

function open(kind, reply = {}) {
  const calls = { discover: [], storage: [] };
  const api = async (path, method, body) => {
    if (path === "storage/discover") {
      calls.discover.push(body);
      return { status: "succeeded", candidates: candidates[body.kind] };
    }
    if (path === "storage") {
      calls.storage.push(body);
      return reply;
    }
    return {};
  };
  let props = {
    opened: true, onClose() {}, clusters: [cluster], defaultClusterID: cluster.id, hosts: [master, member],
    storage: [], operations: [], access: fullAccess, api, reload: async () => {}, unavailable: false,
    onNotify() {}, initialKind: kind,
  };
  let bump;
  const view = mountUI(() => {
    [, bump] = React.useState(0);
    return RegisterStorageModal(props);
  }, {});
  view.update = (next) => {
    props = { ...props, ...next };
    bump((n) => n + 1);
    view.flush();
  };
  return { view, calls };
}

async function discoverAndPick(view, calls, kind, index) {
  node(view, { label: "Storage name" }).props.onChange(input("Data"));
  node(view, { label: "Host" }).props.onChange("host-b");
  view.flush();
  node(view, { children: kind === "zfs" ? "Discover existing ZFS datasets" : "Discover safe existing sources" }).props.onClick();
  await view.settle();
  assert.equal(calls.discover.at(-1).import, true, "a Local or ZFS scan asks for what an import can attach");
  assert.equal(calls.discover.at(-1).host_id, "host-b", "the scan runs on the chosen host, which may be a member");
  view.nodes().filter((n) => n.props.children === "Select")[index].props.onClick();
  view.flush();
}

async function importWith(view, expected) {
  node(view, { children: "Import existing data…" }).props.onClick();
  view.flush();
  assert.ok(find(view, { opened: true, title: "Import existing storage?" }));
  assert.equal(view.nodes().some((n) => n.props.children === "Portal:"), false, "a Local or ZFS import names no iSCSI portal");
  assert.ok(view.nodes().some((n) => text(n) === " alpha-02.example.test" || [].concat(n.props.children ?? []).includes("alpha-02.example.test")), "the confirmation names the host");
  node(view, { "aria-label": `Type ${expected} to confirm` }).props.onChange(input(expected));
  view.flush();
  const forms = view.nodes().filter((n) => n.type === "form");
  forms.at(-1).props.onSubmit(event);
  await view.settle();
}

// Local: an unmounted filesystem is imported by its UUID, with no path; its Nex data is unknown.
{
  const { view, calls } = open("local");
  await discoverAndPick(view, calls, "local", 1);
  await importWith(view, `IMPORT ${filesystem.uuid}`);
  assert.equal(calls.storage.length, 1);
  const body = calls.storage[0];
  assert.equal(body.kind, "local");
  assert.equal(body.host_id, "host-b");
  assert.equal("path" in body, false, "an unmounted filesystem import has no path");
  assert.deepEqual(body.import, { confirmation: `IMPORT ${filesystem.uuid}`, filesystem_uuid: filesystem.uuid });
  view.unmount();
}

// The discovery list marks which entries hold Nex data and which are unknown.
{
  const { view } = open("local");
  node(view, { label: "Host" }).props.onChange("host-b");
  view.flush();
  node(view, { children: "Discover safe existing sources" }).props.onClick();
  await view.settle();
  const shown = view.nodes().map(text);
  assert.ok(shown.includes("Holds a recovery record"));
  assert.ok(shown.includes("Not mounted · Nex data unknown"));
  view.unmount();
}

// Local: a mounted directory is imported by its path.
{
  const { view, calls } = open("local");
  await discoverAndPick(view, calls, "local", 0);
  await importWith(view, "IMPORT /srv/vmdata");
  const body = calls.storage[0];
  assert.equal(body.path, "/srv/vmdata");
  assert.deepEqual(body.import, { confirmation: "IMPORT /srv/vmdata" });
  view.unmount();
}

// ZFS: a pool that is not imported is confirmed by its name; the dataset is optional and no mount path is sent.
{
  const { view, calls } = open("zfs");
  await discoverAndPick(view, calls, "zfs", 0);
  assert.equal(find(view, { label: "I confirm old-node.example.test is powered off" }), undefined);
  await importWith(view, "IMPORT nex-pool");
  const body = calls.storage[0];
  assert.equal(body.kind, "zfs");
  assert.equal(body.host_id, "host-b");
  assert.deepEqual(body.source, { zfs: { pool: "nex-pool", dataset: "", mount_path: "" } });
  assert.deepEqual(body.import, { confirmation: "IMPORT nex-pool" });
  view.unmount();
}

// ZFS: a pool another system used last needs the operator to confirm that host is powered off.
{
  const { view, calls } = open("zfs");
  await discoverAndPick(view, calls, "zfs", 1);
  await importWith(view, "IMPORT moved-pool");
  assert.equal(calls.storage.length, 0, "a foreign pool is not imported without the powered-off confirmation");
  const submit = view.nodes().filter((n) => n.props.children === "Import and register").at(-1);
  assert.equal(submit.props.disabled, true);
  node(view, { label: "I confirm old-node.example.test is powered off" }).props.onChange({ currentTarget: { checked: true } });
  view.flush();
  view.nodes().filter((n) => n.type === "form").at(-1).props.onSubmit(event);
  await view.settle();
  assert.equal(calls.storage.length, 1);
  assert.deepEqual(calls.storage[0].import, { confirmation: "IMPORT moved-pool", former_host_powered_off: true });
  view.unmount();
}

// ZFS: a typed pool Core refuses as last used by another host offers the same powered-off confirmation.
{
  const { view, calls } = open("zfs", { operation_id: "op-1" });
  node(view, { label: "Storage name" }).props.onChange(input("Data"));
  node(view, { label: "Host" }).props.onChange("host-b");
  node(view, { label: "Imported pool" }).props.onChange(input("moved-pool"));
  view.flush();
  await importWith(view, "IMPORT moved-pool");
  assert.equal(calls.storage.length, 1);
  assert.deepEqual(calls.storage[0].import, { confirmation: "IMPORT moved-pool" }, "no confirmation is sent before Core asks for it");
  const label = "I confirm old-node.example.test is powered off";
  assert.equal(find(view, { label }), undefined);
  const refusal = "This pool was last used by host old-node.example.test. Confirm that host is powered off, then import again.";
  view.update({ operations: [{ id: "op-1", status: "failed", error: refusal }] });
  await view.settle();
  assert.ok(find(view, { opened: true, title: "Import existing storage?" }), "the confirmation stays open after the refusal");
  assert.equal(node(view, { label }).props.checked, false, "the powered-off box is never pre-ticked");
  const submit = () => view.nodes().filter((n) => n.props.children === "Import and register").at(-1);
  assert.equal(submit().props.disabled, true);
  node(view, { label }).props.onChange({ currentTarget: { checked: true } });
  view.flush();
  assert.equal(submit().props.disabled, false);
  view.nodes().filter((n) => n.type === "form").at(-1).props.onSubmit(event);
  await view.settle();
  assert.equal(calls.storage.length, 2);
  assert.deepEqual(calls.storage[1].import, { confirmation: "IMPORT moved-pool", former_host_powered_off: true });
  view.unmount();
}

// Registering over a record as new storage stays open and shows Core's refusal as-is.
{
  const { view, calls } = open("local", { operation_id: "op-1" });
  node(view, { label: "Storage name" }).props.onChange(input("Data"));
  node(view, { label: "Existing directory" }).props.onChange(input("/srv/vmdata"));
  view.flush();
  view.nodes().find((n) => n.type === "form").props.onSubmit(event);
  await view.settle();
  assert.equal(calls.storage.length, 1);
  assert.equal(calls.storage[0].import, undefined);
  const held = () => view.nodes().some((n) => n.props.title === "This storage already holds Nex data");
  // Only the refusal Import existing data answers points at it; the others are shown as Core sent them.
  for (const [error, points] of [
    ["this directory holds a Nex recovery record that belongs to storage added earlier. Use Import existing data to bring its VMs back, or, only if its VMs are no longer needed, remove its .nex-recovery folder and add the storage again.", true],
    ["this directory holds a Nex recovery record written by a newer Nex Core. Update Nex Core on this host, then try again.", false],
    ["Pool tank is not imported on this host. Use Import existing data to add it, or check the pool name.", false],
  ]) {
    view.update({ operations: [] });
    view.nodes().find((n) => n.type === "form").props.onSubmit(event);
    await view.settle();
    view.update({ operations: [{ id: "op-1", status: "failed", error }] });
    await view.settle();
    assert.equal(held(), points, error);
    assert.equal(view.nodes().some((n) => text(n) === error), !points);
  }
  view.unmount();
}

// Local: storage Core refuses as last used by another host asks to confirm that host, until another folder is chosen.
{
  const { view, calls } = open("local", { operation_id: "op-1" });
  await discoverAndPick(view, calls, "local", 0);
  await importWith(view, "IMPORT /srv/vmdata");
  const refuse = async (host) => {
    view.update({ operations: [{ id: "op-1", status: "failed", error: `This storage was last used by ${host}. Confirm that host is powered off, then import again.` }] });
    await view.settle();
  };
  await refuse("host old-node");
  const label = "I confirm old-node is powered off";
  assert.ok(view.nodes().some((n) => text(n) === "This storage was last used by old-node. If that system is still running, importing it here can corrupt its data."));
  node(view, { label }).props.onChange({ currentTarget: { checked: true } });
  view.flush();
  view.update({ operations: [] });
  view.nodes().filter((n) => n.type === "form").at(-1).props.onSubmit(event);
  await view.settle();
  assert.deepEqual(calls.storage[1].import, { confirmation: "IMPORT /srv/vmdata", former_host_powered_off: true });
  await refuse("another installation named alpha-02");
  assert.equal(node(view, { label: "I confirm another installation named alpha-02 is powered off" }).props.checked, false, "another host is confirmed on its own");
  node(view, { label: "Existing directory" }).props.onChange(input("/srv/other"));
  view.flush();
  assert.equal(find(view, { label: "I confirm another installation named alpha-02 is powered off" }), undefined);
  view.unmount();
}

// An import says what Core found on the storage, once the host reports it.
for (const [found, message, tone] of [
  [{ record: "found", vms: 3 }, "Data imported. Its recovery record holds 3 VMs.", "success"],
  [{ record: "found", vms: 1 }, "Data imported. Its recovery record holds 1 VM.", "success"],
  [{ record: "none", vms: 0 }, "Data imported. It held no recovery record, so no VM can be brought back from it.", "success"],
  [{ record: "unusable", vms: 0 }, "Data imported. Core cannot use its recovery record. Restore its VMs from a backup.", "warning"],
]) {
  const notices = [];
  const { view, calls } = open("local", { operation_id: "op-1" });
  view.update({ onNotify: (...args) => notices.push(args) });
  await discoverAndPick(view, calls, "local", 0);
  await importWith(view, "IMPORT /srv/vmdata");
  notices.length = 0;
  view.update({ operations: [{ id: "op-1", status: "succeeded" }], storage: [{ id: "", operation_id: "op-1", name: "Data" }] });
  await view.settle();
  assert.deepEqual(notices, [], "the task can finish before the storage is reported");
  view.update({ storage: [{ id: "s-1", operation_id: "op-1", name: "Data", import_found: found }] });
  await view.settle();
  assert.deepEqual(notices, [[message, tone]]);
  view.unmount();
}

// ZFS: a pool last used by a machine with this host's own name asks about that other installation, not this host;
// one Core proved this same machine used asks nothing.
{
  const { view, calls } = open("zfs");
  candidates.zfs[1].zfs_pool.last_hostname = member.hostname;
  await discoverAndPick(view, calls, "zfs", 1);
  node(view, { children: "Import existing data…" }).props.onClick();
  view.flush();
  assert.equal(find(view, { label: `I confirm ${member.hostname} is powered off` }), undefined);
  assert.equal(node(view, { label: `I confirm another installation named ${member.hostname} is powered off` }).props.checked, false);
  view.unmount();
  candidates.zfs[1].zfs_pool.same_machine = true;
  const same = open("zfs");
  await discoverAndPick(same.view, same.calls, "zfs", 1);
  await importWith(same.view, "IMPORT moved-pool");
  assert.deepEqual(same.calls.storage[0].import, { confirmation: "IMPORT moved-pool" });
  same.view.unmount();
}

// Register says why it cannot be used yet instead of sending an incomplete ZFS source.
{
  const { view, calls } = open("zfs");
  const register = () => view.nodes().filter((n) => n.props.type === "submit").at(0).props;
  node(view, { label: "Storage name" }).props.onChange(input("Data"));
  view.flush();
  assert.equal(register().disabled, true);
  assert.ok(view.nodes().some((n) => text(n) === "To register, enter the pool, dataset and mount point."));
  view.nodes().find((n) => n.type === "form").props.onSubmit(event);
  await view.settle();
  assert.equal(calls.storage.length, 0);
  await discoverAndPick(view, calls, "zfs", 0);
  assert.equal(register().disabled, true);
  assert.ok(view.nodes().some((n) => text(n) === "Pool nex-pool is not imported. Use Import existing data."));
  view.unmount();
}

// The recovery record is shown as Core reports it: when it was written, never that it is current.
{
  const ctx = {
    data: { clusters: [cluster], hosts: [master, member], storage: [], vms: [], operations: [], media: [], networks: [] },
    access: fullAccess, busy: false, unavailable: false, dialogs: {},
  };
  const zfs = {
    id: "zfs-1", cluster_id: cluster.id, host_id: member.id, name: "Data pool", kind: "zfs", status: "succeeded",
    path: "/var/lib/nex/storage/zfs-1", generation: 1, access: { status: "healthy" },
    source: { zfs: { pool: "tank", dataset: "tank/vms", mount_path: "/tank/vms" } },
    recovery_manifest: { written_at: "2026-12-22T00:00:00Z", vms: 3 },
  };
  const record = (recovery_manifest) => ({ ...zfs, recovery_manifest });
  const zero = "0001-01-01T00:00:00Z";
  assert.match(recoveryRecordText(zfs), /^Written .+ · 3 VMs$/);
  assert.equal(recoveryRecordText(record({ written_at: zero, vms: 0, error: "unreadable" })), "No usable record");
  assert.equal(recoveryRecordText(record({ written_at: zero, vms: 0 })), "Not written yet");
  assert.match(recoveryRecordText(record(undefined)), /keeps no recovery record/);

  assert.equal(storageAccess(zfs), "healthy");
  const broken = record({ written_at: zero, vms: 0, error: "unreadable" });
  assert.equal(storageAccess(broken), "needs_attention", "a list shows a repository without a usable record as a problem");
  assert.equal(storageAccess({ ...broken, access: { status: "unavailable" } }), "unavailable", "a worse state is not hidden");

  const drawer = (store) => mountUI(StorageDrawer, {
    ctx: { ...ctx, data: { ...ctx.data, storage: [store] } }, drawerTarget: { kind: "storage", id: store.id },
    onClose() {}, onOpenVM() {}, onEditStorage() {}, onDeleteStorage() {}, onNotify() {},
  });
  const recorded = drawer(zfs);
  assert.equal(find(recorded, { label: "Current" }), undefined);
  assert.ok(recorded.nodes().some((n) => text(n) === recoveryRecordText(zfs)));
  recorded.unmount();
  const failed = drawer(broken);
  assert.ok(find(failed, { status: "needs_attention", size: "xs" }));
  assert.ok(failed.nodes().some((n) => text(n) === "No usable record"));
  failed.unmount();

  // A record Core must not overwrite makes the storage Degraded, with the reason said once.
  const reason = "Storage Data pool holds the recovery record of other storage, so Core does not write to it.";
  const blocked = { ...zfs, access: { status: "degraded", error: reason }, recovery_manifest: { ...zfs.recovery_manifest, error: reason } };
  assert.equal(storageAccess(blocked), "degraded");
  assert.match(recoveryRecordText(blocked), /^Last written .+ · 3 VMs$/);
  const degraded = drawer(blocked);
  assert.ok(degraded.nodes().some((n) => uiNodes(n.props.title).some((t) => t.props.status === "degraded")));
  assert.equal(degraded.nodes().filter((n) => [].concat(n.props.children ?? []).includes(reason)).length, 1);
  degraded.unmount();
  const downloading = { ...member, inventory: { managed: { iso_downloads: [{ operation_id: "op-iso", received_bytes: 42 * 1024 ** 2 }] } } };
  const fn = (t) => (typeof t === "function" ? t : typeof t?.type === "function" ? t.type : null);
  const componentName = (t) => fn(t)?.name?.replace(/\d+$/, "");
  const child = (view, name) => {
    const found = view.nodes().find((n) => componentName(n.type) === name);
    assert.ok(found, `Missing ${name}`);
    return mountUI(fn(found.type), found.props);
  };
  for (const group of ["scope", "type", "none"]) {
    const scoped = StoragePage({
      ctx: { ...ctx, data: { ...ctx.data, storage: [blocked], hosts: [master, downloading] } }, clusterID: cluster.id, searchQuery: "", routeParams: new URLSearchParams(),
      conditions: [], onNotify() {}, onNavigate() {}, onOpenDrawer() {}, drawerTarget: null,
    });
    const page = mountUI(scoped.type, scoped.props);
    const ungrouped = child(page, "RepositoryList");
    ungrouped.nodes().find((n) => n.props.data?.some?.((d) => d.value === group)).props.onChange(group);
    ungrouped.unmount();
    page.flush();
    const list = child(page, "RepositoryList");
    assert.equal(list.nodes().filter((n) => componentName(n.type) === "RepositoryTableRow").length, 1, group);
    const row = child(list, "RepositoryTableRow");
    assert.ok(find(row, { status: "degraded" }), group);
    assert.ok(row.nodes().some((n) => text(n) === reason), group);
    row.unmount();
    list.unmount();
    // A download with no known size shows what arrived, never a percentage or a full bar.
    const library = child(page, "ISOLibrary");
    page.unmount();
    const live = child(library, "LiveDownload");
    library.unmount();
    const download = child(live, "Transfer");
    live.unmount();
    assert.ok(download.nodes().some((n) => text(n) === "In progress") && download.nodes().some((n) => text(n) === "42 MiB"));
    assert.equal(download.nodes().some((n) => "value" in n.props), false);
    download.unmount();
  }
}

// The drawer says when the pool was last scrubbed and what it found, and a scrub never hides Replace disk.
{
  const now = new Date().toISOString();
  const scrub = (over = {}) => ({ function: "SCRUB", state: "FINISHED", end_time: "2026-11-08T00:41:00Z", processed: "0B", errors: "0", ...over });
  const ended = new Date("2026-11-08T00:41:00Z").toLocaleString();
  const failed = [{ name: "disk-1", state: "ONLINE" }, { name: "disk-2", state: "FAULTED" }];
  const card = (pool, observedAt = now) => {
    const store = {
      id: "zfs-1", cluster_id: cluster.id, host_id: master.id, name: "Data pool", kind: "zfs", status: "succeeded", generation: 1,
      zfs_provisioned: true, zfs_scope: "host", access: { status: "healthy" }, source: { zfs: { pool: "nex-zfs-1", dataset: "nex-zfs-1/vms", mount_path: "/x" } },
      zfs_host_access: [{ host_id: master.id, readable: true, writable: true, observed_at: observedAt, pool: { state: "ONLINE", ...pool } }],
    };
    const drawer = mountUI(StorageDrawer, {
      ctx: { data: { clusters: [cluster], hosts: [master], storage: [store], vms: [], operations: [], media: [], networks: [] }, access: fullAccess, busy: false, unavailable: false, dialogs: {} },
      drawerTarget: { kind: "storage", id: store.id }, onClose() {}, onOpenVM() {}, onEditStorage() {}, onDeleteStorage() {}, onNotify() {},
    });
    const found = drawer.nodes().find((n) => n.type?.name === "ZFSPoolCard");
    drawer.unmount();
    const view = mountUI(found.type, found.props);
    const texts = view.nodes().map(text);
    const nodes = view.nodes();
    view.unmount();
    return { texts, nodes };
  };
  for (const [scan, line] of [
    [undefined, "Not scrubbed yet. Nex scrubs every pool once a month."],
    [scrub(), `Last scrubbed ${ended}. No errors found.`],
    [scrub({ processed: "1.5M" }), `Last scrubbed ${ended}. 1.5M of damage was repaired.`],
    [scrub({ errors: "1" }), `Last scrubbed ${ended}. 1 error could not be repaired. Restore the affected VMs from a backup.`],
    [scrub({ errors: "3" }), `Last scrubbed ${ended}. 3 errors could not be repaired. Restore the affected VMs from a backup.`],
    [scrub({ errors: "-" }), `Last scrubbed ${ended}. No errors found.`],
    [scrub({ state: "CANCELED" }), `The last scrub stopped early on ${ended}.`],
    [scrub({ state: "CANCELED", end_time: "0001-01-01T00:00:00Z" }), "The last scrub stopped early."],
    [scrub({ function: "RESILVER" }), `Resilver finished ${ended}. The date of the last scrub is not known.`],
    [scrub({ function: "RESILVER", state: "CANCELED" }), `The last resilver stopped early on ${ended}. The date of the last scrub is not known.`],
    [scrub({ function: "RESILVER", state: "CANCELED", end_time: undefined }), "The last resilver stopped early. The date of the last scrub is not known."],
    [scrub({ function: "NONE" }), "The date of the last scrub is not known."],
    [scrub({ state: "SCANNING", end_time: undefined, issued: "1G", to_examine: "4G" }), "Scrub in progress · 25% (1G of 4G)"],
    [scrub({ end_time: "0001-01-01T00:00:00Z" }), "Last scrubbed on an unknown date. No errors found."],
    // A host on the previous release sends non-RFC 3339 dates, including ambiguous TZ abbreviations.
    [scrub({ end_time: "Sun Nov  8 11:41:00 AEDT 2026" }), "Last scrubbed on an unknown date. No errors found."],
    [scrub({ end_time: "Sun Nov  8 11:41:00 CST 2026" }), "Last scrubbed on an unknown date. No errors found."],
  ]) assert.ok(card({ scan }).texts.includes(line), line);
  assert.ok(card({ needs_attention: true, data_errors: "3", scan: scrub({ errors: "3" }) }).texts.some((t) => /^Pool online/.test(t)));
  assert.ok(card({ state: "DEGRADED", devices: failed, scan: scrub({ state: "SCANNING" }) }).texts.includes("Replace disk"), "a scrub does not hide Replace disk");
  assert.equal(card({ state: "DEGRADED", devices: failed, scan: scrub({ function: "RESILVER", state: "SCANNING" }) }).texts.includes("Replace disk"), false);
  assert.equal(card({ state: "DEGRADED", devices: [...failed, { name: "disk-3", state: "ONLINE", parent: "replacing" }], scan: scrub() }).texts.includes("Replace disk"), false);
  // Stale observation with an active scan still renders progress and marks the pool as last reported with Replace disk disabled.
  const staleScan = card({ state: "DEGRADED", devices: failed, scan: scrub({ function: "RESILVER", state: "SCANNING", end_time: undefined, issued: "1G", to_examine: "4G" }) }, "2020-01-01T00:00:00Z");
  assert.ok(staleScan.texts.includes("Resilver in progress · 25% (1G of 4G)"));
  assert.ok(staleScan.nodes.some((n) => n.props.status === "stale" && n.props.label === "Last reported"));
  assert.equal(staleScan.nodes.find((n) => n.props.children === "Replace disk")?.props.disabled, true);
}

// Deleting in Files: Core decides whether a VM still needs the files, so an entry in use can be tried.
// VM files on a share go to the cluster master, everything else to the repository's own host.
{
  const store = { id: "s-1", cluster_id: cluster.id, host_id: member.id, name: "Data", status: "succeeded",
    path: "/srv/data", generation: 1, access: { status: "healthy", readable: true, writable: true } };
  const entry = { name: "web-1", type: "directory", identity: "id-1" };
  for (const [kind, folders, host] of [
    ["local", ["nex", "vms"], member], ["nfs", ["nex", "vms"], master], ["smb", ["nex", "detached"], master], ["nfs", ["exports"], member],
  ]) {
    const sent = [];
    const ctx = {
      data: { clusters: [cluster], hosts: [master, member], storage: [{ ...store, kind }], vms: [], operations: [], media: [], networks: [] },
      access: fullAccess, busy: false, unavailable: false, dialogs: {},
      api: async (_path, _method, body) => {
        if (body?.action === "inspect" || body?.action === "delete") sent.push([body.action, body.host_id]);
        return body?.action === "inspect"
          ? { status: "succeeded", entries: [entry], activity: { local: "in_use" } }
          : { status: "succeeded", entries: [...folders, entry.name].map((name) => ({ ...entry, name })) };
      },
    };
    const drawer = mountUI(StorageDrawer, {
      ctx, drawerTarget: { kind: "storage", id: store.id }, onClose() {}, onOpenVM() {}, onEditStorage() {}, onDeleteStorage() {}, onNotify() {},
    });
    const tab = drawer.nodes().find((n) => n.type?.name === "StorageFilesTab");
    drawer.unmount();
    const files = mountUI(tab.type, tab.props);
    await files.settle();
    for (const folder of folders) {
      node(files, { type: "button", children: folder }).props.onClick();
      await files.settle();
    }
    const dialog = () => files.nodes().find((n) => n.props.confirmLabel).props;
    const open = async () => { node(files, { "aria-label": "Delete web-1" }).props.onClick(); await files.settle(); };
    await open();
    assert.equal(dialog().targetName, `${folders.join("/")}/web-1`);
    assert.equal(dialog().disabled, false);
    assert.ok(uiNodes(dialog().description).some((n) => text(n).startsWith(`Something on ${host.hostname} currently has this entry open.`)));
    dialog().onClose();
    files.flush();
    assert.equal(dialog().error, undefined, "a closing dialog does not claim the entry has no identity");
    await open();
    await dialog().onConfirm();
    await files.settle();
    assert.deepEqual(sent, [["inspect", host.id], ["inspect", host.id], ["delete", host.id]], `${kind} ${folders.join("/")}`);
    files.unmount();
  }
}

// Deleting a migrated disk's original in Files says its firmware files go too, and shows what Core could not finish.
{
  const store = { id: "s-1", cluster_id: cluster.id, host_id: master.id, name: "Data", kind: "local", status: "succeeded",
    path: "/srv/data", generation: 1, access: { status: "healthy", readable: true, writable: true } };
  const file = (name) => ({ name, type: "file", identity: `id-${name}` });
  // Core names the files a delete takes with it; a look-alike name beside a disk is not one of them.
  const disks = [{ ...file("0123456789abcdef.qcow2"), deletes_with: ["0123456789abcdef.qcow2.nvram.fd"] }, file("0123456789abcdef.qcow2.nvram.fd"),
    file("fedcba9876543210.qcow2"), file("aaaaaaaaaaaaaaaa.qcow2"), file("aaaaaaaaaaaaaaaa.qcow2.bak")];
  const detail = "The disk was deleted, but the UEFI settings or TPM state kept with it were not. Delete the remaining files with the same name.";
  const notices = [];
  const ctx = {
    data: { clusters: [cluster], hosts: [master], storage: [store], vms: [], operations: [], media: [], networks: [] },
    access: fullAccess, busy: false, unavailable: false, dialogs: {},
    api: async (_path, _method, body) => body.action === "delete" ? { status: "partial", detail }
      : body.action === "inspect" ? { status: "succeeded", entries: [disks.find((d) => body.path.endsWith(`/${d.name}`))] }
        : { status: "succeeded", entries: body.path === "nex/detached" ? disks : [{ ...file(body.path ? "detached" : "nex"), type: "directory" }] },
  };
  const drawer = mountUI(StorageDrawer, {
    ctx, drawerTarget: { kind: "storage", id: store.id }, onClose() {}, onOpenVM() {}, onEditStorage() {}, onDeleteStorage() {},
    onNotify: (...args) => notices.push(args),
  });
  const tab = drawer.nodes().find((n) => n.type?.name === "StorageFilesTab");
  drawer.unmount();
  const files = mountUI(tab.type, tab.props);
  await files.settle();
  for (const folder of ["nex", "detached"]) {
    node(files, { type: "button", children: folder }).props.onClick();
    await files.settle();
  }
  const dialog = () => files.nodes().find((n) => n.props.confirmLabel).props;
  for (const [disk, warned] of [[disks[3], false], [disks[2], false], [disks[1], false], [disks[0], true]]) {
    node(files, { "aria-label": `Delete ${disk.name}` }).props.onClick();
    await files.settle();
    assert.equal(uiNodes(dialog().description).some((n) => text(n) === "The UEFI settings and TPM state kept with this disk are deleted too."), warned, disk.name);
  }
  await dialog().onConfirm();
  await files.settle();
  assert.deepEqual(notices, [[`nex/detached/${disks[0].name} was not fully deleted. ${detail}`, "warning"]]);
  files.unmount();
}

// Files: Core names a folder whose VM is waiting to be recovered; deleting it asks for that VM by name and says so to Core.
{
  const store = { id: "s-1", cluster_id: cluster.id, host_id: master.id, name: "Data", kind: "local", status: "succeeded",
    path: "/srv/data", generation: 1, access: { status: "healthy", readable: true, writable: true } };
  const folder = (name) => ({ name, type: "directory", identity: `id-${name}` });
  const vms = [{ ...folder("web-1"), waiting_vm: { vm_id: "0123456789abcdef", name: "Web server" } }, folder("old-2")];
  const deletes = [];
  const ctx = {
    data: { clusters: [cluster], hosts: [master], storage: [store], vms: [], operations: [], media: [], networks: [] },
    access: fullAccess, busy: false, unavailable: false, dialogs: {},
    api: async (_path, _method, body) => {
      if (body.action === "delete") { deletes.push(body); return { status: "succeeded" }; }
      if (body.action === "inspect") return { status: "succeeded", entries: [vms.find((v) => body.path.endsWith(`/${v.name}`))] };
      return { status: "succeeded", entries: body.path === "nex/vms" ? vms : [folder(body.path ? "vms" : "nex")] };
    },
  };
  const drawer = mountUI(StorageDrawer, {
    ctx, drawerTarget: { kind: "storage", id: store.id }, onClose() {}, onOpenVM() {}, onEditStorage() {}, onDeleteStorage() {}, onNotify() {},
  });
  const tab = drawer.nodes().find((n) => n.type?.name === "StorageFilesTab");
  drawer.unmount();
  const files = mountUI(tab.type, tab.props);
  await files.settle();
  for (const name of ["nex", "vms"]) {
    node(files, { type: "button", children: name }).props.onClick();
    await files.settle();
  }
  assert.ok(files.nodes().some((n) => text(n) === "Waiting to be recovered: Web server"));
  const dialog = () => files.nodes().find((n) => n.props.confirmLabel).props;
  for (const [entry, waiting] of [[vms[1], false], [vms[0], true]]) {
    node(files, { "aria-label": `Delete ${entry.name}` }).props.onClick();
    await files.settle();
    assert.equal(dialog().title, waiting ? "Delete waiting VM Web server?" : `Delete folder ${entry.name}?`);
    assert.equal(dialog().confirmLabel, waiting ? "Delete VM for good" : "Delete folder");
    assert.equal(dialog().targetName, `nex/vms/${entry.name}`, "the exact folder is still what is confirmed");
    assert.equal(uiNodes(dialog().description).some((n) => /waiting to be recovered from this folder/.test(text(n) ?? "")), waiting);
    await dialog().onConfirm();
    await files.settle();
    assert.equal(deletes.at(-1).discard_waiting_vm, waiting ? true : undefined, entry.name);
  }
  files.unmount();
}

// Files: a host that restarts leaves its last listing in place, marked last known, until it answers again.
// A delete Core refuses says so in Core's words; one with no answer stays unknown.
{
  const store = { id: "s-1", cluster_id: cluster.id, host_id: master.id, name: "Data", kind: "local", status: "succeeded",
    path: "/srv/data", generation: 1, access: { status: "healthy", readable: true, writable: true } };
  const entry = { name: "web-1", type: "directory", identity: "id-1" };
  const listed = [], notices = [], sent = [];
  let refusal, answer = async (body) => ({ status: "succeeded", entries: body.path ? [entry] : [{ ...entry, name: "exports" }] });
  const api = async (_path, _method, body) => {
    sent.push(body.action);
    if (body.action === "delete") throw refusal;
    if (body.action === "inspect") return { status: "succeeded", entries: [entry] };
    listed.push(body.path);
    return answer(body);
  };
  let props, bump;
  const ctx = { data: { clusters: [cluster], hosts: [master], storage: [store], vms: [] }, access: fullAccess, unavailable: false, api };
  const drawer = mountUI(StorageDrawer, { ctx: { ...ctx, data: { ...ctx.data, operations: [], media: [], networks: [] }, dialogs: {} },
    drawerTarget: { kind: "storage", id: store.id }, onClose() {}, onOpenVM() {}, onEditStorage() {}, onDeleteStorage() {}, onNotify() {} });
  const tab = drawer.nodes().find((n) => n.type?.name === "StorageFilesTab");
  drawer.unmount();
  props = { ...tab.props, onNotify: (...args) => notices.push(args[0]) };
  const files = mountUI(() => { [, bump] = React.useState(0); return tab.type(props); }, {});
  const connection = async (state) => { props = { ...props, ownerHost: { ...master, connection: state } }; bump((n) => n + 1); await files.settle(); };
  await files.settle();
  node(files, { type: "button", children: "exports" }).props.onClick();
  await files.settle();
  const remove = () => node(files, { "aria-label": "Delete web-1" }).props;
  const newFolder = () => files.nodes().find((n) => [].concat(n.props?.children).includes("New folder")).props;
  assert.equal(remove().disabled, false);

  await connection("stale");
  assert.ok(find(files, { title: "Last known files" }));
  assert.equal(remove().disabled, true, "nothing can be deleted from a last known list");
  assert.equal(newFolder().disabled, true, "and no folder made in it");
  assert.equal(find(files, { title: "This folder is empty" }), undefined);

  let release;
  answer = () => new Promise((resolve) => { release = resolve; });
  await connection("fresh");
  assert.equal(listed.at(-1), "exports", "the same folder is read again");
  assert.ok(find(files, { title: "Last known files" }), "still marked until the answer arrives");
  assert.equal(remove().disabled, true);
  assert.equal(newFolder().disabled, true);
  release({ status: "succeeded", entries: [entry] });
  await files.settle();
  assert.equal(find(files, { title: "Last known files" }), undefined);
  assert.equal(remove().disabled, false);
  assert.equal(newFolder().disabled, false);

  // The host answers but the reading fails: a folder being named is not created from the old list.
  newFolder().onClick();
  files.flush();
  node(files, { "aria-label": "New folder name" }).props.onChange(input("web-2"));
  files.flush();
  assert.equal(node(files, { type: "submit" }).props.disabled, false);
  answer = async () => { throw new Error("No answer"); };
  files.nodes().find((n) => [].concat(n.props?.children).includes("Refresh")).props.onClick();
  await files.settle();
  assert.equal(node(files, { type: "submit" }).props.disabled, true);
  await files.nodes().find((n) => n.type === "form").props.onSubmit(event);
  await files.settle();
  assert.ok(!sent.includes("mkdir"));
  node(files, { children: "Cancel" }).props.onClick();
  files.flush();
  assert.equal(newFolder().disabled, true);
  answer = async () => ({ status: "succeeded", entries: [entry] });
  files.nodes().find((n) => [].concat(n.props?.children).includes("Refresh")).props.onClick();
  await files.settle();

  answer = async () => ({ status: "succeeded", entries: [entry] });
  for (const [error, wanted] of [
    [Object.assign(new Error("These files belong to VM web-1. Delete the VM instead."), { status: 409 }), "exports/web-1 was not deleted. These files belong to VM web-1. Delete the VM instead."],
    [Object.assign(new Error("No answer"), { status: 504 }), "Result of deleting exports/web-1 is unknown: No answer. Check folder contents before retrying."],
  ]) {
    refusal = error;
    remove().onClick();
    await files.settle();
    await files.nodes().find((n) => n.props.confirmLabel).props.onConfirm();
    await files.settle();
    assert.equal(notices.at(-1), wanted);
  }
  files.unmount();
}

// UploadISOModal validates files dropped onto the page when passed via initialFile.
{
  const isoStore = {
    id: "iso-store-1", cluster_id: cluster.id, host_id: master.id, name: "ISOs", kind: "nfs",
    status: "succeeded", generation: 1, capabilities: { iso: true },
    access: { status: "healthy", readable: true, writable: true, available_bytes: 10 * 1024 ** 3 },
  };
  const mountUpload = (initialFile) => mountUI(UploadISOModal, {
    opened: true, onClose() {}, storage: [isoStore], hosts: [master], clusters: [cluster],
    access: fullAccess, upload: null, startIsoUpload: async () => ({}), initialFile,
    reload: async () => {}, unavailable: false, onNotify() {},
  });

  // Valid .iso at the exact minimum size (32774 bytes) is accepted and enables submit.
  const valid = mountUpload({ name: "debian-12.iso", size: 32774, lastModified: 1700000000000 });
  assert.equal(find(valid, { tone: "error" }), undefined);
  assert.ok(valid.nodes().some((n) => text(n).startsWith("debian-12.iso · ")));
  assert.equal(node(valid, { type: "submit" }).props.disabled, false);
  valid.unmount();

  // Wrong extension or size below 32774 bytes is rejected with a validation error.
  for (const bad of [
    { name: "notes.txt", size: 65536, lastModified: 1 },
    { name: "tiny.iso", size: 32773, lastModified: 1 },
  ]) {
    const rejected = mountUpload(bad);
    const alert = find(rejected, { tone: "error" });
    assert.ok(alert, bad.name);
    assert.equal(text(alert), "Choose an ISO image ending in .iso of at least 32 KiB.");
    assert.equal(node(rejected, { type: "submit" }).props.disabled, true);
    assert.equal(rejected.nodes().some((n) => text(n).startsWith(`${bad.name} · `)), false);
    rejected.unmount();
  }
}

// FilterChip shows missing active filters with 0 count via missingLabel and disables when empty.
{
  let props = {
    label: "Type",
    options: [{ value: "nfs", label: "External NFS", count: 2 }],
    value: ["zfs"],
    missingLabel: (kind) => (kind === "zfs" ? "ZFS Pool" : kind),
    onChange() {},
  };
  let bump;
  const view = mountUI(() => {
    [, bump] = React.useState(0);
    return FilterChip(props);
  }, {});
  const chip = () => node(view, { type: "button", className: "st-chip" });
  assert.equal(chip().props.disabled, false);
  assert.equal(chip().props["data-active"], true);
  assert.equal(text(chip()), "Type: ZFS Pool");
  const group = view.nodes().find((n) => Array.isArray(n.props.value) && typeof n.props.onChange === "function");
  assert.deepEqual(group.props.value, ["zfs"]);
  const missingBox = view.nodes().find((n) => n.props.value === "zfs" && n.props.label);
  assert.ok(missingBox, "missing active value appears as a checkbox option");
  const missingText = uiNodes(missingBox.props.label).map(text).join("") +
    [].concat(missingBox.props.label.props.children ?? []).filter((c) => typeof c === "string").join("");
  assert.ok(missingText.includes("ZFS Pool") && missingText.includes("0"), missingText);

  // Empty options and no active selection disable the chip and keep the popover closed.
  props = { label: "Host", options: [], value: [], onChange() {} };
  bump((n) => n + 1);
  view.flush();
  assert.equal(chip().props.disabled, true);
  assert.equal(chip().props.onClick, undefined);
  assert.equal(chip().props["data-active"], undefined);
  assert.equal(text(chip()), "Host");
  assert.equal(view.nodes().find((n) => "opened" in n.props).props.opened, false);
  view.unmount();
}

// StoragePage UI interactions: row expansion, attention pill filtering/tab switching, Show ISOs gating, and ISO drag-and-drop.
{
  const now = new Date().toISOString();
  const fn = (t) => (typeof t === "function" ? t : typeof t?.type === "function" ? t.type : null);
  const componentName = (t) => fn(t)?.name?.replace(/\d+$/, "");
  const mountChild = (view, name, index = 0) => {
    const matches = view.nodes().filter((n) => componentName(n.type) === name);
    assert.ok(matches[index], `Missing ${name}[${index}]`);
    return mountUI(fn(matches[index].type), matches[index].props);
  };

  const healthyStore = {
    id: "store-iso", cluster_id: cluster.id, host_id: master.id, name: "Shared ISOs", kind: "nfs",
    path: "/mnt/isos", status: "succeeded", generation: 1,
    capabilities: { vm_disk: true, iso: true, shared: true },
    source: { nfs: { server: "nas.local", export: "/export/isos" } },
    access: { status: "healthy", readable: true, writable: true, observed_at: now, total_bytes: 1000, available_bytes: 600 },
    member_access: [
      { repository_id: "store-iso", host_id: member.id, generation: 1, identity: "id", readable: true, writable: true, qemu_writable: true, locking: true, observed_at: now },
    ],
  };
  const pendingStore = {
    id: "", operation_id: "op-new", cluster_id: cluster.id, host_id: master.id, name: "Setting up ISO", kind: "local",
    path: "/srv/new", status: "running", generation: 0,
    capabilities: { iso: true },
    access: { status: "healthy", readable: true, writable: true, observed_at: now },
  };
  const flaggedStore = {
    id: "store-pending", cluster_id: cluster.id, host_id: member.id, name: "Data", kind: "local",
    path: "/srv/data", status: "succeeded", generation: 1,
    access: { status: "healthy", readable: true, writable: true, observed_at: now, total_bytes: 1000, available_bytes: 500 },
    recovery_manifest: { written_at: now, vms: 1, pending: [{ vm_id: "p-1", name: "old-app" }] },
  };
  const vm = {
    id: "vm-1", name: "web-01", cluster_id: cluster.id, host_id: master.id, state: "running", freshness: "fresh",
    spec: { disks: [{ name: "vda", storage_id: healthyStore.id, size_gib: 20 }] },
  };
  const iso = {
    id: "iso-1", cluster_id: cluster.id, host_id: master.id, storage_id: healthyStore.id,
    name: "debian-12.iso", file: "linux/debian-12.iso", size_bytes: 512 * 1024 ** 2, status: "succeeded",
  };

  const navigations = [];
  const baseCtx = {
    data: {
      clusters: [cluster], hosts: [master, member], storage: [healthyStore, pendingStore, flaggedStore],
      vms: [vm], operations: [], media: [iso], networks: [],
    },
    access: fullAccess, busy: false, unavailable: false, upload: null,
    reload: async () => {}, dialogs: { recheckStorage() {} },
  };

  // Repository row expansion renders RepositoryDetails, and Show ISOs is gated on store.id.
  let routeParams = new URLSearchParams();
  let pageProps = {
    ctx: baseCtx, clusterID: cluster.id, searchQuery: "", onSearchChange() {}, routeParams,
    conditions: [], onNotify() {}, onNavigate: (page, params) => navigations.push([page, params]),
    onOpenDrawer() {}, drawerTarget: null,
  };
  let bumpPage;
  const page = mountUI(() => {
    [, bumpPage] = React.useState(0);
    const el = StoragePage(pageProps);
    return el.type(el.props);
  }, {});

  // ISOs tab badge reflects scopedMedia.length even when on the Repositories tab.
  const isoTab = page.nodes().find((n) => n.props.value === "isos" && n.props.leftSection);
  assert.ok(uiNodes(isoTab.props.children).some((n) => text(n) === "1"), "ISOs tab badge shows scoped media count");
  // ISOLibrary receives empty rows while on the Repositories tab.
  const idleIsoPanel = page.nodes().find((n) => componentName(n.type) === "ISOLibrary");
  assert.deepEqual(idleIsoPanel.props.rows, []);

  // Inspect rows: find the healthy ISO-capable store and the initializing store without an id.
  let list = mountChild(page, "RepositoryList");
  const rowElements = list.nodes().filter((n) => componentName(n.type) === "RepositoryTableRow");
  assert.equal(rowElements.length, 3);
  const healthyEl = rowElements.find((n) => n.props.row.store.id === healthyStore.id);
  const pendingEl = rowElements.find((n) => n.props.row.store.operation_id === pendingStore.operation_id);

  // Show ISOs appears for healthyStore (has id + iso capability) and is hidden for pendingStore (empty id).
  const healthyRowClosed = mountUI(fn(healthyEl.type), healthyEl.props);
  assert.equal(healthyRowClosed.nodes().some((n) => componentName(n.type) === "RepositoryDetails"), false);
  assert.ok(healthyRowClosed.nodes().some((n) => componentName(n.type) === "MenuAction" && n.props.label === "Show ISOs"));
  const expandButton = node(healthyRowClosed, { className: "st-name" });
  assert.equal(expandButton.props["aria-expanded"], false);
  expandButton.props.onClick();
  healthyRowClosed.unmount();

  const pendingRow = mountUI(fn(pendingEl.type), pendingEl.props);
  assert.equal(
    pendingRow.nodes().some((n) => componentName(n.type) === "MenuAction" && n.props.label === "Show ISOs"),
    false,
    "Show ISOs is omitted when store.id is empty",
  );
  pendingRow.unmount();
  list.unmount();

  // After toggling expansion, RepositoryTableRow renders RepositoryDetails with VM, host access, source, and ISO summary.
  page.flush();
  list = mountChild(page, "RepositoryList");
  const healthyElExpanded = list.nodes().find((n) => componentName(n.type) === "RepositoryTableRow" && n.props.row.store.id === healthyStore.id);
  assert.equal(healthyElExpanded.props.expanded, true);
  const healthyRowOpen = mountUI(fn(healthyElExpanded.type), healthyElExpanded.props);
  assert.equal(node(healthyRowOpen, { className: "st-name" }).props["aria-expanded"], true);
  const details = mountChild(healthyRowOpen, "RepositoryDetails");
  const detailTexts = details.nodes().map(text);
  assert.ok(detailTexts.includes("web-01"), "expanded details list attached VM");
  assert.ok(detailTexts.includes("alpha-01.example.test"), "expanded details list owner host access");
  assert.ok(detailTexts.includes("alpha-02.example.test"), "expanded details list member host access");
  assert.ok(detailTexts.includes("nas.local:/export/isos"), "expanded details list repository source");
  assert.ok(details.nodes().some((n) => text(n).startsWith("1 ISO, ")), "expanded details link to ISO count");
  details.unmount();
  healthyRowOpen.unmount();
  list.unmount();

  // Attention pill: starting on ISOs tab, clicking the pill switches to Repositories and filters to the matching row.
  pageProps = { ...pageProps, routeParams: new URLSearchParams("tab=isos") };
  bumpPage((n) => n + 1);
  page.flush();
  const activeIsoPanel = page.nodes().find((n) => componentName(n.type) === "ISOLibrary");
  assert.equal(activeIsoPanel.props.rows.length, 1, "ISOLibrary receives computed rows when ISOs tab is active");

  const attentionBtn = () => page.nodes().find((n) => n.props.className === "st-attention");
  assert.equal(attentionBtn().props["aria-pressed"], false);
  attentionBtn().props.onClick();
  page.flush();
  assert.deepEqual(navigations.at(-1), ["storage", { tab: "repositories", cluster: cluster.id }]);

  // Simulate navigation completing to Repositories tab; pill is pressed and list is filtered to flaggedStore.
  pageProps = { ...pageProps, routeParams: new URLSearchParams("tab=repositories") };
  bumpPage((n) => n + 1);
  page.flush();
  assert.equal(attentionBtn().props["aria-pressed"], true);
  list = mountChild(page, "RepositoryList");
  const filteredRows = list.nodes().filter((n) => componentName(n.type) === "RepositoryTableRow");
  assert.deepEqual(filteredRows.map((n) => n.props.row.store.id), [flaggedStore.id]);
  list.unmount();

  // Clicking the active attention pill again clears the filter.
  attentionBtn().props.onClick();
  page.flush();
  assert.equal(attentionBtn().props["aria-pressed"], false);
  list = mountChild(page, "RepositoryList");
  assert.equal(list.nodes().filter((n) => componentName(n.type) === "RepositoryTableRow").length, 3);
  list.unmount();
  page.unmount();

  // ISOLibrary drag-and-drop: valid single file, multi-file rejection, blocked-upload rejection, and non-file drag.
  const makeDragEvent = (types, files = []) => {
    let prevented = false;
    return {
      dataTransfer: { types, files, dropEffect: "" },
      preventDefault() { prevented = true; },
      get prevented() { return prevented; },
    };
  };
  const mountLibrary = (uploadBlocker) => {
    const uploaded = [], rejected = [];
    const view = mountUI(ISOLibrary, {
      rows: [], downloads: [], ctx: baseCtx, query: "", filters: { repository: [], status: [] },
      onFilters() {}, onClear() {}, sort: { by: "name", desc: false }, onSort() {},
      uploadBlocker,
      onUpload: (file) => uploaded.push(file),
      onDelete() {},
      onReject: (reason) => rejected.push(reason),
    });
    const zone = () => node(view, { className: "st-isos" });
    return { view, zone, uploaded, rejected };
  };

  {
    const { view, zone, uploaded, rejected } = mountLibrary("");
    const isoFile = { name: "debian.iso", size: 65536 };

    // Non-file drags are ignored.
    const textDrag = makeDragEvent(["text/plain"]);
    zone().props.onDragOver(textDrag);
    zone().props.onDrop(textDrag);
    view.flush();
    assert.equal(textDrag.prevented, false);
    assert.equal(zone().props["data-dropping"], undefined);
    assert.deepEqual(uploaded, []);
    assert.deepEqual(rejected, []);

    // Dragging a file sets copy dropEffect and dropping a single file calls onUpload.
    const over = makeDragEvent(["Files"]);
    zone().props.onDragOver(over);
    view.flush();
    assert.equal(over.prevented, true);
    assert.equal(over.dataTransfer.dropEffect, "copy");
    assert.equal(zone().props["data-dropping"], true);

    const dropOne = makeDragEvent(["Files"], [isoFile]);
    zone().props.onDrop(dropOne);
    view.flush();
    assert.equal(dropOne.prevented, true);
    assert.equal(zone().props["data-dropping"], undefined);
    assert.deepEqual(uploaded, [isoFile]);
    assert.deepEqual(rejected, []);

    // Dropping multiple files rejects with a clear message and does not call onUpload.
    const dropMany = makeDragEvent(["Files"], [isoFile, { name: "other.iso", size: 65536 }]);
    zone().props.onDrop(dropMany);
    view.flush();
    assert.equal(uploaded.length, 1);
    assert.deepEqual(rejected, ["Drop one ISO image at a time."]);
    view.unmount();
  }

  {
    const blocker = "Storage inventory is unavailable.";
    const { view, zone, uploaded, rejected } = mountLibrary(blocker);
    const over = makeDragEvent(["Files"]);
    zone().props.onDragOver(over);
    view.flush();
    assert.equal(over.prevented, true);
    assert.equal(over.dataTransfer.dropEffect, "copy");
    assert.equal(zone().props["data-dropping"], undefined, "blocked upload does not highlight drop target");

    const dropBlocked = makeDragEvent(["Files"], [{ name: "debian.iso", size: 65536 }]);
    zone().props.onDrop(dropBlocked);
    view.flush();
    assert.deepEqual(uploaded, []);
    assert.deepEqual(rejected, [blocker]);
    view.unmount();
  }
}

console.log("Local and ZFS imports send Core's confirmation forms; the drawer shows record status");
