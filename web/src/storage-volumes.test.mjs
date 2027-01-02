// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { bundleExports, bundleTestModule } from "./test-helpers.mjs";
const m = await import(bundleTestModule(new URL("./storage-volumes-model.ts", import.meta.url), "storage-volumes-model"));
const v = (name, size, owner, extra = {}) => ({ name, size, active_local: false, owner, deletable: owner === "none" || owner === "foreign", ...extra });
const host = id => ({ h1: "alpha" })[id];
assert.equal(m.ownerLabel(v("a", 1, "vm", { vm_name: "web", host_id: "h1" }), host), "web (on alpha)");
assert.equal(m.ownerLabel(v("a", 1, "vm", { vm_name: "web" }), host), "web");
assert.equal(m.ownerLabel(v("a", 1, "vm", { vm_name: "web", host_id: "gone" }), host), "web");
assert.equal(m.ownerLabel(v("a", 1, "awaiting_import", { vm_name: "web" }), host), "Awaiting import: web");
assert.equal(m.ownerLabel(v("a", 1, "operation"), host), "In use by an unfinished operation");
assert.equal(m.ownerLabel(v("a", 1, "metadata"), host), "Nex metadata");
assert.equal(m.ownerLabel(v("nex-detached-0123456789abcdef", 1, "detached", { deletable: true }), host), "Detached from VM");
assert.equal(m.ownerLabel(v("a", 1, "none"), host), "Not used by any VM in this cluster");
assert.equal(m.ownerLabel(v("a", 1, "foreign"), host), "Not used by any VM in this cluster");
assert.equal(m.kindLabel(v("a", 1, "vm", { kind: "disk" })), "VM disk");
assert.equal(m.kindLabel(v("nex-detached-0123456789abcdef", 1, "detached", { kind: "detached_disk" })), "Detached disk");
assert.equal(m.kindLabel(v("a", 1, "vm", { kind: "snapshot" })), "Snapshot layer");
assert.equal(m.kindLabel(v("lvmlock", 1, "metadata", { kind: "lock_leases" })), "Lock leases");
assert.equal(m.kindLabel(v("a", 1, "foreign", { kind: "other" })), "Not a Nex volume");

assert.equal(m.volumeReasonText({ owner: "none", deletable: false, reason: "the recovery record cannot be read" }, "Not used by any VM in this cluster"), "the recovery record cannot be read");
assert.equal(m.volumeReasonText({ owner: "none", deletable: true, reason: "ignored" }, "Not used by any VM in this cluster"), "");
assert.equal(m.volumeReasonText({ owner: "vm", deletable: false, reason: "owned by VM web" }, "web (on alpha)"), "");
assert.equal(m.volumeReasonText({ owner: "metadata", deletable: false, reason: "Nex recovery metadata" }, "Nex metadata"), "");
assert.equal(m.volumeReasonText({ owner: "metadata", deletable: false, reason: "the volume group's lock leases" }, "Nex metadata"), "the volume group's lock leases");

const list = [v("old_data", 50, "none"), v("nex-b-nvram", 1, "vm", { vm_id: "b", vm_name: "b" }), v("zeta", 10, "foreign"), v("nex-b-disk0", 100, "vm", { vm_id: "b", vm_name: "b" }), v("alpha", 5, "vm", { vm_id: "a", vm_name: "a" })];
const sort = (by, desc = false) => ({ by, desc });
assert.deepEqual(m.visibleVolumes(list, "", false, sort("name")).map(x => x.name), ["alpha", "nex-b-disk0", "nex-b-nvram", "old_data", "zeta"]);
assert.deepEqual(m.visibleVolumes(list, "", false, sort("size", true)).map(x => x.name), ["nex-b-disk0", "old_data", "zeta", "alpha", "nex-b-nvram"]);
assert.deepEqual(m.visibleVolumes(list, "NEX-B", false, sort("name")).map(x => x.name), ["nex-b-disk0", "nex-b-nvram"]);
assert.deepEqual(m.visibleVolumes(list, "", true, sort("name")).map(x => x.name), ["old_data", "zeta"]);
const adjacent = [v("nex-x-disk0", 1, "vm", { vm_id: "x" }), v("nex-a", 1, "none"), v("nex-x-nvram", 1, "vm", { vm_id: "x" }), v("nex-x-a", 1, "vm", { vm_id: "x" }), v("nex-y", 1, "none")];
assert.deepEqual(m.visibleVolumes(adjacent, "", false, sort("name")).map(x => x.name), ["nex-a", "nex-x-a", "nex-x-disk0", "nex-x-nvram", "nex-y"]);
assert.deepEqual(m.visibleVolumes(adjacent, "", false, sort("name", true)).map(x => x.name), ["nex-y", "nex-x-nvram", "nex-x-disk0", "nex-x-a", "nex-a"]);

assert.deepEqual(m.deletableTotal(list), { count: 2, bytes: 60 });
assert.deepEqual(m.deletableTotal([]), { count: 0, bytes: 0 });
assert.equal(m.confirmMatches([list[0]], "old_data"), true);
assert.equal(m.confirmMatches([list[0]], " old_data"), false);
assert.equal(m.confirmMatches([list[0]], "OLD_DATA"), false);
// Several volumes are confirmed by their count, never by one of their names.
assert.equal(m.confirmMatches([list[0], list[2]], "2"), true);
assert.equal(m.confirmMatches([list[0], list[2]], "old_data"), false);

// Only selected volumes Core still reports as deletable are sent, in list order.
assert.deepEqual(m.selectedVolumes(list, new Set(["zeta", "alpha", "old_data"])).map(x => x.name), ["old_data", "zeta"]);

// Each volume's result: a 409 is Core's refusal; any other failure leaves the outcome unknown.
assert.deepEqual(m.deleteOutcome("a", { status: "succeeded" }), { name: "a", state: "deleted", text: "Deleted" });
assert.deepEqual(m.deleteOutcome("a", { status: "absent" }), { name: "a", state: "gone", text: "Already gone" });
assert.deepEqual(m.deleteOutcome("a", undefined, Object.assign(new Error("cannot delete a: owned by VM web"), { status: 409 })),
  { name: "a", state: "refused", text: "Not deleted: cannot delete a: owned by VM web" });
assert.equal(m.deleteOutcome("a", undefined, Object.assign(new Error("Core did not answer"), { status: 504 })).state, "unknown");
assert.equal(m.deleteOutcome("a", undefined, new TypeError("Failed to fetch")).state, "unknown");

// iSCSI portal parsing and multipath status summaries.
{
  const p = await bundleExports(
    `export { iscsiPortal, iscsiPathSummary, storageHostAccessRows } from "./controller-ui/pages/storage/StorageModals";
     export { attentionItems, flagLabel, repositoryRows } from "./controller-ui/pages/storage/storage-view";`,
    "storage-paths",
  );
  assert.equal(p.iscsiPortal("10.0.1.20"), "10.0.1.20:3260");
  assert.equal(p.iscsiPortal(" SAN-B.Example.test:03261 "), "san-b.example.test:3261");
  for (const bad of ["", ":3260", "a:", "a:0", "a:70000", "a:b", "a:1:2", "[::1]:3260", "a b"]) assert.equal(p.iscsiPortal(bad), "", bad);

  const single = { source: { iscsi: { portal: "10.0.0.1", target_iqn: "iqn.x", lun: 0, wwid: "w", mode: "shared_lvm" } } };
  assert.equal(p.iscsiPathSummary(single, [{ portal: "10.0.0.1:3260", state: "active" }]), undefined);
  const multi = { source: { iscsi: { ...single.source.iscsi, additional_portals: ["10.0.1.1:3260"] } } };
  assert.deepEqual(p.iscsiPathSummary(multi, undefined), { tone: "unknown", text: "Paths unknown" });
  assert.deepEqual(p.iscsiPathSummary(multi, []), { tone: "unknown", text: "Paths unknown" });
  assert.deepEqual(p.iscsiPathSummary(multi, [{ portal: "10.0.0.1:3260", state: "active" }, { portal: "10.0.1.1:3260", state: "active" }]), { tone: "ok", text: "2 of 2 paths active" });
  assert.deepEqual(p.iscsiPathSummary(multi, [{ portal: "10.0.0.1:3260", state: "active" }]), { tone: "warn", text: "Degraded: 1 of 2 paths · 10.0.1.1:3260 missing" });
  assert.deepEqual(p.iscsiPathSummary(multi, [{ portal: "10.0.0.1:3260", state: "failed" }, { portal: "10.0.1.1:3260", state: "missing" }]), { tone: "bad", text: "No paths active · 10.0.0.1 failed, 10.0.1.1:3260 missing" });

  const now = new Date().toISOString();
  const hosts = [
    { id: "h1", hostname: "a", cluster_id: "c", connection: "fresh" },
    { id: "h2", hostname: "b", cluster_id: "c", connection: "fresh" },
    { id: "h3", hostname: "c", cluster_id: "c", connection: "stale" },
  ];
  const repo = {
    ...multi, id: "r", cluster_id: "c", host_id: "h1", kind: "iscsi", generation: 1, status: "succeeded",
    access: { status: "healthy", readable: true, writable: true, observed_at: now, iscsi_paths: [{ portal: "10.0.0.1:3260", state: "active" }, { portal: "10.0.1.1:3260", state: "missing" }] },
    member_access: [
      { repository_id: "r", host_id: "h2", generation: 1, identity: "i", readable: true, writable: true, qemu_writable: true, locking: true, observed_at: now },
      { repository_id: "r", host_id: "h3", generation: 1, identity: "i", readable: true, writable: true, qemu_writable: true, locking: true, observed_at: now, iscsi_paths: [{ portal: "10.0.0.1:3260", state: "active" }, { portal: "10.0.1.1:3260", state: "active" }] },
    ],
  };
  const rows = p.storageHostAccessRows(repo, hosts);
  assert.deepEqual(rows.map((r) => r.paths?.text), ["Degraded: 1 of 2 paths · 10.0.1.1:3260 missing", "Paths unknown", "Paths unknown"]);
  const onePath = { ...repo, source: single.source };
  assert.ok(p.storageHostAccessRows(onePath, hosts).every((r) => r.paths === undefined));

  // The Storage list flags lost paths, and a member that lost access to storage its owner reports healthy.
  const list = (store) => p.repositoryRows({ vms: [], hosts, clusters: [{ id: "c", name: "C" }] }, [store], false);
  assert.deepEqual(list(onePath)[0].attention, []);
  assert.deepEqual(list(repo)[0].flags.map(p.flagLabel), ["Paths degraded"]);
  const [member, ...others] = repo.member_access;
  const refused = list({ ...onePath, member_access: [{ ...member, writable: false }, ...others] });
  assert.deepEqual(refused[0].flags.map(p.flagLabel), ["Host access problem"]);
  assert.match(refused[0].reason, /^b: This host failed/);
  assert.equal(p.attentionItems(refused)[0].label, "1 with a host access problem");
}

console.log("Storage volume model checks passed");
