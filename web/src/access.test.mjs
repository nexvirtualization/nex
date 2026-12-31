// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { bundleTestModule } from "./test-helpers.mjs";

const access = await import(bundleTestModule(new URL("./access.ts", import.meta.url), "role-access", true));
const data = { sites: [{ id: "site-example", name: "Example site" }], clusters: [{ id: "cluster-example", site_id: "site-example", name: "Example cluster" }], hosts: [], vms: [], storage: [], networks: [], media: [], operations: [], audit: [] };
const full = { full_access: true, access: [] };
const siteA = { full_access: false, access: [{ scope: { site_id: "site-a" }, permissions: ["inventory.read", "vm.power", "controller.appliance"] }] };
const global = { full_access: false, access: [{ scope: { global: true }, permissions: ["inventory.read", "vm.power", "controller.appliance"] }] };
const inSiteA = { cluster_id: "lab-1", site_id: "site-a" };
const inSiteB = { cluster_id: "lab-2", site_id: "site-b" };
const scoped = (...permissions) => ({ full_access: false, access: [{ scope: { site_id: "site-a" }, permissions }] });
assert.equal(access.pageAllowed(scoped("backup.run"), "backups", inSiteA), true);
assert.equal(access.pageAllowed(scoped("snapshot.policy"), "backups", inSiteB), false);
assert.equal(access.pageAllowed(scoped("app.read"), "apps", inSiteB), false);
assert.equal(access.canDeleteSite(scoped("site.manage"), "site-a"), false);
assert.equal(access.canDeleteSite(scoped("site.manage", "cluster.delete"), "site-a"), true);

assert.equal(access.sessionAccess(full), full, "a reported session is used as is");
assert.equal(access.sessionAccess(null), access.noAccess);
for (const permission of ["vm.power", "vm.delete", "controller.update", "full_access", "future.operation"]) {
  assert.equal(access.allows(full, permission), true, `full access allows ${permission}`);
  assert.equal(access.allows(full, permission, inSiteB), true);
}
assert.equal(access.allows(siteA, "vm.power", inSiteA), true, "a site entry covers a cluster of that site");
assert.equal(access.allows(siteA, "vm.power", { cluster_id: "lab-1" }), false, "only when the cluster's site is passed");
assert.equal(access.allows(siteA, "vm.power", inSiteB), false, "a site entry does not cover another site's cluster");
assert.equal(access.allows(siteA, "vm.delete", inSiteA), false, "a permission the entry lacks");
assert.equal(access.allows(siteA, "vm.power"), true, "with no place, any entry holding it");
assert.equal(access.allows(siteA, "full_access"), false, "full_access needs full access");
assert.equal(access.allows({ full_access: false, access: [{ scope: { cluster_id: "lab-1" }, permissions: ["vm.power"] }] }, "vm.power", inSiteA), true, "a cluster entry covers its cluster");
assert.equal(access.allows({ full_access: false, access: [{ scope: { cluster_id: "lab-1" }, permissions: ["vm.power"] }] }, "vm.power", { site_id: "site-a" }), false, "but not its site");
assert.equal(access.allows(siteA, "controller.appliance", {}), false, "a global-only permission in a site entry does not count globally");
assert.equal(access.allows(global, "controller.appliance", {}), true, "a global entry does");
assert.equal(access.allows(global, "vm.power", inSiteB), true, "a global entry covers every place");
assert.equal(access.allows({ full_access: false, access: [{ scope: { site_id: "site-a" }, permissions: ["vm.power"] }] }, "vm.power", { cluster_id: "", site_id: "" }), false, "empty ids never match");
assert.equal(access.covers(siteA, inSiteA), true);
assert.equal(access.covers(siteA, inSiteB), false);
assert.equal(access.covers(full, inSiteB), true);

assert.equal(access.refusal("take snapshots"), "You don't have permission to take snapshots.");
assert.equal(access.clusterPlace(data, "cluster-example").site_id, "site-example", "a cluster's place carries its site");

// Backups reads the working cluster's catalogue: Configure backups held at another cluster does not open it.
const backupsAt = cluster => ({ full_access: false, access: [{ scope: { cluster_id: cluster }, permissions: ["inventory.read", "config.read", "backup.configure"] }] });
assert.equal(access.pageAllowed(backupsAt("lab-2"), "backups", inSiteA), false, "Configure backups at another cluster");
assert.equal(access.pageAllowed(backupsAt("lab-1"), "backups", inSiteA), true);
assert.equal(access.pageAllowed(backupsAt("lab-2"), "backups", {}), true, "with no working cluster, held anywhere");
assert.equal(access.pageAllowed(siteA, "settings", inSiteA), false, "Updates needs controller.update from a global entry");
assert.equal(access.pageAllowed(full, "accounts", inSiteA), true);
assert.equal(access.pageAllowed(global, "accounts", inSiteA), false);
assert.equal(access.pageAllowed(siteA, "tasks", inSiteA), true, "pages without a permission are open to every account");
// vmAllows: the Controller VM needs controller.appliance from a global entry on top of the permission.
const consoleOnly = { full_access: false, access: [{ scope: { site_id: "site-a" }, permissions: ["inventory.read", "vm.console"] }] };
assert.equal(access.vmAllows(consoleOnly, "vm.console", inSiteA), true);
assert.equal(access.vmAllows(consoleOnly, "vm.console", inSiteA, true), false, "a protected VM's console needs controller.appliance too");

console.log("permission checks and refused actions passed");
