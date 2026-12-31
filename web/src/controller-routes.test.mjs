// SPDX-License-Identifier: AGPL-3.0-only
// Unit tests for Controller routing.
import assert from "node:assert/strict";
import { bundleTestModule } from "./test-helpers.mjs";

const routesURL = bundleTestModule(new URL("./controller-ui/routes.ts", import.meta.url), "controller-routes");
const { parseControllerRoute, buildRouteHash } = await import(routesURL);

// Canonical routes
assert.equal(parseControllerRoute("#/").route, "overview");
assert.equal(parseControllerRoute("#/overview").route, "overview");
assert.equal(parseControllerRoute("#/workloads").route, "workloads");
assert.equal(parseControllerRoute("#/workloads/catalogue").route, "workloads");
assert.equal(parseControllerRoute("#/workloads/catalogue").params.get("tab"), "catalogue");
assert.equal(parseControllerRoute("#/workloads/updates").route, "workloads");
assert.equal(parseControllerRoute("#/workloads/updates").params.get("tab"), "runtime");
assert.equal(parseControllerRoute("#/workloads?drawer=vm-1&drawerKind=vm").drawer?.kind, "vm");
assert.equal(parseControllerRoute("#/workloads?drawer=app-1&drawerKind=app").drawer?.kind, "app");
assert.equal(parseControllerRoute("#/vms").route, "vms");
assert.equal(parseControllerRoute("#/hosts").route, "hosts");
assert.equal(parseControllerRoute("#/storage").route, "storage");
assert.equal(parseControllerRoute("#/networks").route, "networks");
assert.equal(parseControllerRoute("#/backups").route, "backups");
assert.equal(parseControllerRoute("#/apps").route, "apps");
assert.equal(parseControllerRoute("#/activity").route, "activity");
assert.equal(parseControllerRoute("#/settings").route, "settings");
const catalogueDrawer = parseControllerRoute(buildRouteHash("apps", { tab: "catalogue", category: "media" },
  { id: "app-1", kind: "app", tab: "metrics", clusterID: "c1" }));
assert.equal(catalogueDrawer.params.get("tab"), "catalogue");
assert.equal(catalogueDrawer.params.get("category"), "media");
assert.equal(catalogueDrawer.drawer?.tab, "metrics");
assert.equal(catalogueDrawer.params.get("cluster"), null);
assert.equal(catalogueDrawer.drawer?.clusterID, "c1");
assert.equal(parseControllerRoute("#/apps?drawer=app-1&tab=metrics").drawer?.tab, "metrics");

// Short object and task paths the UI links to
assert.equal(parseControllerRoute("#/tasks/op-9").route, "activity");
assert.equal(parseControllerRoute("#/tasks/op-9").params.get("item"), "op-9");
assert.equal(parseControllerRoute("#/hosts/h1/console").drawer?.kind, "host");
assert.equal(parseControllerRoute("#/hosts/h1/console").drawer?.tab, "console");
assert.equal(parseControllerRoute("#/vms/vm-1").drawer?.id, "vm-1");
assert.equal(parseControllerRoute("#/apps/updates").params.get("tab"), "runtime");
assert.equal(parseControllerRoute("#/console/host/h1?cluster=c1").console?.clusterID, "c1");

// Old bookmarks are not translated
for (const hash of ["#/map?cluster=c1&kind=vm&object=vm-1", "#/events", "#/accounts", "#/account/tokens", "#/clusters/c1/backups", "#/sites/s1", "#/host-console/h1"]) {
  const r = parseControllerRoute(hash);
  assert.equal(r.route, "overview", hash);
  assert.equal(r.redirectTo, buildRouteHash("overview"), hash);
}

console.log("controller-routes ok");
