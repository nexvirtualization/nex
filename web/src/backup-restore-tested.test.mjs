// SPDX-License-Identifier: AGPL-3.0-only
// One successful restore clears the workload warning even if other backups remain untested.
// The table shows when it succeeded and the timeline ring identifies the backup.
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { bundleExports } from "./test-helpers.mjs";

const { daysAgo, restoreTestView, testClass, testWords, WorkloadsTable } = await bundleExports(`
  export { daysAgo, restoreTestView } from "./backup-types";
  export { testClass, testWords } from "./controller-ui/pages/backups/BackupActivity";
  export { WorkloadsTable } from "./controller-ui/pages/backups/BackupWorkloads";
`, "backup-restore-tested");

const now = Date.parse("2026-12-19T12:00:00Z");
assert.equal(daysAgo("2026-12-19T01:00:00Z", now), "today");
assert.equal(daysAgo("2026-12-18T11:00:00Z", now), "1 day ago");
assert.equal(daysAgo("2026-12-07T12:00:00Z", now), "12 days ago");

// A point's own result wins; an untested point of a tested workload is covered, not a warning.
assert.equal(restoreTestView({}).status, "unverified");
assert.equal(restoreTestView({ restore_tested_at: "2026-12-01T00:00:00Z" }).status, "covered");
assert.equal(restoreTestView({ restore_test: { status: "failed", at: "2026-12-18T00:00:00Z" }, restore_tested_at: "2026-12-01T00:00:00Z" }).status, "failed");
assert.equal(restoreTestView({ restore_test: { status: "passed", at: "2026-12-18T00:00:00Z" } }).status, "verified");

const vm = { kind: "vm", id: "vm-a", name: "web" };
const ring = (extra) => testClass({ workload: vm, event: "full", at: "2026-12-19T00:00:00Z", ...extra });
assert.equal(ring({ tested: true }), " tested");
assert.equal(ring({ workload_tested: true }), " covered");
assert.equal(ring({ restore_failed: true, workload_tested: true }), " restore-failed");
assert.equal(ring({}), "");
assert.match(testWords({ workload: { ...vm, kind: "app" }, event: "full", at: "", workload_tested: true }), /this application passed a restore test/);

const row = (id, extra) => ({ kind: "vm", id, name: id, policy: null, last_run: null, points: 3, tested: 0, size_bytes: 1, ...extra });
const page = {
  items: [row("tested", { restore_tested_at: new Date(Date.now() - 12 * 86_400_000).toISOString() }), row("never"), row("empty", { points: 0 })],
  offset: 0, total: 3, counts: { all: 3, failed: 0, unprotected: 0, never_tested: 1, paused: 0 }, cluster: { workloads: 3, points: 6 }, observed_at: "",
};
const html = renderToStaticMarkup(createElement(WorkloadsTable, {
  page, loading: false, sort: { sort: "name", order: "asc" }, onSort() {}, offset: 0, onPage() {}, selectedKey: "", onSelect() {}, onHover() {}, canSeePoints: true, clusterID: "c",
}));
const cells = [...html.matchAll(/<td class="([^"]*)"><span title="[^"]*">([^<]*)<\/span><\/td>/g)].map((m) => `${m[1]}:${m[2]}`);
assert.deepEqual(cells, ["bk-ok:12 days ago", "bk-warn:Never"]);
assert.match(html, /title="0 of 3 backups restore tested"/);
console.log("ok backup restore tested");
