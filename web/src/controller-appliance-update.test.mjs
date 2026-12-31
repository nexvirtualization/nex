// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { useState } from "react";
import { bundleTestModule } from "./test-helpers.mjs";
import { mountUI } from "./ui-state-test-helpers.mjs";

globalThis.document = { documentElement: {}, visibilityState: "visible" };
const { ApplianceUpdates } = await import(bundleTestModule(
  new URL("./controller-ui/pages/settings/SettingsPage.tsx", import.meta.url), "controller-appliance-update", true,
));

const timers = new Map();
let nextTimer = 0;
globalThis.window = {
  setInterval(run) { timers.set(++nextTimer, run); return nextTimer; },
  clearInterval(id) { timers.delete(id); },
};
function image(status, operation) {
  return { controller: { status, available: { label: "Example release" } }, operation };
}
const host = {
  id: "host-a", hostname: "Example host", connection: "fresh", last_seen: "report-one",
  capabilities: ["image-update-v1"],
  inventory: { image: image("update_available", { id: "host-run", kind: "controller" }) },
};
const view = (host_id, status) => ({ host_id, supported: true, connection: "fresh", image: image(status) });
const reads = [];
const posts = [];
const props = {
  applianceHost: host, operations: [], canReadStatus: true, multipleControllerVMs: false,
  busy: false, unavailable: false, onNotify() {},
  api: async (path, method, body) => {
    if (path === "hosts/host-a/updates") return new Promise(resolve => reads.push(resolve));
    if (path === "operations") return [];
    posts.push({ path, method, body });
    return { operation: { id: "task", status: "queued" } };
  },
};
let setProps;
const ui = mountUI(() => {
  const [current, update] = useState(props);
  setProps = update;
  return ApplianceUpdates(current);
}, {});
function renderHost(applianceHost) {
  props.applianceHost = applianceHost;
  setProps({ ...props });
  ui.flush();
}
const label = () => ui.nodes().find(node => node.props.label)?.props.label;
const applyButtons = () => ui.nodes().filter(node => node.props.children === "Update Controller");
assert.equal(label(), "Update available");
reads.shift()(view("host-b", "up_to_date"));
await ui.settle();
assert.equal(label(), "Update available", "another host's fetched report is ignored");

for (const tick of timers.values()) tick();
reads.shift()(view("host-a", "up_to_date"));
await ui.settle();
assert.equal(label(), "Up to date", "a matching fetched report can advance the displayed state");

renderHost({ ...host, last_seen: "report-two" });
assert.equal(label(), "Update available", "a newer host report outranks an older fetched view");
assert.equal(reads.length, 1, "the reported operation is followed again");
renderHost({
  ...host, connection: "stale", last_seen: "report-two",
  inventory: { image: image("update_available") },
});
reads.shift()(view("host-a", "up_to_date"));
await ui.settle();
assert.equal(label(), "Unknown", "a delayed read cannot revive update freshness for a stale host");
assert.equal(applyButtons()[0].props.disabled, true);

renderHost({ ...props.applianceHost, connection: "fresh", last_seen: "report-three" });
applyButtons()[0].props.onClick();
ui.flush();
renderHost({ ...props.applianceHost, connection: "stale" });
assert.equal(applyButtons()[1].props.disabled, true, "an already-open confirmation rechecks host freshness");
applyButtons()[1].props.onClick();
await ui.settle();
assert.deepEqual(posts, []);
ui.unmount();
