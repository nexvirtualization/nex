// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { bundleTestModule } from "./test-helpers.mjs";
import { mountUI } from "./ui-state-test-helpers.mjs";

globalThis.document = { documentElement: {} };

const { AppLimitsPanel, redundancyRows } = await import(bundleTestModule(
  new URL("./controller-ui/pages/apps/AppLimitsPanel.tsx", import.meta.url), "app-limits",
));
const field = (ui, label) => ui.nodes().find(node => node.props.label === label);
const button = (ui, text) => ui.nodes().find(node => node.props.children === text && node.props.onClick);

const sent = [];
const base = { services: ["web", "db"], scalable: true, defaultOpen: false, onChange: r => sent.push(r) };

// "Limit a part" adds a row for the first part without one.
let ui = mountUI(AppLimitsPanel, { ...base, redundancy: { resources: [{ service: "web" }] } });
button(ui, "Limit a part").props.onClick();
assert.deepEqual(sent.pop().resources, [{ service: "web" }, { service: "db" }]);

// Memory is entered in GiB and stored in MiB; CPUs are stored in millicores.
const memory = field(ui, "Memory limit (GiB)");
memory.props.onChange(1024);
assert.deepEqual(sent.pop().resources, [{ service: "web", memory_mib: 1024 }]);
const amount = mountUI(memory.type, { ...memory.props, value: undefined });
amount.nodes()[0].props.onChange("0.5");
assert.equal(sent.pop().resources[0].memory_mib, 512);
const cpu = field(ui, "CPU limit (CPUs)");
const cpuAmount = mountUI(cpu.type, { ...cpu.props, value: undefined });
cpuAmount.nodes()[0].props.onChange(1.5);
assert.equal(sent.pop().resources[0].cpu_millis, 1500);

// Below 1 MiB is flagged rather than silently sent as no limit.
const tiny = mountUI(memory.type, { ...memory.props, value: undefined, onChange() {} });
tiny.nodes()[0].props.onChange("0.0001");
tiny.flush();
assert.match(tiny.nodes()[0].props.error, /at least 1 MiB/);

// A one-copy package has no update section.
ui = mountUI(AppLimitsPanel, { ...base, scalable: false, redundancy: { resources: [{ service: "web" }] } });
assert.equal(field(ui, "Copies replaced at a time"), undefined);
assert.ok(field(ui, "Memory limit (GiB)"));

// The drawer's rows name only what was changed.
assert.deepEqual(redundancyRows({}), []);
assert.deepEqual(redundancyRows({
  restart: { condition: "on-failure", max_attempts: 3 },
  resources: [{ service: "web", cpu_millis: 500, memory_mib: 512, reserve_memory_mib: 2048 }],
}), [
  ["Restarts", "When a copy fails, at most 3 times"],
  ["Limits (web)", "At most 0.5 CPU, at most 512 MiB, keeps 2 GiB"],
]);

console.log("app limits: ok");
