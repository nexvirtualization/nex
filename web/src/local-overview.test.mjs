// SPDX-License-Identifier: AGPL-3.0-only
// The Overview rules: which hero the host lifecycle selects, which actions a VM state allows, how stages and
// power outcomes read. Run with: node src/local-overview.test.mjs
import { bundleTestModule } from "./test-helpers.mjs";
import assert from "node:assert/strict";

const m = await import(bundleTestModule(new URL("./local-overview.tsx", import.meta.url), "local-overview", true));
const { tileColour } = await import(bundleTestModule(new URL("./local-ui.tsx", import.meta.url), "local-ui", true));

const blocked = { controller: "", preflight: { ready: false, blockers: ["insufficient available RAM including 2 GiB host reserve"] } };
const ready = { controller: "", preflight: { ready: true, blockers: [] } };
const enrolled = { controller: "https://controller.example", preflight: ready.preflight };
const op = (status, stage, extra = {}) => ({ id: "d1", vm_id: "v1", kind: "deploy", status, stage, ...extra });

// Hero order: a deployment first, whatever preflight says (a host running its Controller reports too little room for a second).
assert.equal(m.lifecycle(blocked, [op("ready", "ready")]).kind, "deployment", "running Controller beats blocked preflight");
assert.equal(m.lifecycle(blocked, [op("ready", "ready")]).op.status, "ready");
assert.equal(m.lifecycle(enrolled, [op("running", "copying_disk")]).kind, "deployment", "deployment beats enrolled");
assert.equal(m.lifecycle(enrolled, []).kind, "enrolled", "enrolled beats blocked preflight");
assert.equal(m.lifecycle({ ...enrolled, preflight: blocked.preflight }, []).kind, "enrolled");
assert.equal(m.lifecycle(blocked, []).kind, "blocked");
assert.equal(m.lifecycle(ready, []).kind, "ready");
assert.equal(m.lifecycle(ready, [{ ...op("completed", "command_completed"), kind: "power" }]).kind, "ready", "a power operation is not a deployment");
// With several operations, the one still in progress shows first, then a stopped one, then a finished one.
assert.equal(m.lifecycle(ready, [op("ready", "ready", { id: "a" }), op("needs_attention", "defining_vm", { id: "b" }), op("running", "starting_vm", { id: "c" })]).op.id, "c");
assert.equal(m.lifecycle(ready, [op("ready", "ready", { id: "a" }), op("needs_attention", "defining_vm", { id: "b" })]).op.id, "b");
assert.equal(m.lifecycle(ready, [op("running", "awaiting_manual_restore", { id: "r" })]).kind, "deployment", "recovery stages are shown too");

// Stage labels, one per Core stage; an unknown stage shows its raw value.
const labels = { queued: "Waiting to start", copying_disk: "Copying the Controller disk", creating_seed: "Preparing first boot", defining_vm: "Creating the virtual machine", starting_vm: "Starting", vm_running: "Waiting for the network", waiting_for_network: "Waiting for the network", initializing: "Installing Controller", cleanup: "Finishing up", ready: "Ready", recovery_preparation: "Recovery in progress", awaiting_manual_restore: "Recovery in progress" };
for (const [stage, label] of Object.entries(labels)) assert.equal(m.stageLabel(stage), label, stage);
assert.equal(m.stageLabel("rebalancing_cluster"), "rebalancing_cluster", "unknown stage is shown raw, not guessed");
assert.equal(m.stageIndex("rebalancing_cluster"), -1);
assert.equal(m.stageIndex("vm_running"), m.stageIndex("waiting_for_network"), "both network stages are one stop");
assert.equal(m.deployStops[m.stageIndex("ready")], "Ready");

// Actions per state.
const vm = (state, extra = {}) => ({ id: "v", name: "nex-controller", state, managed: true, power_allowed: true, ...extra });
assert.deepEqual(m.vmActions(vm("running")), { power: ["shutdown", "force-stop"], console: true, note: "" });
assert.deepEqual(m.vmActions(vm("shut off")).power, ["start"]);
assert.equal(m.vmActions(vm("shut off")).console, false);
// A paused or crashed VM takes Force stop alone.
for (const state of ["paused", "crashed"]) {
  assert.deepEqual(m.vmActions(vm(state)), { power: ["force-stop"], console: false, note: `This VM is ${state}. Force stop it, then start it again.` }, state);
  assert.deepEqual(m.vmActions(vm(state, { power_allowed: false, blocked_reason: "owned disk missing" })).power, [], `${state} without ownership`);
}
for (const state of ["in shutdown", "pmsuspended", "unknown"]) {
  const a = m.vmActions(vm(state));
  assert.deepEqual([a.power, a.console], [[], false], state);
  assert.match(a.note, new RegExp(`This one is ${state}`), `${state} says why there is no action`);
}
const blockedVM = m.vmActions(vm("running", { power_allowed: false, blocked_reason: "VM is not owned by this host" }));
assert.deepEqual([blockedVM.power, blockedVM.console, blockedVM.note], [[], true, "VM is not owned by this host"], "Core's blocked_reason is shown; the console stays");
assert.equal(m.vmActions(vm("shut off", { power_allowed: false })).note, "Local power control is unavailable for this VM.");
assert.equal(m.vmKind({ managed: true }), "Controller appliance");
assert.equal(m.vmKind({ managed: false }), "Other VM on this host");

// Power outcomes: success only for what the host observed.
assert.equal(m.powerOutcome("force-stop", { status: "completed", stage: "command_completed" }, "web").state, "done");
assert.equal(m.powerOutcome("start", { status: "completed", stage: "command_completed" }, "web").message, "web is running.");
const requested = m.powerOutcome("shutdown", { status: "completed", stage: "shutdown_requested" }, "web");
assert.equal(requested.state, "waiting", "shutdown_requested is not success until shut off is observed");
assert.match(requested.message, /Waiting for it to report shut off/);
assert.equal(m.powerOutcome("start", { status: "running", stage: "start" }, "web").state, "waiting");
const uncertain = m.powerOutcome("force-stop", { status: "needs_attention", stage: "force-stop", error: "power outcome uncertain; refresh observation before a new recovery request" }, "web");
assert.equal(uncertain.state, "failed");
assert.match(uncertain.message, /Refresh to see its current state/);
assert.equal(m.expectedState("start"), "running");
assert.equal(m.expectedState("shutdown"), "shut off");
assert.equal(m.expectedState("force-stop"), "shut off");

// Consequence block: gentler option for Force stop, Controller sentence for the appliance only.
assert.match(m.consequence("force-stop", false).join(" "), /Unsaved guest data may be lost\. Disks and settings are kept\. Try Shut down first\./);
assert.ok(!m.consequence("force-stop", false).join(" ").includes("Central management"));
assert.ok(m.consequence("force-stop", true).includes("Central management stops until it is running again."));
assert.ok(m.consequence("shutdown", true).includes("Central management stops until it is running again."));
assert.ok(!m.consequence("start", true).join(" ").includes("Central management"));

// Blockers and the fingerprint.
assert.match(m.blockerWhy("insufficient available RAM including 2 GiB host reserve"), /memory/);
assert.match(m.blockerWhy("virsh is not installed"), /virtualization tools/);
assert.match(m.blockerWhy("something new"), /cannot start until this is resolved/);
assert.equal(m.fingerprint("0a1b2c"), "0A:1B:2C");

// Shelf: tiles come only from host, deployments and VMs.
const ctl = { id: "v1", name: "nex-controller", state: "running", managed: true, power_allowed: true };
const other = { id: "v2", name: "build-runner", state: "shut off", managed: false, power_allowed: true };
const keys = items => items.map(i => i.key);
assert.deepEqual(keys(m.shelfItems(ready, [], [])), ["add"], "nothing deployed: the + tile");
assert.equal(m.shelfItems(blocked, [], [])[0].blocked, true);
assert.deepEqual(keys(m.shelfItems(ready, [other, ctl], [])), ["vm:v1", "vm:v2", "add"], "the Controller appliance comes first, + stays while nothing is deployed");
assert.deepEqual(keys(m.shelfItems(enrolled, [other], [])), ["vm:v2"], "a managed host offers no deploy tile");
assert.deepEqual(keys(m.shelfItems(ready, [], [op("running", "copying_disk")])), ["op:d1"], "deploying: the deployment tile, no + tile");
assert.deepEqual(keys(m.shelfItems(blocked, [ctl], [op("ready", "ready")])), ["vm:v1"], "running Controller on a host with blocked preflight: its VM tile, no + tile");
assert.deepEqual(keys(m.shelfItems(blocked, [], [op("ready", "ready")])), ["op:d1"], "a finished deployment with no VM listed yet keeps its tile");
assert.deepEqual(keys(m.shelfItems(ready, [ctl], [op("needs_attention", "defining_vm")])), ["op:d1", "vm:v1"]);
assert.equal(tileColour("nex-controller"), tileColour("nex-controller"), "colour is stable");
assert.ok(["red", "orange", "green", "blue", "purple", "magenta", "teal", "yellow"].includes(tileColour("anything")));
assert.equal(m.handoffFor(ctl, [op("ready", "ready")]).id, "d1", "the appliance carries the hand-off");
assert.equal(m.handoffFor(other, [op("ready", "ready", { vm_id: "v1" })]), undefined, "another VM does not");
assert.equal(m.handoffFor(ctl, [op("running", "starting_vm")]), undefined, "nothing to hand off before ready");

// Pills pair a word with an icon; the header line follows the cursor, else the lifecycle.
assert.deepEqual(m.pillFor({ kind: "vm", vm: ctl }), { tone: "ok", label: "Running", icon: "dot" });
assert.equal(m.pillFor({ kind: "vm", vm: { ...other, state: "paused" } }).icon, "pause");
assert.equal(m.pillFor({ kind: "deploy", op: op("needs_attention", "defining_vm") }).label, "Needs attention");
assert.equal(m.pillFor({ kind: "add", blocked: false }).label, "Not deployed");
const hostInfo = { hostname: "lab", ...enrolled };
assert.equal(m.headerLine(hostInfo, m.lifecycle(enrolled, [])).sub, "This host is managed by Nex Controller at https://controller.example");
assert.equal(m.headerLine(hostInfo, { kind: "ready" }, { kind: "vm", vm: ctl, key: "vm:v1" }).title, "nex-controller");
assert.equal(m.headerLine(hostInfo, { kind: "ready" }, { kind: "deploy", op: op("running", "rebalancing"), key: "x" }).sub, "rebalancing · lab", "unknown stage stays raw in the header too");
