// SPDX-License-Identifier: AGPL-3.0-only
// The backup policy editor: its step states, checks, button, filters, schedule preview and the
// request it saves, for a new and a saved policy.
import assert from "node:assert/strict";
import { bundleExports } from "./test-helpers.mjs";
import { mountUI, uiNodes } from "./ui-state-test-helpers.mjs";

const m = await bundleExports(`
  export * from "./controller-ui/pages/backups/policy-model";
  export { BackupPolicyModal } from "./controller-ui/pages/backups/PolicyModal";
  export { ScheduleStep } from "./controller-ui/pages/backups/PolicySteps";
  export { buildScaleFixture } from "./controller-ui/pages/workloads/scale-fixture";
`, "backup-policy-modal");
const ids = m.steps.map(s => s.id);
const valid = { workloads: "", schedule: "", retention: "", destination: "" };
const states = (p, issues) => ids.map(id => m.stepState(p, issues, id));

// A saved policy: its form saves the same values it was read with.
const saved = {
  id: "nightly", schedule_id: "sched", cluster_id: "c", name: "Nightly", enabled: false, paused: true, repository_id: "vault", capture_mode: "stopped",
  time_zone: "Europe/London", rule: { frequency: "weekly", hour: 3, minute: 15, weekdays: [5, 1] }, vm_ids: ["b", "a"],
  retention: { keep_latest: 0, keep_days: 14, protect_newer_than: 60 }, limits: { max_concurrent: 8 },
  overrides: [{ vm_id: "a", capture_mode: "crash" }],
  apps: [{ app_id: "app", folders: { data: true, media: false }, capture_mode: "stopped", retention: { keep_latest: 3 } }], revision: 9,
};
{
  const form = m.policyForm(saved), apps = m.policyApps(form, saved, {});
  const body = m.policyBody(form, saved, apps, true);
  const { id, cluster_id, revision, ...kept } = saved;
  assert.deepEqual(body, { ...kept, expected_revision: 9 }, "saving without changes sends what was saved, off and paused included");
  assert.deepEqual(m.policyBody(form, saved, [], false).apps, saved.apps, "applications this account cannot read go back untouched");
  assert.deepEqual(m.policyBody({ ...form, vm_ids: ["b"] }, saved, apps, true).overrides, []);
  for (const rule of [{ frequency: "hourly", hour: 0, minute: 20, every_hours: 4 }, { frequency: "monthly", hour: 1, minute: 5, month_day: 28 }, { frequency: "daily", hour: 23, minute: 59 }]) {
    assert.deepEqual(m.policyBody(m.policyForm({ ...saved, rule }), saved, [], true).rule, rule);
  }
}

// New policy defaults.
{
  const form = m.policyForm(null);
  assert.deepEqual([form.name, form.repository_id, form.vm_ids, form.app_ids], ["", "", [], []]);
  assert.deepEqual([form.frequency, form.hour, form.minute, form.keep_latest, form.keep_days, form.at_once, form.capture_mode, m.policyStatus(form)],
    ["daily", 2, 0, 7, 0, 2, "auto", "active"]);
}

// Status: one control over the two flags.
assert.equal(m.policyStatus({ enabled: true, paused: false }), "active");
assert.equal(m.policyStatus({ enabled: true, paused: true }), "paused");
assert.equal(m.policyStatus({ enabled: false, paused: true }), "off");
assert.equal(m.policyStatus({ enabled: false, paused: false }), "off");
assert.deepEqual([m.statusPatch("active"), m.statusPatch("paused"), m.statusPatch("off")],
  [{ enabled: true, paused: false }, { enabled: true, paused: true }, { enabled: false }]);

// Checks.
{
  const form = m.policyForm(null);
  const issue = (change, step) => m.policyIssues({ ...form, ...change })[step];
  assert.equal(issue({}, "workloads"), "Add a VM or app");
  assert.equal(issue({ vm_ids: ["a"] }, "workloads"), "");
  assert.equal(issue({ vm_ids: Array.from({ length: 257 }, (_, i) => String(i)) }, "workloads"), "Select up to 256 workloads");
  assert.equal(issue({ frequency: "weekly", weekdays: [] }, "schedule"), "Pick at least one day");
  assert.equal(issue({ frequency: "daily", weekdays: [] }, "schedule"), "", "only the shown fields count");
  assert.equal(issue({ hour: "", minute: "" }, "schedule"), "Enter a start time");
  for (const minute of ["", 60, 1.5, -1]) assert.match(issue({ frequency: "hourly", minute }, "schedule"), /^Minutes must be/);
  for (const month_day of [0, 29, ""]) assert.match(issue({ frequency: "monthly", month_day }, "schedule"), /from 1 to 28/);
  assert.equal(issue({ keep_latest: 0, keep_days: 0 }, "retention"), "Set how many or how long");
  assert.equal(issue({ keep_latest: "", keep_days: "" }, "retention"), "Set how many or how long");
  assert.match(issue({ keep_latest: 366 }, "retention"), /^Keep 1–365/);
  assert.equal(issue({ keep_latest: 0, keep_days: 3650 }, "retention"), "");
  assert.equal(issue({}, "destination"), "Choose a repository");
  assert.match(issue({ repository_id: "r", at_once: 33 }, "destination"), /1 to 32/);
}

// Step states of a new policy, and the button that walks through them.
{
  const button = (progress, issues, name = "", waiting = "") => {
    const { label, disabled, reason } = m.primaryAction({ editing: false, uncertain: false, progress, issues, name, waiting });
    return [label, disabled, reason];
  };
  const start = { ...valid, workloads: "Add a VM or app", destination: "Choose a repository" };
  let p = m.startProgress(false, start);
  assert.deepEqual(states(p, start), ["current", "unchecked", "unchecked", "unchecked"], "nothing is red before it is visited");
  assert.equal(m.progressText(states(p, start)), "0 of 4 checked");
  assert.deepEqual(button(p, start), ["Next: Schedule", true, "Add a VM or app"]);

  const left = m.goTo(p, start, "schedule");
  assert.deepEqual(states(left, start), ["fix", "current", "unchecked", "unchecked"], "left while invalid");
  assert.equal(m.progressText(states(left, start)), "1 to fix");

  const chosen = { ...start, workloads: "" };
  p = m.goTo(p, chosen, "schedule");
  assert.deepEqual(states(p, chosen), ["checked", "current", "unchecked", "unchecked"]);
  assert.deepEqual(button(p, chosen), ["Next: Retention", false, ""]);
  p = m.goTo(m.goTo(p, chosen, "retention"), chosen, "destination");
  assert.deepEqual(states(p, chosen), ["checked", "checked", "checked", "current"]);
  assert.deepEqual(button(p, chosen), ["Create policy", true, "Choose a repository"]);

  p = m.settle(p, valid);
  assert.deepEqual(states(p, valid), ["checked", "checked", "checked", "checked"], "the last step is checked once valid");
  assert.equal(m.progressText(states(p, valid)), "Everything checked");
  assert.deepEqual(button(p, valid), ["Create policy", true, "Name the policy to finish"]);
  assert.deepEqual(button(p, valid, "Nightly"), ["Create policy", false, ""]);
  assert.deepEqual(button(p, valid, "Nightly", "Another task"), ["Create policy", true, "Another task"]);
  assert.deepEqual(button(p, start), ["Fix: Workloads", true, "Choose a repository"]);
  assert.deepEqual(button(p, { ...valid, workloads: "Add a VM or app" }), ["Fix: Workloads", false, ""]);
  // Jumping past a step leaves it to be visited: Next wraps round to it.
  const jumped = m.goTo(m.startProgress(false, valid), valid, "destination");
  assert.deepEqual(button(jumped, valid), ["Next: Schedule", false, ""]);
}

// Edit starts checked, shows a break in red at once, and always offers Save changes.
{
  const act = (issues, name = "Nightly", waiting = "") => {
    const { kind, label, disabled, reason } = m.primaryAction({ editing: true, uncertain: false, progress: p, issues, name, waiting });
    return [kind, label, disabled, reason];
  };
  const p = m.startProgress(true, valid);
  assert.deepEqual(states(p, valid), ["checked", "checked", "checked", "checked"]);
  assert.deepEqual(act(valid), ["save", "Save changes", false, ""]);
  const broken = { ...valid, retention: "Set how many or how long" };
  assert.deepEqual(states(p, broken), ["checked", "checked", "fix", "checked"]);
  assert.deepEqual(act(broken), ["save", "Save changes", true, "Retention: Set how many or how long"]);
  assert.deepEqual(act(valid, " "), ["save", "Save changes", true, "Enter a policy name"]);
  assert.deepEqual(states(m.startProgress(true, broken), broken), ["checked", "checked", "unchecked", "checked"], "a step nobody visited is never red");
  assert.equal(m.primaryAction({ editing: true, uncertain: true, progress: p, issues: broken, name: "", waiting: "" }).disabled, false, "an unconfirmed save can always be retried");
}

// Edited follows the values and goes away when a change is reversed.
{
  const base = m.policyForm(saved), baseApps = m.policyApps(base, saved, {});
  const edited = change => { const f = { ...base, ...change }; return m.editedSteps(f, m.policyApps(f, saved, {}), base, baseApps); };
  assert.deepEqual(edited({}), []);
  assert.deepEqual(edited({ vm_ids: ["a", "b"], weekdays: [1, 5] }), [], "order is not a change");
  assert.deepEqual(edited({ vm_ids: ["a"] }), ["workloads"]);
  assert.deepEqual(edited({ hour: 4 }), ["schedule"]);
  assert.deepEqual(edited({ every_hours: 12 }), [], "a hidden field is not a change");
  assert.deepEqual(edited({ keep_days: "14", at_once: 9 }), ["destination"]);
  const app = { ...baseApps[0], folders: { data: true, media: true } };
  assert.deepEqual(edited({ app_edits: { app } }), ["workloads"]);
  assert.deepEqual(edited({ app_edits: { app: { ...app, folders: { data: true, media: false, extra: false } } } }), []);
  const without = { ...base, ...m.removeKeys(base, ["vm:a"]) };
  const f = { ...without, ...m.addKeys(without, ["app:new", "vm:c"]) };
  assert.deepEqual(m.selectionChanges(f, base), { added: ["vm:c", "app:new"], removed: ["vm:a"] });
}

// Workloads of a large cluster: natural host order, word search, and "add all" following the filters.
{
  const fx = m.buildScaleFixture();
  const data = { hosts: fx.hosts, vms: [...fx.vms], clusters: [fx.cluster], operations: fx.operations };
  for (let i = 0; i < 400; i++) data.vms.push({ ...fx.vms[i % fx.vms.length], id: `extra-${i}`, name: `extra-${i}` });
  data.vms.push({ ...fx.vms[0], id: "appliance", name: "controller", protected: true }, { ...fx.vms[0], id: "elsewhere", cluster_id: "other" });
  const other = { ...saved, id: "other", name: "Weekly", vm_ids: [fx.vms[0].id], apps: [] };
  const held = m.policyMembership([other, { ...saved, vm_ids: [fx.vms[1].id] }], saved.id);
  const all = m.policyWorkloads(data, fx.cluster.id, fx.appsReport, held);
  assert.ok(all.length > 500);
  assert.ok(!all.some(w => ["appliance", "elsewhere"].includes(w.id)), "only this cluster's own workloads, without the appliance");
  assert.deepEqual(all.find(w => w.id === fx.vms[0].id).policies, ["Weekly"]);
  assert.deepEqual(all.find(w => w.id === fx.vms[1].id).policies, [], "the edited policy itself does not count");
  const groups = m.groupByHost(all).map(g => g.label);
  assert.ok(groups.indexOf("node2") < groups.indexOf("node10"));

  const filter = change => m.filterAvailable(all, { ...m.noFilter, ...change });
  assert.equal(filter({}).length, all.length);
  assert.ok(filter({ query: "node2 PROD" }).every(w => w.search.includes("node2") && w.search.includes("prod")));
  assert.ok(filter({ query: "node2 PROD" }).length > 0 && filter({ query: "node2 nowhere" }).length === 0, "every word must match");
  assert.ok(filter({ kind: "app" }).every(w => w.kind === "app"));
  assert.ok(filter({ host: "node1" }).every(w => w.hosts.includes("node1")), "node1 is not node10");
  assert.equal(filter({ unprotected: true }).length, all.length - 1);
  const shown = filter({ host: "node2", tag: "prod", kind: "vm" });
  assert.ok(shown.length > 0 && shown.length < all.length);
  assert.deepEqual(m.addKeys(m.policyForm(null), shown.map(w => w.key)).vm_ids, shown.map(w => w.id));

  const status = w => m.workloadStatus(w, data, fx.appsReport, false).tone;
  const byVM = id => status(all.find(w => w.id === id));
  assert.deepEqual([byVM("scale-vm-1"), byVM("scale-vm-2"), byVM("scale-vm-5"), byVM("scale-vm-9")], ["green", "yellow", "yellow", "grey"]);
  assert.equal(status(all.find(w => w.kind === "vm" && w.vm.freshness === "stale")), "red");
}
assert.equal(m.policyMembership(null), null);
assert.equal(m.policyMembership([{ id: "x", name: "Names only" }]), null, "a listing without its workloads proves nothing");
{
  const w = (name, hosts) => ({ key: name, name, hosts });
  assert.deepEqual(m.groupByHost([w("a", []), w("b", ["node10"]), w("c", ["node1", "node2"]), w("d", ["node2"])]).map(g => g.label),
    ["node2", "node10", "Several hosts", "No host"]);
}

// Sizes: an unknown one is counted, never added up as zero.
{
  const vm = (id, used) => ({ kind: "vm", id, vm: { usage: used === undefined ? null : { disk_used_bytes: used } } });
  const apps = [{ app_id: "x", folders: { data: true, media: false } }];
  const list = [{ variable: "data", size: 5, storage: "host" }, { variable: "media", size: 100, size_unknown: true, storage: "share" }];
  assert.deepEqual(m.protectedSize([vm("a", 10), { kind: "app", id: "x" }], apps, { x: list }), { bytes: 15, unknown: 0 });
  assert.deepEqual(m.protectedSize([vm("a"), { kind: "app", id: "x" }], apps, {}), { bytes: 0, unknown: 2 });
  assert.equal(m.appSummary({ ...apps[0], capture_mode: "crash" }, list), "Keep running, 1 of 2 folders");
  const form = { ...m.policyForm(null), vm_ids: ["a"], app_ids: ["x", "y"] };
  assert.deepEqual(m.workloadsSummary(form, [apps[0], { app_id: "y", folders: {} }], { x: list, y: [] }), ["1 VM, 2 apps", "1 app has no folders"]);
}
assert.deepEqual(m.retentionWords({ keep_latest: 7, keep_days: 0 }), ["Latest 7", "Per workload"]);
assert.deepEqual(m.retentionWords({ keep_latest: 0, keep_days: 30 }), ["30 days", "Per workload"]);
assert.deepEqual(m.retentionWords({ keep_latest: 7, keep_days: 30 }), ["Latest 7 and 30 days", "Per workload"]);

// Next runs follow the policy's time zone and Core's rules, whatever the browser's zone.
{
  const at = iso => Date.parse(iso);
  const runs = (rule, zone, from) => m.nextRuns(rule, zone, 3, at(from));
  const daily = { frequency: "daily", hour: 2, minute: 0 };
  assert.deepEqual(runs(daily, "Australia/Sydney", "2026-12-27T14:00:00Z").map(r => r.label), ["Mon 28 Dec, 02:00", "Tue 29 Dec, 02:00", "Wed 30 Dec, 02:00"]);
  assert.equal(runs(daily, "UTC", "2026-12-27T02:00:00Z")[0].at, at("2026-12-27T02:00:00Z"), "a run due now counts");
  assert.deepEqual(runs({ frequency: "hourly", hour: 0, minute: 30, every_hours: 12 }, "UTC", "2026-12-27T01:00:00Z").map(r => r.label),
    ["Sun 27 Dec, 12:30", "Mon 28 Dec, 00:30", "Mon 28 Dec, 12:30"]);
  assert.deepEqual(runs({ frequency: "weekly", hour: 9, minute: 5, weekdays: [1, 5] }, "UTC", "2026-12-27T01:00:00Z").map(r => r.label),
    ["Mon 28 Dec, 09:05", "Fri 1 Jan, 09:05", "Mon 4 Jan, 09:05"]);
  assert.deepEqual(runs({ frequency: "monthly", hour: 0, minute: 0, month_day: 28 }, "UTC", "2026-12-28T00:00:01Z").map(r => r.label),
    ["Thu 28 Jan, 00:00", "Sun 28 Feb, 00:00", "Sun 28 Mar, 00:00"]);
  // 02:30 does not exist in New York on 14 March 2027, and happens twice on 7 November.
  const half = { frequency: "daily", hour: 2, minute: 30 };
  assert.deepEqual(runs(half, "America/New_York", "2027-03-13T12:00:00Z").map(r => r.label), ["Mon 15 Mar, 02:30", "Tue 16 Mar, 02:30", "Wed 17 Mar, 02:30"]);
  const repeated = runs({ frequency: "daily", hour: 1, minute: 30 }, "America/New_York", "2027-11-07T04:00:00Z");
  assert.deepEqual(repeated.slice(0, 2).map(r => r.at), [at("2027-11-07T05:30:00Z"), at("2027-11-08T06:30:00Z")], "a repeated time runs once, the first time");
}

// The schedule step shows only the fields its repeat uses.
{
  const fields = frequency => uiNodes(m.ScheduleStep({ form: { ...m.policyForm(null), frequency }, disabled: false, onChange() {}, runs: [] }))
    .map(n => n.props.label).filter(l => typeof l === "string");
  const text = frequency => uiNodes(m.ScheduleStep({ form: { ...m.policyForm(null), frequency }, disabled: false, onChange() {}, runs: [] })).some(n => n.props.children === "Mon");
  assert.deepEqual(fields("daily"), ["Start time", "Time zone"]);
  assert.deepEqual(fields("weekly"), ["Start time", "Time zone"]);
  assert.deepEqual(fields("hourly"), ["Interval", "Minute (0–59)", "Time zone"]);
  assert.deepEqual(fields("monthly"), ["Day of month (1–28)", "Start time", "Time zone"]);
  assert.deepEqual([text("daily"), text("weekly")], [false, true]);
  let change;
  const time = uiNodes(m.ScheduleStep({ form: m.policyForm(null), disabled: false, onChange: c => { change = c; }, runs: [] })).find(n => n.props.type === "time");
  assert.equal(time.props.value, "02:00");
  time.props.onChange({ currentTarget: { value: "23:05" } });
  assert.deepEqual(change, { hour: 23, minute: 5 });
  time.props.onChange({ currentTarget: { value: "" } });
  assert.deepEqual(change, { hour: "", minute: "" });
}

// The editor itself: a save whose reply was lost is offered again after the page was left.
{
  const calls = [];
  let fail = true;
  const props = {
    opened: true, cluster: { id: "held", name: "Held", master_host_id: "h" }, busy: false, unavailable: false, policies: [], editing: null,
    data: { hosts: [], clusters: [], operations: [], vms: [{ id: "a", name: "A", cluster_id: "held" }] },
    repos: [{ id: "vault", kind: "nfs", name: "Vault", source: {} }],
    async api(path, method, body) { calls.push({ path, method, body }); if (fail) throw new Error("Timeout"); return {}; },
    onClose() {}, onNotify() {}, async onSaved() {},
  };
  const primary = ui => ui.nodes().filter(n => n.props.label === undefined && (n.key === "next" || n.key === "save"))[0].props;
  const submit = ui => ui.nodes().find(n => n.type === "form").props.onSubmit({ preventDefault() {} });
  const press = ui => { primary(ui).onClick(); ui.flush(); };
  const ui = mountUI(m.BackupPolicyModal, props);
  const name = () => ui.nodes().find(n => n.props["aria-label"] === "Policy name").props;
  assert.deepEqual([primary(ui).children, primary(ui).disabled, name().error], ["Next: Schedule", true, undefined]);
  ui.nodes().find(n => n.props.onAdd).props.onAdd(["vm:a"]);
  ui.flush();
  press(ui);
  assert.equal(name().error, "Enter a policy name", "the name is asked for once the first step is left");
  press(ui);
  press(ui);
  await submit(ui);
  assert.equal(calls.length, 0, "an unfinished policy is never sent");
  ui.nodes().find(n => n.props.repos).props.onChange({ repository_id: "vault" });
  ui.flush();
  name().onChange({ currentTarget: { value: " Nightly " } });
  ui.flush();
  assert.deepEqual([primary(ui).children, primary(ui).disabled, primary(ui).color], ["Create policy", false, "teal"]);
  await submit(ui);
  ui.flush();
  assert.equal(primary(ui).children, "Retry save");
  ui.unmount();

  const again = mountUI(m.BackupPolicyModal, props);
  assert.deepEqual([primary(again).children, primary(again).disabled], ["Retry save", false]);
  assert.equal(again.nodes().find(n => n.props["aria-label"] === "Policy name").props.value, "Nightly");
  fail = false;
  await submit(again);
  assert.deepEqual(calls[0], calls[1], "the retry repeats the same request");
  assert.equal(calls[0].body.name, "Nightly");
  assert.deepEqual(calls[0].body.retention, { keep_latest: 7 });
  again.unmount();
}

// Applications whose folder lists or report come and go while the editor is open.
{
  const calls = [], reads = {};
  const app = id => ({ application: { id, settings: { name: id } }, hosts: [], copies: [] });
  const report = { orchestration: true, applications: [app("a"), app("b")] };
  const folder = [{ variable: "data", storage: "host", size: 1 }];
  const policy = { id: "p", revision: 1, schedule_id: "s", name: "P", enabled: true, paused: false, repository_id: "r", capture_mode: "auto",
    time_zone: "UTC", rule: { frequency: "daily", hour: 1, minute: 0 }, vm_ids: ["v"], apps: [], retention: { keep_latest: 7 } };
  const mount = (cluster, editing) => {
    const props = {
      opened: true, cluster: { id: cluster, name: "C" }, busy: false, unavailable: false, policies: [], editing, appReport: report,
      data: { hosts: [], clusters: [], operations: [], vms: ["v", "w"].map(id => ({ id, name: id, cluster_id: cluster })) },
      repos: [{ id: "r", kind: "nfs", name: "R", source: {} }],
      api: (path, method, body) => path.endsWith("/backup-folders")
        ? new Promise(resolve => { reads[path.split("/")[3]] = resolve; })
        : (calls.push(body), Promise.resolve({})),
      onClose() {}, onNotify() {}, async onSaved() {},
    };
    const ui = mountUI(m.BackupPolicyModal, props);
    const act = fn => { fn(); ui.flush(); };
    return {
      ui, props, act,
      list: () => ui.nodes().find(n => n.props.onAdd).props,
      primary: () => ui.nodes().find(n => n.key === "save" || n.key === "next").props,
      reason: () => ui.nodes().find(n => n.props.className === "bp-why").props.children,
      rename: value => act(() => ui.nodes().find(n => n.props["aria-label"] === "Policy name").props.onChange({ currentTarget: { value } })),
      step: i => act(() => ui.nodes().filter(n => n.props.className === "bp-step")[i].props.onClick()),
      submit: () => ui.nodes().find(n => n.type === "form").props.onSubmit({ preventDefault() {} }),
    };
  };

  // One capture for every application, chosen while a folder list is still loading, keeps that application's folders.
  const bulk = mount("bulk", null);
  bulk.act(() => bulk.list().onAdd(["app:a", "app:b"]));
  reads.a(folder);
  await bulk.ui.settle();
  bulk.act(() => bulk.list().onApps(["a", "b"], { capture_mode: "stopped" }));
  reads.b(folder);
  await bulk.ui.settle();
  bulk.rename("All");
  bulk.step(3);
  bulk.act(() => bulk.ui.nodes().find(n => n.props.repos).props.onChange({ repository_id: "r" }));
  for (const i of [0, 1, 2, 3]) bulk.step(i);
  await bulk.submit();
  assert.deepEqual(calls.at(-1).apps, ["a", "b"].map(app_id => ({ app_id, folders: { data: true }, capture_mode: "stopped" })));
  bulk.ui.unmount();

  // Losing the application report never drops an application that was just added.
  const sent = calls.length;
  const lost = mount("lost", policy);
  lost.act(() => lost.list().onAdd(["app:a"]));
  reads.a(folder);
  await lost.ui.settle();
  assert.equal(lost.primary().disabled, false);
  lost.props.appReport = undefined;
  lost.rename("P2");
  assert.deepEqual([lost.primary().disabled, lost.reason()], [true, "Workloads: Applications can no longer be read. Close this and try again"]);
  await lost.submit();
  assert.equal(calls.length, sent);
  // A stale report may list nothing; the application is not gone.
  lost.props.appReport = { orchestration: true, stale: true, applications: [] };
  lost.rename("P3");
  assert.deepEqual([lost.primary().disabled, lost.reason()], [true, "Wait for the cluster master to report applications"]);
  lost.ui.unmount();

  // Nor does it silently undo a change to a saved application, while an untouched one goes back as it was.
  const kept = mount("kept", { ...policy, apps: [{ app_id: "a", folders: { data: true }, capture_mode: "crash" }] });
  kept.props.appReport = undefined;
  kept.rename("K");
  assert.equal(kept.primary().disabled, false);
  kept.props.appReport = report;
  kept.rename("K2");
  kept.act(() => kept.list().onRemove(["app:a"]));
  kept.props.appReport = undefined;
  kept.rename("K3");
  assert.deepEqual([kept.primary().disabled, kept.reason()], [true, "Workloads: Applications can no longer be read. Close this and try again"]);
  kept.ui.unmount();

  // Undoing the last change closes the list of changes, so Escape closes the editor again.
  const undo = mount("undo", policy);
  const changes = () => undo.ui.nodes().find(n => n.props.trapFocus)?.props.opened;
  undo.act(() => undo.list().onAdd(["vm:w"]));
  undo.act(() => undo.ui.nodes().find(n => n.type === "button" && n.props.className === "bp-link").props.onClick());
  assert.equal(changes(), true);
  undo.act(() => undo.ui.nodes().find(n => String(n.props["aria-label"]).startsWith("Undo")).props.onClick({ currentTarget: { closest: () => null } }));
  assert.deepEqual([changes(), undo.ui.nodes().find(n => "closeOnEscape" in n.props).props.closeOnEscape], [undefined, true]);
  undo.act(() => undo.list().onAdd(["vm:w"]));
  assert.equal(changes(), false);
  undo.ui.unmount();
}

// A zone this browser does not know shows no next runs instead of breaking the editor.
assert.deepEqual(m.nextRuns({ frequency: "daily", hour: 1, minute: 0 }, "Mars/Olympus", 3), []);
console.log("backup-policy-modal ok");
