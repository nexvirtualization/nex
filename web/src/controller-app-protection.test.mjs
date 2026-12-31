// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { bundleTestModule, fullAccess } from "./test-helpers.mjs";
import { mountUI, uiNodes } from "./ui-state-test-helpers.mjs";

globalThis.document = { documentElement: {} };

const { AppBackupsPanel, AppFilesPanel } = await import(bundleTestModule(
  new URL("./controller-ui/pages/apps/AppInspectorDrawer.tsx", import.meta.url), "controller-app-protection", true,
));
const { fileRouteChangeEvent } = await import(bundleTestModule(
  new URL("./app-files-model.ts", import.meta.url), "controller-app-file-route",
));
const byText = (ui, text) => ui.nodes().find(node =>
  node.props.children === text || (Array.isArray(node.props.children) && node.props.children.includes(text)),
);
const confirm = ui => ui.nodes().find(node => node.props.confirmLabel === "Restore & overwrite");

const application = { id: "app", revision: 1, settings: { name: "Example app", copies: 1 } };
const point = {
  id: "point", source_kind: "app", source_app_id: "app", repository_id: "job-repo",
  captured_at: "2026-11-20T00:00:00Z", consistency: "stopped",
};
const directories = [
  { variable: "database", storage: "host" },
  { variable: "assets", storage: "share" },
  { variable: "new", storage: "host" },
];
const props = {
  app: { application }, cluster: { id: "cluster", master_host_id: "master" },
  access: fullAccess, place: {}, hostName: id => id,
  onNotify() {}, onSoon() {},
};
const submitted = [];
const previews = [
  new Error("Core unreachable"),
  { application, refusal: "A folder is being written" },
  { application: { id: "different" } },
  { application, restore: [
    { variable: "database", action: "overwrite", storage: "host" },
    { variable: "assets", action: "keep", storage: "share", reason: "not-selected" },
  ] },
];
let previewRequests = 0;
props.api = async (path, method, body) => {
  if (path.endsWith("/backup-repositories")) return [{ id: "other", name: "Other" }, { id: "job-repo", name: "Job repository" }];
  if (path.endsWith("/backup-policies")) return [
    { name: "Unrelated", repository_id: "other", apps: [{ app_id: "different" }] },
    { name: "Nightly", repository_id: "job-repo", apps: [{ app_id: "app", folders: { database: false, assets: true } }] },
  ];
  if (path.endsWith("/backup-folders")) return directories;
  if (path.includes("/backup-catalog?")) return { items: [point], generation: "first", total: 1 };
  if (path.includes("/backup-runs")) return { items: [], generation: "first", total: 0 };
  if (path.endsWith("/backup-point")) {
    assert.equal(method, "POST");
    assert.deepEqual(body, { application_id: "app", repository_id: "job-repo", recovery_point_id: "point" });
    previewRequests++;
    const answer = previews.shift();
    if (answer instanceof Error) throw answer;
    return answer;
  }
  submitted.push(body);
  if (path.endsWith("/app-restore-replace") && submitted.length === 1) throw new Error("Response lost");
  return { operation: { id: "accepted" } };
};
const apps = mountUI(AppBackupsPanel, props);
await apps.settle();
byText(apps, "Restore…").props.onClick();
apps.flush();
assert.equal(confirm(apps).props.disabled, true);
await apps.settle();
assert.ok(byText(apps, "Core unreachable") || byText(apps, "Retry preview"));
await confirm(apps).props.onConfirm();
assert.equal(submitted.length, 0, "preview failure blocks the overwrite");
byText(apps, "Retry preview").props.onClick();
await apps.settle();
assert.ok(byText(apps, "A folder is being written"));
assert.equal(confirm(apps).props.disabled, true, "Core refusal blocks the overwrite");
confirm(apps).props.onClose();
apps.flush();
byText(apps, "Restore…").props.onClick();
await apps.settle();
assert.equal(confirm(apps).props.disabled, true, "another application's plan blocks the overwrite");
byText(apps, "Retry preview").props.onClick();
await apps.settle();
assert.equal(previewRequests, 4);
assert.equal(confirm(apps).props.disabled, false);
assert.ok(byText(apps, "Replaced with the backup"));
assert.ok(byText(apps, "Left as it is: it was not ticked in this backup"));
const confirmation = mountUI(confirm(apps).type, confirm(apps).props);
const typeName = value => {
  confirmation.nodes().find(node => node.props["aria-label"] === "Type Example app to confirm")
    .props.onChange({ currentTarget: { value } });
  confirmation.flush();
};
const submit = () => confirmation.nodes().find(node => node.type === "form")
  .props.onSubmit({ preventDefault() {} });
typeName("example app");
await submit();
assert.equal(submitted.length, 0, "confirmation requires the exact application name");
typeName("Example app");
await submit();
apps.flush();
assert.equal(confirm(apps).props.error, "Response lost");
await confirm(apps).props.onConfirm();
apps.flush();
assert.equal(confirm(apps), undefined);
assert.deepEqual(submitted[0], submitted[1], "an ambiguous overwrite is retried with the same request identity");
confirmation.unmount();

byText(apps, "Back up now").props.onClick();
await apps.settle();
const repo = apps.nodes().find(node => node.props.label === "Backup repository");
assert.equal(repo.props.value, "job-repo");
const checkbox = variable => apps.nodes().find(node => node.key === variable && "checked" in node.props);
assert.equal(checkbox("database").props.checked, false);
assert.equal(checkbox("assets").props.checked, true);
assert.equal(checkbox("new").props.checked, true, "an undecided local folder keeps its default");
repo.props.onChange("other");
checkbox("database").props.onChange({ currentTarget: { checked: true } });
apps.flush();
byText(apps, "Start backup").props.onClick();
await apps.settle();
const { request_id, ...backup } = submitted.at(-1);
assert.ok(request_id);
assert.deepEqual(backup, { repository_id: "other", consistency: "crash", folders: { database: true, assets: true, new: true } });
apps.unmount();

const readOnly = mountUI(AppBackupsPanel, {
  ...props,
  access: { full_access: false, access: [{ scope: { global: true }, permissions: ["app.read", "backup.configure"] }] },
});
await readOnly.settle();
assert.equal(byText(readOnly, "Restore…").props.disabled, true, "catalogue access alone cannot overwrite");
readOnly.unmount();

// A background refresh re-reads the panel after every finished task.
{
  const React = await import("react");
  const run = { operation_id: "run", app_id: "app", kind: "backup-now", repository_id: "job-repo", status: "succeeded", updated_at: "2026-11-20T00:00:00Z" };
  const failures = {};
  const signals = [];
  let hold = false;
  const api = async (path, _method, _body, _progress, _register, signal) => {
    signals.push(signal);
    if (hold) await new Promise((_resolve, reject) => signal?.addEventListener("abort", () => reject(new Error("Aborted"))));
    for (const [part, failure] of Object.entries(failures)) if (path.includes(part)) throw failure;
    if (path.endsWith("/backup-repositories")) return [{ id: "job-repo", name: "Job repository" }];
    if (path.includes("/backup-catalog?")) return { items: [point], generation: "first", total: 1 };
    if (path.includes("/backup-runs")) return { items: [run], generation: "first", total: 1 };
    assert.fail(`unexpected read of ${path}`);
  };
  const mountPanel = () => {
    let refresh;
    const ui = mountUI(() => {
      const [version, setVersion] = React.useState(0);
      refresh = () => setVersion(v => v + 1);
      return AppBackupsPanel({ ...props, api, refreshVersion: version });
    });
    return { ui, async settle() { await ui.settle(); await ui.settle(); }, refresh() { refresh(); ui.flush(); } };
  };
  const says = (ui, text) => ui.nodes().some(node => [node.props.children].flat().join("").includes(text));
  const spinning = ui => byText(ui, "Refresh").props.loading;
  const failAll = error => { for (const part of ["/backup-repositories", "/backup-catalog", "/backup-runs"]) failures[part] = error; };

  const panel = mountPanel();
  assert.equal(spinning(panel.ui), true, "the first read shows it is loading");
  await panel.settle();
  assert.equal(spinning(panel.ui), false);

  failAll(new Error("Core did not answer"));
  panel.refresh();
  assert.equal(spinning(panel.ui), false, "a background refresh does not flash a loading state over the rows");
  await panel.settle();
  assert.ok(byText(panel.ui, "Restore…"), "a failed refresh keeps the recovery points");
  assert.ok(says(panel.ui, "Recent backup runs (1)"), "a failed refresh keeps the runs");
  assert.ok(byText(panel.ui, "Job repository"), "a failed refresh keeps the repository names");
  assert.ok(says(panel.ui, "Core did not answer"), "a failed refresh says so");

  for (const part in failures) delete failures[part];
  panel.refresh();
  await panel.settle();
  assert.ok(!says(panel.ui, "Core did not answer"), "the next good read clears the error");

  // One refused read is not an error, and the others still show.
  failures["/backup-runs"] = Object.assign(new Error("Permission required"), { status: 403 });
  panel.refresh();
  await panel.settle();
  assert.ok(!says(panel.ui, "Permission required"));
  assert.ok(byText(panel.ui, "Restore…"));
  delete failures["/backup-runs"];

  // A newer refresh stops the reads before it.
  hold = true;
  signals.length = 0;
  panel.refresh();
  const superseded = signals.splice(0);
  assert.equal(superseded.length, 3);
  panel.refresh();
  assert.ok(superseded.every(signal => signal?.aborted), "superseded reads are aborted");
  await panel.settle();
  assert.ok(!says(panel.ui, "Aborted"), "an aborted read is not an error");
  panel.ui.unmount();
  assert.ok(signals.every(signal => signal.aborted), "closing the tab aborts its reads");
  hold = false;

  // Nothing was ever read, so the panel must not claim there are no backups.
  failAll(new Error("Core did not answer"));
  const unread = mountPanel();
  await unread.settle();
  assert.ok(says(unread.ui, "Core did not answer"));
  assert.ok(!says(unread.ui, "recorded for this application yet"), "a failed first read is not an empty list");
  unread.ui.unmount();
}

globalThis.window = new EventTarget();
let discard = false;
let prompts = 0;
window.confirm = () => { prompts++; return discard; };
const files = mountUI(AppFilesPanel, {
  api: async (_path, _method, body) => {
    switch (body.operation) {
      case "volumes": return { volumes: ["database"] };
      case "list": return { entries: [{ name: "settings.txt", type: "file" }] };
      case "read": return { content: btoa("original"), identity: "file-version" };
      default: throw new Error("Unexpected file request");
    }
  },
  clusterID: "cluster",
  app: { application },
  canRead: true,
  canWrite: true,
});
await files.settle();
byText(files, "settings.txt").props.onClick();
await files.settle();
const editor = () => files.nodes().find(node => node.props.minRows === 16);
editor().props.onChange({ currentTarget: { value: "draft" } });
files.flush();
const editorModal = () => files.nodes().find(node => node.props.size === "xl" && node.props.opened);
editorModal().props.onClose();
files.flush();
byText(files, "Close").props.onClick();
files.flush();
assert.equal(editor().props.value, "draft", "refusing discard keeps the draft on both dismissal paths");
assert.equal(prompts, 2);
const fire = type => window.dispatchEvent(new Event(type, { cancelable: true }));
assert.equal(fire("beforeunload"), false);
assert.equal(fire(fileRouteChangeEvent), false, "the dirty draft vetoes a route or app tab change");
discard = true;
assert.equal(fire(fileRouteChangeEvent), true);
files.flush();
assert.equal(editor(), undefined, "confirming discard clears the draft");
assert.equal(fire("beforeunload"), true);
files.unmount();

const transferRequests = [];
const transferFiles = mountUI(AppFilesPanel, {
  api: async (_path, _method, body) => {
    if (body.operation === "volumes") return { volumes: ["database"] };
    if (body.operation === "list") return { entries: body.path === "destination"
      ? [{ name: "settings.txt", type: "file", identity: "destination-revision" }]
      : [{ name: "settings.txt", type: "file", identity: "source-revision" },
        { name: "destination", type: "directory", identity: "destination-directory" }] };
    transferRequests.push(body);
    return {};
  },
  clusterID: "cluster",
  app: { application },
  canRead: true,
  canWrite: true,
});
await transferFiles.settle();
transferFiles.nodes().find(node => node.props["aria-label"] === "Select settings.txt")
  .props.onChange({ currentTarget: { checked: true } });
transferFiles.flush();
byText(transferFiles, "Copy").props.onClick();
transferFiles.flush();
byText(transferFiles, "destination").props.onClick();
await transferFiles.settle();
byText(transferFiles, "Paste").props.onClick();
await transferFiles.settle();
const replacement = transferFiles.nodes().find(node => node.props.confirmLabel === "Replace file");
assert.equal(replacement.props.targetName, "destination/settings.txt");
assert.equal(transferRequests.length, 0, "pasting only reads the destination until overwrite is confirmed");
replacement.props.onConfirm();
await transferFiles.settle();
assert.deepEqual(transferRequests, [{
  operation: "copy", volume: "database", path: "settings.txt", destination: "destination/settings.txt",
  expected_revision: 1, identity: "source-revision", overwrite: true, destination_identity: "destination-revision",
}]);
transferFiles.unmount();

const { AppUpdateModal } = await import(bundleTestModule(
  new URL("./controller-ui/pages/apps/AppInstallModal.tsx", import.meta.url), "controller-app-update", true,
));
const pendingUpdate = id => ({
  application: { id, revision: 1, source: { kind: "compose" }, settings: { name: id, copies: 1 } },
  update_images: true, update_digest: "example-digest",
});
const patchPaths = [];
let descriptions = 0;
const updateProps = {
  opened: true, clusterID: "cluster", app: pendingUpdate("first"), canIgnore: true,
  ctx: {
    access: fullAccess, unavailable: false, data: { clusters: [] },
    apps: { reports: { cluster: { stale: false } }, soon() {} },
    api: async (path, method) => {
      if (path.endsWith("/describe")) {
        descriptions++;
        return { fields: [] };
      }
      assert.equal(method, "PATCH");
      patchPaths.push(path);
      return {};
    },
  },
  onClose() { updateProps.app = pendingUpdate(patchPaths.length === 1 ? "second" : "third"); },
  onNotify() {},
};
const update = mountUI(AppUpdateModal, updateProps);
await update.settle();
assert.equal(byText(update, "Apply update").props.disabled, false);
byText(update, "Apply update").props.onClick();
await update.settle();
assert.equal(byText(update, "Ignore this image").props.disabled, false);
byText(update, "Ignore this image").props.onClick();
await update.settle();
assert.equal(byText(update, "Cancel").props.disabled, false, "a successful update or ignore releases the modal");
assert.deepEqual(patchPaths, ["clusters/cluster/apps/first", "clusters/cluster/apps/second"]);
update.unmount();

const loaded = descriptions;
for (const restricted of [{ unavailable: true }, { access: { full_access: false, access: [] } }]) {
  const blocked = mountUI(AppUpdateModal, { ...updateProps, ctx: { ...updateProps.ctx, ...restricted } });
  await blocked.settle();
  assert.equal(byText(blocked, "Apply update").props.disabled, true);
  assert.equal(byText(blocked, "Ignore this image").props.disabled, true);
  blocked.unmount();
}
assert.equal(descriptions, loaded, "stale or unmanaged updates do not describe or modify the application");

const { buildInitialSettings, cleanAppSettings, friendlyFieldLabel, keptPublishChoice, selectPrimaryNetwork } = await import(bundleTestModule(
  new URL("./controller-ui/pages/apps/AppInstallModal.tsx", import.meta.url), "controller-app-install-defaults", true,
));
{
  const settings = buildInitialSettings({
    fields: [
      { variable: "PUID", kind: "text", label: "PUID" },
      { variable: "PGID", kind: "text", label: "PGID" },
      { variable: "USER_UID", kind: "text", label: "USER_UID" },
      { variable: "USER_GID", kind: "text", label: "USER_GID" },
      { variable: "UID", kind: "text", label: "UID", default: "1001" },
    ],
    storage_targets: [],
    hosts: [],
  }, "Media");
  assert.equal(settings.answers.PUID, "0", "blank PUID defaults to 0");
  assert.equal(settings.answers.PGID, "0", "blank PGID defaults to 0");
  assert.equal(settings.answers.USER_UID, "0", "blank USER_UID defaults to 0");
  assert.equal(settings.answers.USER_GID, "0", "blank USER_GID defaults to 0");
  assert.equal(settings.answers.UID, "1001", "explicit package UID default is preserved");
  assert.equal(friendlyFieldLabel({ variable: "USER_UID", label: "USER_UID" }), "User ID");
  assert.equal(friendlyFieldLabel({ variable: "USER_GID", label: "USER_GID" }), "Group ID");
}
{
  const saved = { name: "Media", copies: 1, publish_ports: true, advanced: { ports: [{ service: "web", published: 8080, target: 80 }] } };
  const current = cleanAppSettings(saved);
  assert.equal(current.publish_ports, true);
  assert.deepEqual(current.advanced.ports, saved.advanced.ports);
  // A mapping with one port cleared is sent, so Core refuses it out loud; an empty row is dropped.
  const partial = cleanAppSettings({ ...saved, advanced: { ports: [{ service: "web", published: 0, target: 80 }, { service: "web", published: 0, target: 0 }] } });
  assert.deepEqual(partial.advanced.ports, [{ service: "web", published: 0, target: 80 }]);
  // A new application's publishing follows the network's default until the operator sets it; once
  // set (keepPublishPorts), a network change leaves it alone.
  const swarm = new Set(["overlay-open", "overlay-internal"]);
  const internal = new Set(["overlay-internal"]);
  const fromInternal = { name: "Media", copies: 1, primary_network: "overlay-internal", publish_ports: false };
  assert.equal(selectPrimaryNetwork(fromInternal, "overlay-open", "web", swarm, internal, false).publish_ports, true);
  assert.equal("publish_ports" in selectPrimaryNetwork(fromInternal, "overlay-open", "web", swarm, internal, true), false);
  // Rebuilt settings (another compose file or cluster) keep a choice the operator made, and only that.
  assert.deepEqual(keptPublishChoice({ name: "Media", copies: 1, publish_ports: false }, true), { publish_ports: false });
  assert.deepEqual(keptPublishChoice({ name: "Media", copies: 1, publish_ports: false }, false), {});
  // Turning publishing off keeps the extra mappings, so turning it back on restores them.
  const off = cleanAppSettings({ ...saved, publish_ports: false });
  assert.equal(off.publish_ports, false);
  assert.deepEqual(off.advanced.ports, saved.advanced.ports);
}

// The standard Backups dialogs target applications directly, including an app-only policy.
{
  const { BackupNowModal, BackupPolicyModal } = await import(bundleTestModule(
    new URL("./controller-ui/pages/backups/index.ts", import.meta.url), "controller-backup-modals", true,
  ));
  const calls = [];
  const api = async (path, method, body) => {
    if (path === "clusters/cluster/apps/app/backup-folders") return directories;
    calls.push({ path, method, body });
    if (calls.length === 1) throw new Error("Timeout");
    return { operation: { id: "op" } };
  };
  const common = {
    opened: true, cluster: props.cluster, access: fullAccess, api,
    appReport: { orchestration: true, applications: [{ application }] },
    data: { hosts: [], clusters: [props.cluster], vms: [{ id: "guest", name: "Guest", cluster_id: "cluster" }] },
    repos: [{ id: "share", kind: "nfs", name: "Share" }], policies: [],
    onClose() {}, onNotify() {}, async onSubmitted() {}, async onSaved() {},
  };
  const post = ui => ui.nodes().find(n => n.type === "form").props.onSubmit({ preventDefault() {} });
  const field = (ui, label) => ui.nodes().find(n => n.props.label === label).props;
  const now = mountUI(BackupNowModal, { ...common, initialTarget: "app:app" });
  assert.equal(byText(now, "Start backup").props.disabled, true);
  await now.settle();
  assert.equal(field(now, "Workload").value, "app:app");
  assert.equal(byText(now, "Start backup").props.disabled, false);
  await post(now);
  await now.settle();
  await post(now);
  assert.deepEqual(calls[0], calls[1]);
  assert.equal(calls[1].path, "clusters/cluster/apps/app/backup");
  assert.equal(calls[1].body.consistency, "crash");
  assert.deepEqual(calls[1].body.folders, { database: true, assets: false, new: true });
  now.unmount();

  // The policy editor shows one step at a time; each step takes the form and reports changes.
  const step = (ui, name) => { ui.nodes().find(n => n.props.className === "bp-step" && uiNodes(n).some(x => x.props.className === "bp-step-name" && x.props.children.includes(name))).props.onClick(); ui.flush(); };
  const list = ui => ui.nodes().find(n => n.props.onAdd).props;
  const change = (ui, name, next) => { step(ui, name); ui.nodes().find(n => n.props.form).props.onChange(next); ui.flush(); };
  const input = (ui, name, label) => { step(ui, name); const { type, props } = ui.nodes().find(n => n.props.form); return uiNodes(type(props)).find(n => n.props.label === label).props; };
  const save = ui => ui.nodes().find(n => n.key === "save" || n.key === "next").props;
  const reason = ui => ui.nodes().find(n => n.props.className === "bp-why").props.children;
  const finish = ui => {
    ui.nodes().find(n => n.props["aria-label"] === "Policy name").props.onChange({ currentTarget: { value: "Nightly" } });
    change(ui, "Destination", { repository_id: "share" });
    for (const name of ["Workloads", "Schedule", "Retention", "Destination"]) step(ui, name);
  };

  const policy = mountUI(BackupPolicyModal, common);
  list(policy).onAdd(["app:app"]);
  policy.flush();
  assert.equal(list(policy).folders.lists.app, undefined);
  await policy.settle();
  list(policy).onApps(["app"], { folders: { ...list(policy).apps[0].folders, assets: true } });
  policy.flush();
  finish(policy);
  await post(policy);
  const create = calls.at(-1);
  assert.equal(create.path, "clusters/cluster/backup-policies");
  assert.deepEqual(create.body.vm_ids, []);
  assert.deepEqual(create.body.apps, [{
    app_id: "app", capture_mode: "crash", folders: { database: true, assets: true, new: true },
  }]);
  policy.unmount();

  // A new application waits for its folder list, and an unreadable one is named and can be read again.
  {
    let answer = null;
    const slow = mountUI(BackupPolicyModal, { ...common, api: path => path.endsWith("/backup-folders") ? new Promise((resolve, reject) => { answer = { resolve, reject }; }) : api(path) });
    list(slow).onAdd(["app:app"]);
    slow.flush();
    finish(slow);
    assert.deepEqual([save(slow).disabled, reason(slow)], [true, "Loading application folders…"]);
    answer.reject(new Error("Core unreachable"));
    await slow.settle();
    assert.equal(save(slow).children, "Fix: Workloads");
    step(slow, "Workloads");
    assert.match(reason(slow), /folders of Example app could not be read/);
    list(slow).folders.retry(["app"]);
    answer.resolve(directories);
    await slow.settle();
    assert.deepEqual([save(slow).disabled, reason(slow)], [false, ""]);
    slow.unmount();
  }

  const saved = { ...create.body, id: "nightly", revision: 4, vm_ids: null };
  saved.apps[0].retention = { keep_latest: 3 };
  saved.apps[0].capture_mode = "stopped";
  const edit = mountUI(BackupPolicyModal, { ...common, editing: saved });
  assert.equal(save(edit).disabled, false, "a saved application does not wait for its folder list");
  await edit.settle();
  list(edit).onAdd(["vm:guest"]);
  edit.flush();
  await post(edit);
  const update = calls.at(-1);
  assert.equal(update.method, "PUT");
  assert.equal(update.body.expected_revision, 4);
  assert.deepEqual(update.body.vm_ids, ["guest"]);
  assert.deepEqual(update.body.apps, saved.apps);
  edit.unmount();

  // Backups at once: 1 to 32, and 2 until the operator chooses.
  const atOnce = ui => input(ui, "Destination", "Backups at once");
  // Leaving a field must not change what was typed. Mantine clamps "033" while trimming its zero.
  const keepsTyped = props => {
    assert.equal(props.clampBehavior, "none");
    assert.equal(props.trimLeadingZeroesOnBlur, false);
  };
  const creating = mountUI(BackupPolicyModal, common);
  list(creating).onAdd(["vm:guest"]);
  creating.flush();
  finish(creating);
  assert.equal(atOnce(creating).value, 2);
  keepsTyped(atOnce(creating));
  for (const refused of [0, 33, "033", "", 2.5]) {
    change(creating, "Destination", { at_once: refused });
    assert.equal(atOnce(creating).value, refused, "the field keeps what was typed");
    assert.equal(reason(creating), "Choose 1 to 32 backups at once", `${refused || "empty"} is refused with a message`);
    assert.equal(save(creating).disabled, true);
    const sent = calls.length;
    await post(creating);
    assert.equal(calls.length, sent, `${refused || "empty"} is never sent`);
  }
  for (const accepted of [1, "05", 32]) {
    change(creating, "Destination", { at_once: accepted });
    assert.equal(reason(creating), "");
    await post(creating);
    creating.flush();
    assert.equal(calls.at(-1).method, "POST");
    assert.deepEqual(calls.at(-1).body.limits, { max_concurrent: Number(accepted) });
  }
  creating.unmount();

  for (const [limits, shown] of [[undefined, 2], [{ max_concurrent: 5 }, 5]]) {
    const editing = mountUI(BackupPolicyModal, { ...common, editing: { ...saved, limits } });
    await editing.settle();
    assert.equal(atOnce(editing).value, shown);
    await post(editing);
    assert.equal(calls.at(-1).method, "PUT");
    assert.deepEqual(calls.at(-1).body.limits, { max_concurrent: shown }, "saving other changes keeps the number");
    editing.unmount();
  }

  // Retention keeps what was typed too. Empty or 0 means that rule is not used.
  const latest = ui => input(ui, "Retention", "Keep latest backups per workload"), days = ui => input(ui, "Retention", "Keep backups for days");
  const keeping = mountUI(BackupPolicyModal, common);
  list(keeping).onAdd(["vm:guest"]);
  keeping.flush();
  finish(keeping);
  keepsTyped(latest(keeping));
  keepsTyped(days(keeping));
  for (const [typedLatest, typedDays] of [[366, 0], [-1, 5], [2.5, 0], ["-", 5], [7, 3651], [7, -1], [7, 1.5], [0, 0], ["", ""]]) {
    change(keeping, "Retention", { keep_latest: typedLatest, keep_days: typedDays });
    assert.deepEqual([latest(keeping).value, days(keeping).value], [typedLatest, typedDays], "the fields keep what was typed");
    assert.match(reason(keeping), /^(Keep 1–365 latest backups, 1–3650 days, or both|Set how many or how long)$/, `${typedLatest} latest and ${typedDays} days are refused`);
    const sent = calls.length;
    await post(keeping);
    assert.equal(calls.length, sent);
  }
  for (const [typedLatest, typedDays, sent] of [
    [365, "", { keep_latest: 365 }], [1, 0, { keep_latest: 1 }],
    ["", 3650, { keep_latest: 0, keep_days: 3650 }], [0, 1, { keep_latest: 0, keep_days: 1 }],
  ]) {
    change(keeping, "Retention", { keep_latest: typedLatest, keep_days: typedDays });
    assert.equal(reason(keeping), "");
    await post(keeping);
    keeping.flush();
    assert.deepEqual(calls.at(-1).body.retention, sent);
  }
  keeping.unmount();
  const dropDays = mountUI(BackupPolicyModal, { ...common, editing: { ...saved, retention: { keep_latest: 7, keep_days: 30 } } });
  await dropDays.settle();
  change(dropDays, "Retention", { keep_days: "" });
  await post(dropDays);
  assert.deepEqual(calls.at(-1).body.retention, { keep_latest: 7, keep_days: 0 }, "clearing the days of a saved policy turns them off");
  dropDays.unmount();

  // A settings-only policy must not start capturing newly mapped data on edit.
  saved.apps[0].folders = null;
  const settingsOnly = mountUI(BackupPolicyModal, { ...common, editing: saved });
  await settingsOnly.settle();
  await post(settingsOnly);
  assert.deepEqual(calls.at(-1).body.apps[0].folders, {});
  settingsOnly.unmount();

  // An application that left the cluster stays listed so it can be removed, with its settings kept until then.
  const gone = mountUI(BackupPolicyModal, { ...common, appReport: { orchestration: true, applications: [] }, editing: saved });
  await gone.settle();
  assert.deepEqual(list(gone).selected.map(w => [w.name, w.removed]), [["Application app (removed)", true]]);
  await post(gone);
  assert.equal(calls.at(-1).body.apps[0].retention.keep_latest, 3);
  gone.unmount();

  const noAppRead = mountUI(BackupPolicyModal, { ...common, appReport: undefined, editing: saved });
  await noAppRead.settle();
  assert.deepEqual(list(noAppRead).selected, []);
  assert.equal(list(noAppRead).appNote, "Existing application settings will be preserved.");
  await post(noAppRead);
  assert.deepEqual(calls.at(-1).body.apps, saved.apps);
  noAppRead.unmount();
}

// Returning to a tab can overlap the previous report or a manual catalogue download.
{
  const { useApps } = await import(bundleTestModule(new URL("./apps-model.ts", import.meta.url), "apps-refresh"));
  globalThis.window = globalThis;
  const requests = [];
  const api = (path, method = "GET") => new Promise(resolve => requests.push({ path, method, resolve }));
  let apps;
  const ui = mountUI(() => { apps = useApps(api, [props.cluster], true); });
  const newer = apps.refresh();
  requests[1].resolve({ name: "after" });
  await newer;
  requests[0].resolve({ name: "before" });
  await ui.settle();
  assert.equal(apps.reports.cluster.name, "after");

  const initial = apps.loadCatalogue("cluster");
  const download = apps.loadCatalogue("cluster", true);
  requests[3].resolve({ entries: ["new"] });
  await download;
  requests[2].resolve({ entries: ["old"] });
  await initial;
  ui.flush();
  assert.deepEqual(apps.catalogues.cluster.entries, ["new"]);
  const revisit = apps.loadCatalogue("cluster");
  assert.deepEqual(requests.slice(2).map(r => r.method), ["GET", "POST", "GET"]);
  requests[4].resolve({ entries: ["current"] });
  await revisit;
  ui.flush();
  assert.deepEqual(apps.catalogues.cluster.entries, ["current"]);
  ui.unmount();
}
