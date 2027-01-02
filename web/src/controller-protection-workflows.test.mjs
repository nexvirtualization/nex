// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import React from "react";
import { bundleExports, fullAccess } from "./test-helpers.mjs";
import { mountUI } from "./ui-state-test-helpers.mjs";

const { BackupsPage, AppRecreateModal, NetworksPage, NetworkFormModal, networkRequests, CreateZFSPoolModal, DeleteISOModal, RegisterStorageModal, VMInspectorDrawer } =
  await bundleExports(`
    export { BackupsPage } from "./controller-ui/pages/backups/BackupsPage";
    export { AppRecreateModal } from "./controller-ui/pages/backups/AppRecreateModal";
    export { NetworksPage } from "./controller-ui/pages/networks/NetworksPage";
    export { NetworkFormModal } from "./controller-ui/pages/networks/NetworkModals";
    export { networkRequests } from "./controller-ui/pages/networks/network-requests";
    export { CreateZFSPoolModal, DeleteISOModal, RegisterStorageModal } from "./controller-ui/pages/storage/StorageModals";
    export { VMInspectorDrawer } from "./controller-ui/pages/vms/VMInspectorDrawer";
  `, "controller-protection");

globalThis.window = globalThis;
const session = new Map();
globalThis.sessionStorage = {
  getItem: (key) => session.get(key) ?? null,
  setItem: (key, value) => session.set(key, value),
  removeItem: (key) => session.delete(key),
};

const cluster = { id: "cluster-a", name: "Alpha", master_host_id: "host-a" };
const host = { id: "host-a", hostname: "Host A", cluster_id: cluster.id, connection: "fresh" };
const context = {
  data: { sites: [], clusters: [cluster], hosts: [host], networks: [], storage: [], vms: [], operations: [], media: [], bonds: [] },
  access: fullAccess, session: { username: "operator" }, reload: async () => {},
};
const page = { ctx: context, clusterID: cluster.id, routeParams: new URLSearchParams(), searchQuery: "", onNotify() {} };
const event = { preventDefault() {} };
const input = (value) => ({ currentTarget: { value } });
const node = (mounted, props) => {
  const result = mounted.nodes().find(({ props: actual }) => Object.entries(props).every(([k, v]) => Object.is(actual[k], v)));
  assert.ok(result, `Missing control ${JSON.stringify(props)}`);
  return result;
};
const button = (mounted, label) => node(mounted, { children: label });
const settleTimers = async (view, ms = 0) => {
  await new Promise((resolve) => setTimeout(resolve, ms));
  await view.settle();
};
function render(Component, initial) {
  let props = initial;
  let bump;
  const view = mountUI(() => {
    [, bump] = React.useState(0);
    return Component(props);
  }, {});
  return {
    ...view,
    update(next) {
      props = { ...props, ...next };
      bump((n) => n + 1);
      view.flush();
    },
  };
}
const innerPage = (Page) => (props) => {
  const el = Page(props);
  return el.type(el.props);
};
// The Backups page's summaries, answered empty.
const backupSummary = (path) =>
  path.includes("/backup-workloads?") ? { items: [], offset: 0, total: 0, counts: { all: 0, failed: 0, unprotected: 0, never_tested: 0, paused: 0 }, cluster: { workloads: 0, points: 0 }, observed_at: "2026-01-01T00:00:00Z" }
  : path.includes("/backup-activity?") ? { from: "2026-01-01T00:00:00Z", to: "2026-01-02T00:00:00Z", now: "2026-01-01T12:00:00Z", workloads: 0, slots: [] }
  : [];

// Reload must expose a registration replay even when the accepted name is now in inventory.
{
  const request = { name: "Lab network", kind: "vlan", cluster_id: cluster.id, host_id: host.id, vlan: 20 };
  const id = "register-id";
  sessionStorage.setItem("nex-pending/operator/cluster-a", JSON.stringify({
    network: { payload: JSON.stringify(request), id },
  }));
  const calls = [];
  const ctx = {
    ...context, data: { ...context.data, networks: [{ ...request, id: "net-a" }] },
    api: async (...args) => { calls.push(args); return {}; },
  };
  const view = render(NetworkFormModal, { ctx, opened: true, mode: "create", defaultClusterID: cluster.id, onNotify() {}, onClose() {} });
  assert.equal(button(view, "Resend same request").props.disabled, false);
  button(view, "Resend same request").props.onClick();
  await view.settle();
  assert.deepEqual(calls, [["networks", "POST", { ...request, request_id: id }]]);
  assert.equal(networkRequests("operator", cluster.id).get("network"), undefined);
  view.unmount();
}

// Both parent actions preserve their original revision across unmount and an empty master report.
for (const action of ["cancel", "transport"]) {
  const original = {
    operation_id: "parent-a", revision: 7, cluster_id: cluster.id,
    status: "needs_attention", stage: action === "cancel" ? "network-admitting" : "waiting-for-transport-address",
    network: { name: "Lab network", private: { mtu: 1450, bindings: [{ host_id: host.id }] } },
    bond_id: "bond-a", bond: { bindings: [{ host_id: host.id, device: "bond0" }] },
  };
  const data = (ops) => ({ ...context.data, hosts: [{
    ...host, inventory: { managed: { bond_network_operations: ops, private_transports: [{
      address: "192.0.2.10", interface: "bond0", bond_id: "bond-a", eligible: true, max_guest_mtu: 1450,
    }] } },
  }] });
  const calls = [];
  const api = async (...args) => {
    calls.push(args);
    if (calls.length < 3) throw Object.assign(new Error("Request not confirmed"), { status: calls.length === 2 ? 401 : 500 });
    return {};
  };
  let view = render(innerPage(NetworksPage), { ...page, ctx: { ...context, data: data([original]), api } });
  button(view, action === "cancel" ? "Cancel…" : "Resume").props.onClick();
  view.flush();
  if (action === "cancel") {
    await node(view, { targetName: "Lab network", confirmLabel: "Cancel network creation" }).props.onConfirm();
  } else {
    const form = () => view.nodes().find(({ type }) => type === "form");
    await form().props.onSubmit(event);
    assert.equal(calls.length, 0);
    view.flush();
    node(view, { label: "Host A · bond0" }).props.onChange("192.0.2.10");
    view.flush();
    await form().props.onSubmit(event);
    assert.deepEqual(calls[0][2].bindings, [{
      host_id: host.id, bond_id: "bond-a", interface: "bond0", address: "192.0.2.10",
    }]);
  }
  await view.settle();
  view.unmount();
  view = render(innerPage(NetworksPage), { ...page, ctx: { ...context, data: data([]), api } });
  button(view, "Resend same request").props.onClick();
  await view.settle();
  view.unmount();
  view = render(innerPage(NetworksPage), { ...page, ctx: { ...context, data: data([]), api } });
  button(view, "Resend same request").props.onClick();
  await view.settle();
  assert.equal(calls.length, 3);
  assert.deepEqual(calls[0], calls[1]);
  assert.deepEqual(calls[0], calls[2]);
  assert.equal(calls[0][2].expected_revision, 7);
  assert.equal(networkRequests("operator", cluster.id).get("network-parent"), undefined);
  view.unmount();
}

// Networks table exposes clickable MTU editor for cluster VLANs and no network-level checksum offload toggle.
{
  const vlan = {
    id: "net-vlan-110",
    cluster_id: cluster.id,
    host_id: host.id,
    name: "Workloads",
    kind: "vlan",
    uplink: "eno1",
    vlan: 110,
    source: "eno1v110",
    mtu: 1500,
    generation: 3,
    status: "succeeded",
  };
  const calls = [];
  const api = async (...args) => {
    calls.push(args);
    return {};
  };
  const view = render(innerPage(NetworksPage), {
    ...page,
    ctx: { ...context, data: { ...context.data, networks: [vlan] }, api },
  });
  const mtuButton = node(view, { "aria-label": "Edit MTU for Workloads (currently 1500)" });
  assert.equal(
    view.nodes().find(({ props: p }) => typeof p?.["aria-label"] === "string" && p["aria-label"].includes("checksum offload")),
    undefined,
    "cluster VLAN table must not expose a network-level checksum offload switch",
  );
  mtuButton.props.onClick();
  view.flush();
  node(view, { label: "Interface MTU (bytes)" }).props.onChange(9000);
  view.flush();
  const form = view.nodes().find(({ type }) => type === "form");
  await form.props.onSubmit(event);
  await view.settle();
  assert.equal(calls.length, 1);
  assert.equal(calls[0][0], "networks/net-vlan-110");
  assert.equal(calls[0][1], "PATCH");
  assert.equal(calls[0][2].cluster_id, cluster.id);
  assert.equal(calls[0][2].expected_generation, 3);
  assert.equal(calls[0][2].mtu, 9000);
  assert.equal(typeof calls[0][2].request_id, "string");

  // Out-of-range MTU does not submit; retrying after a failed PATCH reuses the exact same request_id.
  mtuButton.props.onClick();
  view.flush();
  node(view, { label: "Interface MTU (bytes)" }).props.onChange(500);
  view.flush();
  await view.nodes().find(({ type }) => type === "form").props.onSubmit(event);
  assert.equal(calls.length, 1);
  view.unmount();

  let failOnce = true;
  const retryCalls = [];
  const retryView = render(innerPage(NetworksPage), {
    ...page,
    ctx: {
      ...context,
      data: { ...context.data, networks: [vlan] },
      api: async (...args) => {
        retryCalls.push(args);
        if (failOnce) {
          failOnce = false;
          throw new Error("Temporary network timeout");
        }
        return {};
      },
    },
  });
  const retryMtuBtn = node(retryView, { "aria-label": "Edit MTU for Workloads (currently 1500)" });
  retryMtuBtn.props.onClick();
  retryView.flush();
  node(retryView, { label: "Interface MTU (bytes)" }).props.onChange(9000);
  retryView.flush();
  await retryView.nodes().find(({ type }) => type === "form").props.onSubmit(event);
  await retryView.settle();
  await retryView.nodes().find(({ type }) => type === "form").props.onSubmit(event);
  await retryView.settle();
  assert.equal(retryCalls.length, 2);
  assert.equal(retryCalls[0][2].request_id, retryCalls[1][2].request_id);
  retryView.unmount();
}

// VM Inspector Hardware tab exposes per-VirtIO-adapter Checksum offload toward VM, gated on stopped fresh observations and cleared on non-VirtIO model changes.
{
  const vmHost = {
    ...host,
    inventory: { cpu_count: 4, memory_bytes: 8 * 1024 ** 3, managed: { membership: { master_host_id: host.id } } },
  };
  const net = {
    id: "net-vlan-110",
    cluster_id: cluster.id,
    host_id: host.id,
    name: "Workloads",
    kind: "vlan",
    uplink: "eno1",
    vlan: 110,
    source: "eno1v110",
    status: "succeeded",
  };
  const repo = { id: "repo-1", cluster_id: cluster.id, host_id: host.id, name: "Local", kind: "dir", status: "succeeded" };
  const makeVM = (overrides = {}) => ({
    id: "vm-fw-1",
    cluster_id: cluster.id,
    host_id: host.id,
    name: "opnsense",
    status: "succeeded",
    state: "shut off",
    freshness: "fresh",
    protected: false,
    spec: {
      revision: 1,
      description: "",
      guest_os: "other",
      cpu: { count: 2, model: "host-model" },
      memory: { mode: "dedicated", size_mib: 2048 },
      disks: [{ storage_id: repo.id, name: "disk0", size_gib: 20, bus: "virtio", thin: true, boot_order: 1 }],
      nics: [
        { id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", network_id: net.id, model: "virtio", mac: "52:54:00:aa:00:01", mtu: 0 },
        { id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", network_id: net.id, model: "virtio", mac: "52:54:00:aa:00:02", mtu: 0, disable_rx_checksum_offload: true },
      ],
      boot: { firmware: "bios", machine: "q35", media_boot_order: 0 },
      media_id: "",
      autostart: false,
    },
    ...overrides,
  });
  const drawerProps = (vm, hosts = [vmHost], api = async () => ({})) => ({
    vm,
    initialTab: "hardware",
    opened: true,
    onClose() {},
    ctx: {
      ...context,
      data: { ...context.data, hosts, networks: [net], storage: [repo], vms: [vm] },
      api,
    },
    onOpenConsole() {},
    onNavigate() {},
    onNotify() {},
    onRequestMigrate() {},
    onRequestCrossSite() {},
    onRequestDelete() {},
  });

  const mountHardwareEditor = (vm, hosts = [vmHost], api = async () => ({})) => {
    const drawer = render(VMInspectorDrawer, drawerProps(vm, hosts, api));
    const hwTab = drawer.nodes().find(({ type }) => typeof type === "function" && type.name === "HardwareTab");
    assert.ok(hwTab, "VMInspectorDrawer should render HardwareTab");
    const hwBody = hwTab.type(hwTab.props);
    assert.equal(typeof hwBody?.type, "function", "HardwareTab should render HardwareEditorBody");
    drawer.unmount();
    return render(hwBody.type, hwBody.props);
  };

  // On a stopped VM with fresh data, each VirtIO NIC has its own checksum setting.
  const calls = [];
  const vm = makeVM();
  const view = mountHardwareEditor(vm, [vmHost], async (...args) => {
    calls.push(args);
    return {};
  });
  const sw1 = node(view, { "aria-label": "Checksum offload toward VM for network interface 1" });
  const sw2 = node(view, { "aria-label": "Checksum offload toward VM for network interface 2" });
  assert.equal(sw1.props.checked, true);
  assert.equal(sw1.props.disabled, false);
  assert.equal(sw2.props.checked, false);
  assert.equal(sw2.props.disabled, false);

  sw1.props.onChange({ currentTarget: { checked: false } });
  sw2.props.onChange({ currentTarget: { checked: true } });
  view.flush();
  await view.nodes().find(({ type }) => type === "form").props.onSubmit(event);
  await view.settle();
  const putCalls = () => calls.filter(([, method]) => method === "PUT");
  assert.equal(putCalls().length, 1);
  assert.equal(putCalls()[0][0], "vms/vm-fw-1");
  assert.equal(putCalls()[0][2].nics[0].disable_rx_checksum_offload, true);
  assert.equal(putCalls()[0][2].nics[1].disable_rx_checksum_offload, undefined);
  assert.equal("nested" in putCalls()[0][2].cpu, false, "unrelated edits leave the CPU model in control");

  // Switching interface 1 from VirtIO to e1000 hides its checksum switch and clears disable_rx_checksum_offload.
  const modelSelects = view.nodes().filter(({ props: p }) => p?.label === "Adapter model");
  assert.equal(modelSelects.length, 2);
  modelSelects[0].props.onChange("e1000");
  view.flush();
  assert.equal(
    view.nodes().find(({ props: p }) => p?.["aria-label"] === "Checksum offload toward VM for network interface 1"),
    undefined,
  );
  await view.nodes().find(({ type }) => type === "form").props.onSubmit(event);
  await view.settle();
  assert.equal(putCalls().length, 2);
  assert.equal(putCalls()[1][2].nics[0].model, "e1000");
  assert.equal(putCalls()[1][2].nics[0].disable_rx_checksum_offload, undefined);
  view.unmount();

  // A running VM or stale data from the VM or master locks the switch.
  for (const lockedVM of [makeVM({ state: "running" }), makeVM({ freshness: "stale" })]) {
    const lockedView = mountHardwareEditor(lockedVM);
    assert.equal(node(lockedView, { "aria-label": "Checksum offload toward VM for network interface 1" }).props.disabled, true);
    lockedView.unmount();
  }
  const staleMasterView = mountHardwareEditor(makeVM(), [{ ...vmHost, connection: "stale" }]);
  assert.equal(node(staleMasterView, { "aria-label": "Checksum offload toward VM for network interface 1" }).props.disabled, true);
  staleMasterView.unmount();

  // Only a stopped VM with a saved CPU can keep that CPU across host changes.
  const withCPU = (cpu, overrides) => {
    const base = makeVM(overrides);
    return { ...base, spec: { ...base.spec, cpu: { count: 2, ...cpu } } };
  };
  const saved = { model: "Broadwell-v4", features: [{ name: "avx2", policy: "require" }] };
  const keepSwitch = (v) => v.nodes().find(({ props: p }) => p?.label === "Keep this CPU when hosts change");
  const savedKeep = async (cpu, checked, model) => {
    const sent = [];
    const keepView = mountHardwareEditor(withCPU(cpu), [vmHost], async (...args) => { sent.push(args); return {}; });
    assert.equal(keepSwitch(keepView)?.props.checked, !checked);
    assert.equal(keepSwitch(keepView).props.disabled, false);
    keepSwitch(keepView).props.onChange({ currentTarget: { checked } });
    keepView.flush();
    assert.equal(keepSwitch(keepView).props.checked, checked);
    if (model) {
      keepView.nodes().find(({ props: p }) => p?.label === "CPU model").props.onChange(model);
      keepView.flush();
    }
    await keepView.nodes().find(({ type }) => type === "form").props.onSubmit(event);
    await keepView.settle();
    keepView.unmount();
    return JSON.parse(JSON.stringify(sent.find(([, method]) => method === "PUT")[2].cpu));
  };
  assert.deepEqual(await savedKeep(saved, true), { count: 2, ...saved, keep: true });
  assert.deepEqual(await savedKeep({ ...saved, keep: true }, false), { count: 2, ...saved });
  assert.deepEqual(await savedKeep(saved, true, "qemu64"), { count: 2, model: "qemu64" }, "keeping one CPU does not carry over to the next one chosen");
  {
    const baseline = { model: "Haswell-v4", machine: "q35", features: [{ name: "aes", policy: "require" }], generation: 1, member_count: 2, observed_at: "2026-01-01T00:00:00Z" };
    const baselineHost = { ...vmHost, inventory: { ...vmHost.inventory, cpu_baseline: baseline } };
    const sent = [];
    const keepView = mountHardwareEditor(withCPU({ ...saved, keep: true }), [baselineHost], async (...args) => { sent.push(args); return {}; });
    assert.equal(keepSwitch(keepView)?.props.checked, true);
    keepView.nodes().find(({ props: p }) => p?.label === "CPU model").props.onChange("__cluster-baseline");
    keepView.flush();
    assert.equal(keepSwitch(keepView)?.props.checked, false, "switching to cluster baseline keeps the switch visible and clears keep");
    await keepView.nodes().find(({ type }) => type === "form").props.onSubmit(event);
    await keepView.settle();
    keepView.unmount();
    const putCPU = JSON.parse(JSON.stringify(sent.find(([, method]) => method === "PUT")[2].cpu));
    assert.deepEqual(putCPU, { count: 2, model: baseline.model, features: baseline.features });
    assert.equal("keep" in putCPU, false, "switching to cluster baseline omits keep in PUT");
  }
  const runningView = mountHardwareEditor(withCPU(saved, { state: "running" }));
  assert.equal(keepSwitch(runningView).props.disabled, true);
  assert.equal(node(runningView, { label: "Nested virtualization" }).props.disabled, true);
  runningView.unmount();

  // Older VM (nested omitted) with a saved CPU baseline: uses a three-state Select so operators can set
  // Off without overwriting the saved baseline, switch to On (host-passthrough), or return to model-decided.
  {
    const legacyBaseline = {
      model: "Haswell-v4",
      features: [{ name: "aes", policy: "require" }],
      vendor_id: "GenuineIntel",
      limit: [{ name: "avx2", policy: "require" }],
      keep: true,
    };
    const sent = [];
    const legacyView = mountHardwareEditor(withCPU(legacyBaseline), [vmHost], async (...args) => {
      sent.push(args);
      return {};
    });
    const nested = () => node(legacyView, { label: "Nested virtualization" }).props;
    const model = () => node(legacyView, { label: "CPU model" }).props;
    const lastPutCPU = () => JSON.parse(JSON.stringify(sent.filter(([, method]) => method === "PUT").at(-1)[2].cpu));

    assert.equal(nested().value, "model");
    assert.deepEqual(nested().data.map((d) => d.value), ["model", "off", "on"]);
    assert.equal(nested().description, "Currently decided by the CPU model.");
    assert.equal(nested().disabled, false);

    // Choosing "off" sets nested: false while preserving the saved baseline model, features, vendor_id, limit and keep.
    nested().onChange("off");
    legacyView.flush();
    assert.equal(nested().value, "off");
    assert.equal(nested().description, "Lets this VM run its own VMs. Uses the Host passthrough CPU.");
    assert.equal(model().value, "__saved-baseline");
    await legacyView.nodes().find(({ type }) => type === "form").props.onSubmit(event);
    await legacyView.settle();
    assert.deepEqual(lastPutCPU(), { count: 2, ...legacyBaseline, nested: false });

    // Choosing "on" switches to host-passthrough with nested: true; changing CPU model away moves Select to "off".
    nested().onChange("on");
    legacyView.flush();
    assert.equal(nested().value, "on");
    assert.equal(model().value, "host-passthrough");
    await legacyView.nodes().find(({ type }) => type === "form").props.onSubmit(event);
    await legacyView.settle();
    assert.deepEqual(lastPutCPU(), { count: 2, model: "host-passthrough", nested: true });

    model().onChange("host-model");
    legacyView.flush();
    assert.equal(model().value, "host-model");
    assert.equal(nested().value, "off");

    // Choosing "model" again removes nested so PUT omits it.
    nested().onChange("model");
    legacyView.flush();
    assert.equal(nested().value, "model");
    assert.equal(nested().description, "Currently decided by the CPU model.");
    await legacyView.nodes().find(({ type }) => type === "form").props.onSubmit(event);
    await legacyView.settle();
    const omittedCPU = lastPutCPU();
    assert.equal("nested" in omittedCPU, false);
    assert.equal(omittedCPU.model, "host-model");
    legacyView.unmount();
  }

  // Newer VM (saved nested: false or nested: true): renders a Switch, preserves model on off, selects
  // host-passthrough on on, clears nested when switching away from host-passthrough, and disables while running.
  {
    const sent = [];
    const offView = mountHardwareEditor(withCPU({ model: "host-model", nested: false }), [vmHost], async (...args) => {
      sent.push(args);
      return {};
    });
    assert.equal(keepSwitch(offView), undefined);
    const nested = () => node(offView, { label: "Nested virtualization" }).props;
    const model = () => node(offView, { label: "CPU model" }).props;
    assert.equal(nested().data, undefined, "saved boolean nested uses Switch, not Select");
    assert.equal(nested().description, "Lets this VM run its own VMs. Uses the Host passthrough CPU.");
    assert.equal(nested().checked, false);
    assert.equal(nested().disabled, false);

    nested().onChange({ currentTarget: { checked: true } });
    offView.flush();
    assert.equal(model().value, "host-passthrough");
    assert.equal(nested().checked, true);

    nested().onChange({ currentTarget: { checked: false } });
    offView.flush();
    assert.equal(model().value, "host-passthrough");
    assert.equal(nested().checked, false);

    nested().onChange({ currentTarget: { checked: true } });
    offView.flush();
    model().onChange("host-model");
    offView.flush();
    assert.equal(nested().checked, false);
    await offView.nodes().find(({ type }) => type === "form").props.onSubmit(event);
    await offView.settle();
    assert.deepEqual(JSON.parse(JSON.stringify(sent.find(([, method]) => method === "PUT")[2].cpu)), {
      count: 2,
      model: "host-model",
      nested: false,
    });
    offView.unmount();

    const onView = mountHardwareEditor(withCPU({ model: "host-passthrough", nested: true }));
    const onSwitch = () => node(onView, { label: "Nested virtualization" }).props;
    assert.equal(onSwitch().data, undefined);
    assert.equal(onSwitch().checked, true);
    assert.equal(onSwitch().disabled, false);
    onSwitch().onChange({ currentTarget: { checked: false } });
    onView.flush();
    assert.equal(onSwitch().checked, false);
    assert.equal(node(onView, { label: "CPU model" }).props.value, "host-passthrough");
    onView.unmount();

    const runningNewView = mountHardwareEditor(withCPU({ model: "host-passthrough", nested: true }, { state: "running" }));
    assert.equal(node(runningNewView, { label: "Nested virtualization" }).props.checked, true);
    assert.equal(node(runningNewView, { label: "Nested virtualization" }).props.disabled, true);
    runningNewView.unmount();
  }
}

// ISO names repeat across folders and repositories, so a deletion names the exact file it removes.
{
  const iso = { id: "iso-a", name: "x.iso", cluster_id: cluster.id, host_id: host.id, storage_id: "sr-a", file: "installers/linux/x.iso", status: "succeeded", size_bytes: 1 };
  const view = render(DeleteISOModal, {
    target: iso, storageName: "Archive", api: async () => ({}), reload: async () => {},
    unavailable: false, onClose() {}, onNotify() {},
  });
  assert.ok(view.nodes().some(({ props }) => Array.isArray(props.children) && props.children.includes("Archive") &&
    props.children.some((child) => child?.props?.children === "installers/linux/x.iso")), "the confirmation names the repository and file");
  view.unmount();
}

// Losing a host after review invalidates the erase confirmation even when that host had no disks selected.
{
  const peer = { ...host, id: "host-b", hostname: "Host B" };
  const disk = { by_id: "/dev/disk/by-id/example-a", size_bytes: 20_000_000, status: "ready", eligibility: "erase_required", fingerprint: "reviewed-disk-a" };
  const calls = [];
  const api = async (path, method, body) => {
    calls.push({ path, body });
    return { status: "succeeded", candidates: [{ device: { ...disk, by_id: body.host_id === host.id ? disk.by_id : "/dev/disk/by-id/example-b" } }] };
  };
  const view = render(CreateZFSPoolModal, {
    opened: true, clusters: [cluster], defaultClusterID: cluster.id, hosts: [host, peer],
    access: fullAccess, unavailable: false, api, onNotify() {}, onClose() {}, reload: async () => {},
  });
  await view.settle();
  node(view, { label: "Storage name" }).props.onChange(input("Archive"));
  view.flush();
  button(view, "Auto-select available disks").props.onClick();
  view.flush();
  view.nodes().find(({ type }) => type === "form").props.onSubmit(event);
  view.flush();
  node(view, { placeholder: disk.by_id }).props.onChange(input(disk.by_id));
  node(view, { placeholder: "Archive" }).props.onChange(input("Archive"));
  view.flush();
  assert.equal(button(view, "Erase disks and create ZFS pool").props.disabled, false);
  view.update({ hosts: [host, { ...peer, connection: "stale" }] });
  assert.equal(view.nodes().some(({ props }) => props.children === "Erase disks and create ZFS pool"), false);
  assert.equal(calls.some(({ path }) => path === "storage/zfs/provision"), false);
  await button(view, "Refresh disks").props.onClick();
  await view.settle();
  button(view, "Auto-select available disks").props.onClick();
  view.flush();
  view.nodes().find(({ type }) => type === "form").props.onSubmit(event);
  view.flush();
  assert.equal(node(view, { placeholder: disk.by_id }).props.value, "");
  assert.equal(node(view, { placeholder: "Archive" }).props.value, "");
  view.unmount();
}

// A late reply to an old preview must never authorize an edited recreate, and a lost reply replays once.
{
  const point = { id: "point-a", repository_id: "repo-a", source_app_id: "app-a", source_kind: "app", captured_at: "2026-01-01T00:00:00Z" };
  const target = { appID: point.source_app_id, name: "Files", point };
  const requests = [], previews = [];
  const api = async (path, method, body, progress, headers, signal) => {
    if (path.endsWith("/apps")) return { supported: true, stale: false, applications: [], hosts: [] };
    if (path.endsWith("/backup-point")) return new Promise((resolve) => previews.push({ body, resolve, signal }));
    requests.push({ path, body });
    if (requests.length === 1) throw new Error("Lost reply");
    return { operation: { id: "op-a" } };
  };
  const ctx = { ...context, api };
  const view = render(AppRecreateModal, {
    ctx, clusterID: cluster.id, target, repos: [], onNotify() {}, onClose() {},
  });
  const answer = { application: { id: "app-a", settings: { name: "Files" } }, restore: [] };
  await view.settle();
  await settleTimers(view, 10);
  previews[0].resolve(answer);
  await view.settle();
  node(view, { label: "Name" }).props.onChange(input("Files restored"));
  view.flush();
  assert.equal(button(view, "Review recreate").props.disabled, true);
  await settleTimers(view, 450);
  const latest = previews.at(-1);
  assert.equal(latest.body.recreate.name, "Files restored");
  node(view, { label: "Name" }).props.onChange(input("Recovered files"));
  view.flush();
  assert.equal(latest.signal.aborted, true);
  latest.resolve(answer);
  await view.settle();
  assert.equal(button(view, "Review recreate").props.disabled, true);
  await settleTimers(view, 450);
  previews.at(-1).resolve({
    ...answer, restore: [{ variable: "config", label: "Configuration", action: "overwrite", storage: "host", kept_data: true }],
  });
  await view.settle();
  const withoutOverwrite = { ...ctx, access: {
    full_access: false, access: [{ scope: { cluster_id: cluster.id }, permissions: ["restore.new", "app.read"] }],
  } };
  view.update({ ctx: withoutOverwrite });
  assert.equal(button(view, "Review recreate").props.disabled, true);
  view.update({ ctx });
  button(view, "Review recreate").props.onClick();
  view.flush();
  const confirm = () => node(view, { targetName: "Recovered files", confirmLabel: "Recreate application" });
  assert.equal(confirm().props.disabled, true);
  node(view, { label: "Replace kept data in Configuration" }).props.onChange({ currentTarget: { checked: true } });
  view.flush();
  await confirm().props.onConfirm();
  await view.settle();
  assert.equal(requests[0].path, "clusters/cluster-a/app-restore-recreate");
  assert.equal(requests[0].body.recovery_point_id, point.id);
  assert.equal(requests[0].body.confirm_replace_data, true);
  view.update({ ctx: withoutOverwrite });
  assert.equal(button(view, "Resend same request").props.disabled, true);
  view.update({ ctx });
  button(view, "Resend same request").props.onClick();
  await view.settle();
  assert.deepEqual(requests[1], requests[0]);
  view.unmount();
}

// Closing a failed Forget dialog and reopening it must replay the reviewed counts, name, and ID.
{
  let repo = { id: "repo-a", name: "Archive", cluster_id: cluster.id, kind: "nfs" };
  const requests = [];
  // Only the reads a Forget makes to count the repository's backups; the view also counts them.
  const reads = [];
  let forgetting = false;
  const api = async (path, method, body, progress, headers, signal) => {
    if (path.endsWith("/forget")) {
      requests.push(body);
      if (requests.length === 1) throw Object.assign(new Error("Timed out"), { status: 408 });
      return { operation: { id: "op-forget" } };
    }
    if (path.endsWith("/backup-repositories")) return [repo];
    if (path.includes("backup-catalog?")) {
      if (forgetting) reads.push(signal);
      return { items: [{ id: "point-a", protected: true }], total: 1, generation: "gen-a" };
    }
    if (path.endsWith("/backup-runs") || path.endsWith("/backup-catalog")) {
      return { items: [], total: 0, generation: "gen-a" };
    }
    return backupSummary(path);
  };
  const forget = async () => {
    forgetting = true;
    await button(view, "Forget").props.onClick();
    await view.settle();
    forgetting = false;
  };
  const view = render(innerPage(BackupsPage), {
    ...page, ctx: { ...context, api }, routeParams: new URLSearchParams({ tab: "repositories" }),
  });
  await view.settle();
  await forget();
  const confirmation = () => node(view, { opened: true, title: "Forget repository Archive?" });
  await confirmation().props.onConfirm();
  await view.settle();
  confirmation().props.onClose();
  view.flush();
  repo = { ...repo, name: "New archive name" };
  button(view, "Refresh").props.onClick();
  await view.settle();
  await forget();
  await confirmation().props.onConfirm();
  await view.settle();
  assert.deepEqual(requests[1], requests[0]);
  assert.deepEqual(
    [requests[1].confirmation, requests[1].recovery_points, requests[1].protected_points],
    ["Archive", 1, 1],
  );
  assert.equal(reads.length, 1);
  view.unmount();
  assert.equal(reads[0].aborted, true);
}

// A point ID reused by a second repository must never expand a destructive selection.
{
  const repos = ["Archive", "Replica"].map((name, n) => ({ id: `repo-${n}`, name, cluster_id: cluster.id, kind: "nfs" }));
  const points = repos.map((repo) => ({
    id: "point-a", repository_id: repo.id, cluster_id: cluster.id, source_vm_id: "vm-a",
    captured_at: "2026-01-01T00:00:00Z", own: true,
  }));
  const api = async (path) => {
    if (path.endsWith("/backup-repositories")) return repos;
    if (path.endsWith("/backup-catalog")) return { items: points, total: 2 };
    if (path.endsWith("/backup-runs")) return { items: [], total: 0 };
    return backupSummary(path);
  };
  const view = render(innerPage(BackupsPage), {
    ...page, ctx: { ...context, api }, routeParams: new URLSearchParams({ tab: "points" }),
  });
  await view.settle();
  node(view, { "aria-label": "Select restore point point-a in Archive" }).props.onChange({ currentTarget: { checked: true } });
  view.flush();
  assert.equal(node(view, { "aria-label": "Select restore point point-a in Replica" }).props.checked, false);
  view.unmount();
}

// Backups remounts the cluster-scoped state even when All clusters remains selected.
{
  const active = BackupsPage;
  const view = render(active, { ...page, clusterID: "*" });
  const before = view.flush().key;
  const next = { ...cluster, id: "cluster-b" };
  view.update({ ctx: { ...context, data: { ...context.data, clusters: [next] } } });
  assert.notEqual(view.flush().key, before);
  view.unmount();
}
// Initializing an inspected iSCSI LUN that already holds a Nex shared LVM volume group must omit
// the old volume_group (Core names the new VG), while importing the same LUN must send it.
{
  const iscsiCaps = ["iscsi-shared-lvm", "storage-iscsi-initialize-v1", "storage-iscsi-inspect-v1"];
  const iscsiHost = { ...host, capabilities: iscsiCaps };
  const existingVG = "nex_11111111111111111111111111111111";
  const wwid = "36000000000000000000000000000001";
  const inspectedLun = {
    lun: 0,
    wwid,
    filesystem_type: "LVM2_member",
    size_bytes: 1099511758848,
    volume_group: existingVG,
    leases_checked: true,
  };
  const submitFor = async (luns, mode) => {
    const storageCalls = [];
    const api = async (path, method, body) => {
      if (path === "storage/discover") return { status: "succeeded", iscsi_luns: luns };
      if (path === "storage") {
        storageCalls.push(body);
        return {};
      }
      return {};
    };
    const view = render(RegisterStorageModal, {
      opened: true,
      onClose() {},
      clusters: [cluster],
      defaultClusterID: cluster.id,
      hosts: [iscsiHost],
      storage: [],
      operations: [],
      access: fullAccess,
      api,
      reload: async () => {},
      unavailable: false,
      onNotify() {},
      initialKind: "iscsi",
    });
    node(view, { label: "Storage name" }).props.onChange(input("Shared iSCSI"));
    node(view, { label: "Target portal" }).props.onChange(input("192.0.2.254"));
    node(view, { label: "Target IQN" }).props.onChange(input("iqn.2026-01.example.test:lun"));
    view.flush();
    button(view, "Inspect LUNs").props.onClick();
    await view.settle();
    if (luns.length > 1 || luns[0].error) {
      node(view, { label: "Select LUN" }).props.onChange(String(luns.length - 1));
      view.flush();
    }
    if (mode === "initialize") {
      view.nodes().find((n) => n.type === "form")?.props.onSubmit(event);
      view.flush();
      const confirm = node(view, { opened: true, title: "Initialize iSCSI LUN for shared LVM?" });
      await confirm.props.onConfirm();
      await view.settle();
    } else {
      button(view, "Import existing data…").props.onClick();
      view.flush();
      const expected = `IMPORT ${luns[luns.length - 1].wwid}`;
      node(view, { "aria-label": `Type ${expected} to confirm` }).props.onChange(input(expected));
      view.flush();
      const forms = view.nodes().filter((n) => n.type === "form");
      forms[forms.length - 1].props.onSubmit(event);
      await view.settle();
    }
    view.unmount();
    assert.equal(storageCalls.length, 1);
    return storageCalls[0];
  };

  const singleInit = await submitFor([inspectedLun], "initialize");
  assert.equal("volume_group" in singleInit.source.iscsi, false, "initializing a single inspected LUN with an existing VG omits volume_group");
  assert.equal(singleInit.initialization.confirmation, `INITIALIZE ${wwid}`);

  const secondLun = { ...inspectedLun, lun: 1, wwid: "36000000000000000000000000000002" };
  const multiInit = await submitFor([inspectedLun, secondLun], "initialize");
  assert.equal("volume_group" in multiInit.source.iscsi, false, "initializing a selected LUN from a multi-LUN target omits volume_group");
  assert.equal(multiInit.initialization.confirmation, `INITIALIZE ${secondLun.wwid}`);

  // A single blank LUN arrives with an inspection note instead of a filesystem; it must still be
  // selectable so it can be initialized.
  const blankLun = { lun: 0, wwid, size_bytes: 2199023255552, error: "No filesystem signature detected: blank or unsupported media" };
  const blankInit = await submitFor([blankLun], "initialize");
  assert.equal(blankInit.initialization.confirmation, `INITIALIZE ${wwid}`, "a single blank LUN can be selected and initialized");
  assert.equal(blankInit.source.iscsi.lun, 0);

  const imported = await submitFor([inspectedLun], "import");
  assert.equal(imported.source.iscsi.volume_group, existingVG, "importing an existing Nex shared LVM LUN preserves its volume_group");
  assert.equal(imported.import.confirmation, `IMPORT ${wwid}`);
}

// If the master goes offline, show the refresh error and drop stale rows.
// The host may have deleted some snapshots since the last refresh.
{
  const vm = { id: "vm-snap-1", cluster_id: cluster.id, host_id: host.id, name: "web", status: "succeeded", state: "shut off", freshness: "fresh", protected: false,
    spec: { revision: 1, cpu: { count: 1 }, memory: { size_mib: 512 }, disks: [], nics: [], boot: { firmware: "bios" } } };
  let offline = false;
  const api = async (path) => {
    if (path === `vms/${vm.id}/snapshots`) {
      if (offline) throw new Error("cluster master is offline or not reporting");
      return [{ id: "bsn-old", vm_id: vm.id, name: "Backup old", created_at: "2026-12-13T02:00:14Z", spec_revision: 1 }];
    }
    return [];
  };
  const ctx = { ...context, data: { ...context.data, vms: [vm] }, api };
  const drawer = render(VMInspectorDrawer, { vm, initialTab: "snapshots", opened: true, onClose() {}, ctx, onOpenConsole() {}, onNavigate() {},
    onNotify() {}, onRequestMigrate() {}, onRequestCrossSite() {}, onRequestDelete() {} });
  const tab = drawer.nodes().find(({ type }) => typeof type === "function" && type.name === "SnapshotsTab");
  assert.ok(tab, "VMInspectorDrawer should render SnapshotsTab");
  drawer.unmount();
  const view = render(tab.type, tab.props);
  await view.settle();
  const shown = () => view.nodes().some((n) => [].concat(n.props?.children ?? []).join("") === "Backup old");
  assert.ok(shown(), "the master's list is shown");
  offline = true;
  view.update({ ctx: { ...ctx, sseVersion: 1 } });
  await view.settle();
  assert.equal(shown(), false, "a failed refresh must not keep the earlier list on screen");
  assert.ok(view.nodes().some((n) => [].concat(n.props?.children ?? []).join("") === "cluster master is offline or not reporting"));
  view.unmount();
}

// A VM's recovery points stay listed when a background read fails, and a failed first read claims nothing.
{
  const vm = { id: "vm-backup-1", cluster_id: cluster.id, host_id: host.id, name: "web", status: "succeeded", state: "shut off", freshness: "fresh", protected: false,
    spec: { revision: 1, cpu: { count: 1 }, memory: { size_mib: 512 }, disks: [], nics: [], boot: { firmware: "bios" } } };
  const page = (items) => ({ items, generation: "g", total: items.length });
  let offline = false;
  const api = async (path) => {
    if (path.includes("/backup-catalog?") || path.includes("/backup-runs?")) {
      if (offline) throw new Error("cluster master is offline");
      return page(path.includes("/backup-catalog?")
        ? [{ id: "point", repository_id: "repo", captured_at: "2026-12-13T02:00:14Z", consistency: "stopped" }]
        : [{ operation_id: "restore", kind: "backup-restore", status: "succeeded", new_vm_id: vm.id, updated_at: "2026-12-13T03:00:00Z", advisories: ["Check the adapter"] }]);
    }
    return path.endsWith("/ha") ? { config: {}, vms: [] } : [];
  };
  const ctx = { ...context, data: { ...context.data, vms: [vm] }, api };
  const drawer = render(VMInspectorDrawer, { vm, initialTab: "backups-ha", opened: true, onClose() {}, ctx, onOpenConsole() {}, onNavigate() {},
    onNotify() {}, onRequestMigrate() {}, onRequestCrossSite() {}, onRequestDelete() {} });
  const tab = drawer.nodes().find(({ type }) => typeof type === "function" && type.name === "BackupsAndHATab");
  assert.equal(tab?.key, vm.id, "another VM starts without this VM's rows");
  drawer.unmount();
  const says = (view, text) => view.nodes().some((n) => [].concat(n.props?.children ?? []).join("").includes(text));

  const view = render(tab.type, tab.props);
  await settleTimers(view);
  assert.ok(says(view, "Inspect"));
  assert.ok(says(view, "Restored "));
  offline = true;
  view.update({ ctx: { ...ctx, sseVersion: 1 } });
  await settleTimers(view);
  assert.ok(says(view, "cluster master is offline"), "the failure shows");
  assert.ok(says(view, "Inspect"), "a failed refresh keeps the recovery points");
  assert.ok(says(view, "Restored "), "a failed refresh keeps the restore notes");
  view.unmount();

  const unread = render(tab.type, tab.props);
  await settleTimers(unread);
  assert.ok(says(unread, "cluster master is offline"));
  assert.ok(!says(unread, "No Core recovery points"), "a failed first read is not an empty list");
  assert.ok(!says(unread, "Loading Core recovery points"), "a failed first read is not still loading");
  unread.unmount();
}

console.log("Controller protection workflows preserve exact retries, invalidate stale reviews, and reset by cluster");
