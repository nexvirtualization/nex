// SPDX-License-Identifier: AGPL-3.0-only
// The Create VM wizard: its pure draft helpers and validation, and the question flow driven through
// the component. Run with: node src/vm-create-wizard.test.mjs
import assert from "node:assert/strict";
import { bundleExports, bundleTestModule, fullAccess } from "./test-helpers.mjs";
import { mountUI } from "./ui-state-test-helpers.mjs";

const m = await import(bundleTestModule(new URL("./vm-create-model.ts", import.meta.url), "vm-create-model"));

const cluster = { id: "cluster-a", name: "Alpha", site_id: "", master_host_id: "host-a" };
const host = (id, extra = {}) => ({
  id, hostname: `node-${id.slice(-1)}`, cluster_id: cluster.id, connection: "fresh", revoked: false,
  inventory: { cpu_count: 16, memory_bytes: 64 * 1024 ** 3, managed: { membership: { master_host_id: "host-a" } } }, ...extra,
});
const repo = (id, extra = {}) => ({
  id, cluster_id: cluster.id, host_id: "host-a", name: id === "repo-1" ? "Local" : "Fast", kind: "dir", status: "succeeded",
  access: { readable: true, writable: true, status: "healthy", available_bytes: 500 * 1024 ** 3, total_bytes: 1000 * 1024 ** 3 },
  capabilities: { vm_disk: true, thin: true, thick: true }, ...extra,
});
const net = (id, name) => ({ id, cluster_id: cluster.id, host_id: "host-a", name, kind: "bridge", source: `br-${id}`, status: "succeeded" });
const iso = (id, name) => ({ id, cluster_id: cluster.id, host_id: "host-a", storage_id: "repo-1", name, size_bytes: 700 * 1024 ** 2, status: "succeeded" });
const hostA = host("host-a");
const nets = [net("net-1", "LAN"), net("net-2", "Lab")];
const media = [iso("iso-deb", "debian-13.iso"), iso("iso-virtio", "virtio-win-0.1.iso"), iso("iso-alma", "alma-10.iso")];
const resources = { hosts: [hostA], storage: [repo("repo-1")], networks: nets, media };

// Wizard rules

// Boot order: the installer first, then the disks; without an installer the disks; without disks the disc.
{
  const d = m.blankDraft();
  const two = m.withDisk({ ...d, name: "web" }, [], "Alpha");
  assert.deepEqual(m.renumberBoot(two).disks.map((x) => x.boot_order), [1, 2]);
  assert.equal(m.renumberBoot(two).boot.media_boot_order, 0);
  const withISO = m.withMedia(two, "iso-deb");
  assert.deepEqual(withISO.disks.map((x) => x.boot_order), [2, 3]);
  assert.equal(withISO.boot.media_boot_order, 1);
  assert.equal(m.removeDisk(m.removeDisk(two, 0), 0).boot.media_boot_order, 1);
}

// Storage and networks default only when exactly one is usable on the chosen host.
{
  const one = m.withHost(m.blankDraft(), "host-a", { ...resources, networks: [nets[0]] });
  assert.equal(one.disks[0].storage_id, "repo-1");
  assert.equal(one.nics[0].network_id, "net-1");
  const many = m.withHost(m.blankDraft(), "host-a", { ...resources, storage: [repo("repo-1"), repo("repo-2")] });
  assert.equal(many.disks[0].storage_id, "");
  assert.deepEqual(many.nics, [], "with several networks none is chosen, so nothing blocks Continue");
  // Moving to a host that lacks a chosen network drops that interface instead of leaving it waiting.
  const moved = m.withHost({ ...one, nics: [{ network_id: "net-1", model: "virtio", mac: "", mtu: 0 }, { network_id: "net-gone", model: "virtio", mac: "", mtu: 0 }] }, "host-a", resources);
  assert.deepEqual(moved.nics.map((n) => n.network_id), ["net-1"]);
  // A Windows draft gets the virtio-win driver disc when the host can attach it; TPM follows the guest unless chosen.
  const win = m.withGuestOS(m.blankDraft(), "windows", media, true, false);
  assert.equal(win.drivers_media_id, "iso-virtio");
  assert.equal(win.boot.tpm, "2.0");
  assert.equal(m.withGuestOS({ ...win, boot: { ...win.boot, tpm: "none" } }, "linux", media, true, true).boot.tpm, "none");
  assert.equal(m.withName(m.blankDraft(), "Web 01", "Alpha").disks[0].name, "web-01-disk1");
}

// Networks are a multiple choice: each chosen network is one interface, in the order picked.
{
  let d = m.blankDraft();
  assert.deepEqual(d.nics, [], "a new VM starts with no interface");
  d = m.toggleNetwork(d, "net-2");
  assert.deepEqual(d.nics.map((n) => n.network_id), ["net-2"]);
  d = m.toggleNetwork(d, "net-1");
  assert.deepEqual(d.nics.map((n) => [n.network_id, n.model]), [["net-2", "virtio"], ["net-1", "virtio"]]);
  d = m.updateNIC(d, 1, { model: "e1000" });
  d = m.toggleNetwork(d, "net-2");
  assert.deepEqual(d.nics.map((n) => [n.network_id, n.model]), [["net-1", "e1000"]]);
  assert.deepEqual(m.toggleNetwork(d, "net-1").nics, [], "no network leaves the VM isolated");
  assert.deepEqual(m.createPayload({ ...d, host_id: "host-a" }, "cluster-a", true).nics, [{ network_id: "net-1", model: "e1000", mac: "", mtu: 0 }]);
}

// Install discs are sorted, searchable, and driver discs are grouped apart.
{
  assert.deepEqual(m.discGroups(media, "").map((g) => [g.label, g.items.map((x) => x.name)]),
    [["Installers", ["alma-10.iso", "debian-13.iso"]], ["Driver discs", ["virtio-win-0.1.iso"]]]);
  assert.deepEqual(m.discGroups(media, " DEB ").map((g) => g.items.map((x) => x.id)), [["iso-deb"]]);
  assert.deepEqual(m.discGroups(media, "nothing"), []);
  assert.equal(m.suggestName("", ["app-01"]), "web-01");
  assert.equal(m.suggestName("web-01", ["app-01", "app-02"]), "app-03");
}

// Validation keeps the current wizard's rules and messages, on the question that owns each.
{
  const checks = {
    usableNetworks: nets,
    clusterID: "cluster-a", clusterName: "Alpha", vms: [{ name: "taken", host_id: "host-a", status: "succeeded" }],
    storage: [repo("repo-1"), repo("repo-thin", { capabilities: { vm_disk: true, thin: true } })], host: hostA, summaryHost: hostA,
    placement: { "host-a": { maintenance: false } }, placementLoading: false, inventory: { loading: false },
  };
  const ok = m.withHost({ ...m.blankDraft(), name: "web" }, "host-a", { ...resources, networks: [nets[0]] });
  const issues = (d, c = {}) => m.createIssues(d, { ...checks, ...c });
  assert.equal(issues(ok).first, "");
  assert.match(issues(ok, { usableNetworks: [] }).network, /Interface 1/);
  assert.equal(issues({ ...ok, name: "" }).name, "Enter a VM name.");
  assert.equal(issues({ ...ok, name: "a/b" }).name, "VM names cannot contain slashes or control characters.");
  assert.match(issues({ ...ok, name: "taken" }).name, /already uses this name/);
  assert.equal(issues({ ...ok, host_id: "" }, { host: undefined }).host, "Select an eligible placement host.");
  assert.equal(issues({ ...ok, host_id: "" }, { host: undefined, placementLoading: true }).host, "Checking eligible cluster hosts…");
  assert.equal(issues(ok, { placement: null }).host, "Checking the cluster master's maintenance report.");
  assert.match(issues(ok, { placement: { "host-a": { maintenance: true } } }).host, /in maintenance/);
  assert.equal(issues(ok, { placement: { "host-a": { reason: "The cluster master's maintenance report is not current." } } }).host,
    "The cluster master's maintenance report is not current.");
  assert.equal(issues(ok, { inventory: { loading: true } }).host, "Reading the host's CPU details…");
  assert.equal(issues({ ...ok, cpu: { ...ok.cpu, model: "" } }).cpuModel, "Choose the cluster CPU baseline or a CPU model.");
  assert.equal(issues({ ...ok, cpu: { ...ok.cpu, count: 0 } }).vcpus, "Virtual CPUs must be a whole number of at least 1.");
  assert.match(issues({ ...ok, cpu: { ...ok.cpu, sockets: 2, cores: 2, threads: 1 } }).topology, /must equal 2 vCPUs; 2 × 2 × 1 = 4/);
  // Limits hold even when Enter continues before a number field clamps its value.
  assert.equal(issues({ ...ok, cpu: { ...ok.cpu, count: 200 } }).vcpus, "Virtual CPUs cannot exceed 16 on this host.");
  assert.equal(issues({ ...ok, disks: [{ ...ok.disks[0], size_gib: 9000 }] }).diskSetup, "Disk sizes must be from 1 to 2048 GiB.");
  assert.equal(issues({ ...ok, memory: { ...ok.memory, size_mib: 256 } }).memory, "Memory must be at least 0.5 GiB.");
  assert.equal(issues({ ...ok, memory: { ...ok.memory, size_mib: 70000 } }).memory, "Memory cannot exceed 64 GiB reported by this host.");
  assert.equal(issues({ ...ok, disks: [{ ...ok.disks[0], storage_id: "" }] }).diskSetup, "Select a storage repository for Disk 1.");
  const dup = m.withDisk(ok, [repo("repo-1")], "Alpha");
  const dupNames = { ...dup, disks: dup.disks.map((x) => ({ ...x, name: "same" })) };
  assert.equal(issues(dupNames).diskNames, "Disk names must be unique within this VM.");
  assert.equal(issues(dupNames).diskSetup, "", "disk names belong to the last question, not the space question");
  assert.equal(issues({ ...ok, disks: [{ ...ok.disks[0], storage_id: "repo-thin", thin: false }] }).diskSetup,
    "Select VM-ready storage and a supported provisioning mode for every disk.");
  assert.match(issues({ ...ok, disks: [{ ...ok.disks[0], size_gib: 600, thin: false }] }).diskSetup, /free; its thick disks need/);
  assert.equal(issues({ ...ok, disks: [] }).diskSetup, "");
  assert.equal(issues({ ...ok, nics: [...ok.nics, { network_id: "", model: "virtio", mac: "", mtu: 0 }] }).network, "Select a network for Interface 2, or remove it.");
  assert.equal(issues({ ...ok, nics: [{ ...ok.nics[0], mac: "53:54:00:00:00:01" }] }).network, "Manual MAC must be six lower-case hex octets separated by colons (unicast).");
  assert.equal(issues({ ...ok, nics: [{ ...ok.nics[0], mac: "00:00:00:00:00:00" }] }).network, "00:00:00:00:00:00 is not a valid MAC address.");
  assert.equal(issues({ ...ok, nics: [ok.nics[0], ok.nics[0]].map((n) => ({ ...n, mac: "52:54:00:00:00:01" })) }).network, "MAC addresses must be unique within this VM.");

  // Each question is gated by its own issues, and Fix it goes to the first one.
  const bad = issues({ ...ok, name: "", memory: { ...ok.memory, size_mib: 256 } });
  assert.equal(m.stepIssue("name", bad), "Enter a VM name.");
  assert.equal(m.stepIssue("power", bad), "Memory must be at least 0.5 GiB.");
  assert.equal(m.stepIssue("os", bad), "");
  assert.equal(m.stepIssue("review", bad), "Enter a VM name.");
  assert.equal(m.issueStep(bad), "name");
  assert.equal(m.issueStep(issues({ ...ok, cpu: { ...ok.cpu, model: "" } })), "tune");
  // The review shows the message of the question Fix it opens, even with issues on several questions.
  const spread = issues({ ...dupNames, nics: [{ network_id: "", model: "virtio", mac: "", mtu: 0 }] });
  assert.equal(spread.first, m.stepIssue(m.issueStep(spread), spread));
  assert.equal(m.issueStep(spread), "network");
  assert.equal(m.issueStep(issues(ok)), "review");
  assert.deepEqual(m.createSteps(false, m.blankDraft()), ["os", "name", "host", "media", "power", "space", "network", "tune", "review"]);
  assert.deepEqual(m.createSteps(true, { ...m.blankDraft(), guest_os: "windows" }).slice(0, 2), ["cluster", "os"]);
  assert.ok(m.createSteps(false, { ...m.blankDraft(), media_id: "iso-deb" }).includes("extras"));
}

// CPU baseline transitions, warnings, payload cleanup, reference-equality bailouts, and membership generation tracking.
{
  const requireFeatures = (...names) => names.map((name) => ({ name, policy: "require" }));
  const intel = { model: "Broadwell-v4", machine: "q35", features: requireFeatures("avx2") };
  const newerIntel = { ...intel, features: requireFeatures("avx2", "avx512f") };
  const mixed = { model: "qemu64-v1", machine: "q35", features: requireFeatures("aes"), vendor_id: "GenuineIntel" };
  const hostWithBaseline = (baseline, { excluded = [], generation = 1 } = {}) => host("host-a", {
    inventory: { ...hostA.inventory, cpu_baseline: baseline ? { ...baseline, excluded_members: excluded, generation } : undefined },
  });
  const unreadableHost = host("host-a", {
    inventory: { ...hostA.inventory, cpu_baseline: { machine: "q35", error: "Cluster CPU baseline unavailable" } },
  });
  const placed = { ...m.blankDraft(), host_id: "host-a" };
  assert.equal(placed.cpu.nested, false);

  // selectNested preserves saved baseline fields on false, switches to host-passthrough on true, and omits nested on undefined.
  {
    const baselineCPU = {
      count: 2, sockets: 0, cores: 0, threads: 0, model: "Haswell-v4",
      features: requireFeatures("aes"), vendor_id: "GenuineIntel", limit: requireFeatures("avx2"), keep: true,
    };
    const explicitOff = m.selectNested(baselineCPU, false, hostA);
    assert.deepEqual(explicitOff, { ...baselineCPU, nested: false });
    const explicitOn = m.selectNested(explicitOff, true, hostA);
    assert.equal(explicitOn.model, "host-passthrough");
    assert.equal(explicitOn.nested, true);
    assert.equal(explicitOn.features, undefined);
    assert.equal(explicitOn.vendor_id, undefined);
    assert.equal(explicitOn.limit, undefined);
    assert.equal(explicitOn.keep, undefined);
    const modelDecided = m.selectNested(explicitOn, undefined, hostA);
    assert.equal("nested" in modelDecided, false);
    assert.equal(modelDecided.model, "host-passthrough");
    assert.equal("nested" in m.selectNested({ ...baselineCPU, nested: null }, undefined, hostA), false);
  }

  // Without a baseline, an unchosen draft falls back to host-model and bails out by reference on unchanged polls.
  const noBaseline = m.withHostCPU(placed, hostA, false);
  assert.equal(noBaseline.cpu.model, "host-model");
  assert.equal(noBaseline.left_out, undefined);
  assert.equal(noBaseline.left_out_generation, undefined);
  assert.equal(m.withHostCPU(noBaseline, hostA, false), noBaseline, "unchanged host-model poll returns same draft");
  assert.equal(m.withHostCPU(noBaseline, host("host-b"), false), noBaseline, "other host report is ignored");

  // Taking a baseline sets cpu, machine, left_out and generation; unchanged polls bail out by reference.
  const hPartial = hostWithBaseline(newerIntel, { excluded: ["node-b", "node-c"], generation: 3 });
  const partial = m.withHostCPU(placed, hPartial, false);
  assert.equal(partial.cpu.model, newerIntel.model);
  assert.equal(partial.boot.machine, "q35");
  assert.deepEqual(partial.left_out, ["node-b", "node-c"]);
  assert.equal(partial.left_out_generation, 3);
  assert.equal(m.withHostCPU(partial, hPartial, false), partial, "unchanged baseline poll returns same draft");

  // createPayload omits transient draft-only left_out fields as own properties.
  const payload = m.createPayload(partial, cluster.id, true);
  assert.equal(Object.hasOwn(payload, "left_out"), false);
  assert.equal(Object.hasOwn(payload, "left_out_generation"), false);

  // leftOutWarning formats 1, 2, and 3+ excluded hosts cleanly, and stays quiet on non-fixed CPUs.
  assert.equal(m.leftOutWarning({ ...partial, left_out: [] }, hPartial), "");
  assert.equal(m.leftOutWarning({ ...partial, left_out: ["node-c"] }, hPartial),
    "This VM may not run on node-c, which Nex couldn't check. Bring every host online first.");
  assert.equal(m.leftOutWarning(partial, hPartial),
    "This VM may not run on node-b and node-c, which Nex couldn't check. Bring every host online first.");
  assert.equal(m.leftOutWarning({ ...partial, left_out: ["node-b", "node-c", "node-d"] }, hPartial),
    "This VM may not run on node-b, node-c and node-d, which Nex couldn't check. Bring every host online first.");

  // Switching to another CPU clears stale left_out/left_out_generation; __saved-baseline preserves the draft.
  assert.equal(m.withCPUModel(partial, "__saved-baseline", hPartial), partial);
  const manual = m.withCPUModel(partial, "host-passthrough", hPartial);
  assert.equal(manual.cpu.model, "host-passthrough");
  assert.equal(manual.left_out, undefined);
  assert.equal(manual.left_out_generation, undefined);
  assert.equal(m.leftOutWarning(manual, hPartial), "");
  assert.equal(m.withHostCPU(manual, hPartial, true), manual, "operator-chosen CPU survives later reports");
  const backToBaseline = m.withCPUModel(manual, "__cluster-baseline", hPartial);
  assert.deepEqual(backToBaseline.left_out, ["node-b", "node-c"]);
  assert.equal(backToBaseline.left_out_generation, 3);
  const unavailableChoice = m.withCPUModel(partial, "__cluster-baseline", unreadableHost);
  assert.equal(unavailableChoice.left_out, undefined);
  assert.equal(unavailableChoice.left_out_generation, undefined);

  // Unreadable report keeps existing fixed CPU and its warning; recovering excluded hosts updates the CPU.
  assert.equal(m.withHostCPU(partial, unreadableHost, false), partial);
  assert.match(m.leftOutWarning(partial, unreadableHost), /node-b and node-c/);
  const oneBack = m.withHostCPU(partial, hostWithBaseline(intel, { excluded: ["node-c"], generation: 3 }), false);
  assert.equal(oneBack.cpu.model, intel.model);
  assert.deepEqual(oneBack.left_out, ["node-c"]);
  const allBack = m.withHostCPU(oneBack, hostWithBaseline(intel, { excluded: [], generation: 3 }), false);
  assert.deepEqual(allBack.left_out, []);
  assert.equal(m.leftOutWarning(allBack), "");

  // In the same membership generation, a host going offline does not take away a CPU that already covers it.
  const hMixed = hostWithBaseline(mixed, { excluded: [], generation: 4 });
  const hAmdOffline = hostWithBaseline(intel, { excluded: ["node-amd"], generation: 4 });
  const covered = m.withHostCPU(placed, hMixed, false);
  assert.equal(m.withHostCPU(covered, hAmdOffline, false), covered);
  assert.equal(m.leftOutWarning(covered, hAmdOffline), "");
  assert.deepEqual(m.cpuChoices(covered, hAmdOffline).slice(0, 2).map((o) => o.label),
    ["qemu64-v1 (Recommended)", "Cluster CPU baseline · Broadwell-v4"]);

  // When membership generation advances (e.g. a new host joins offline), the old left_out does not block updating.
  const hNewOffline = hostWithBaseline(intel, { excluded: ["node-new"], generation: 5 });
  const advanced = m.withHostCPU(covered, hNewOffline, false);
  assert.equal(advanced.cpu.model, intel.model);
  assert.deepEqual(advanced.left_out, ["node-new"]);
  assert.equal(advanced.left_out_generation, 5);
  assert.match(m.leftOutWarning(advanced, hNewOffline), /node-new/);
  assert.equal(m.withHostCPU(advanced, hNewOffline, false), advanced, "next poll at new generation bails out by reference");

  // Reopened drafts (no left_out / left_out_generation) keep their CPU while any host is excluded, and adopt when none are.
  const reopened = {
    ...placed,
    cpu: { count: 2, sockets: 0, cores: 0, threads: 0, model: mixed.model, features: mixed.features, vendor_id: mixed.vendor_id },
    boot: { ...placed.boot, machine: "q35" },
  };
  assert.equal(m.withHostCPU(reopened, hAmdOffline, true), reopened);
  assert.match(m.leftOutWarning(reopened, hAmdOffline), /node-amd/);
  const reopenedUpdated = m.withHostCPU(reopened, hostWithBaseline(intel, { excluded: [], generation: 4 }), true);
  assert.equal(reopenedUpdated.cpu.model, intel.model);
  assert.deepEqual(reopenedUpdated.left_out, []);
  assert.equal(reopenedUpdated.left_out_generation, 4);
}

// Wizard interactions

const { CreateVMModal } = await bundleExports(`export { CreateVMModal } from "./controller-ui/pages/vms";`, "vm-create-wizard-ui");

globalThis.window = globalThis;
globalThis.document = { getElementById: () => null };
globalThis.matchMedia = (query) => ({ matches: query.includes("reduced-motion"), addEventListener() {}, removeEventListener() {} });
const session = new Map();
globalThis.sessionStorage = { getItem: (k) => session.get(k) ?? null, setItem: (k, v) => session.set(k, v), removeItem: (k) => session.delete(k) };

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const textOf = (node) => {
  const c = node?.props?.children;
  return typeof c === "string" ? c : Array.isArray(c) ? c.filter((x) => typeof x === "string").join("") : "";
};
const find = (view, pred) => view.nodes().find(pred);
const byLabel = (view, label) => find(view, (n) => n.props?.label === label || n.props?.["aria-label"] === label);
const choices = (view, label) => find(view, (n) => n.props?.label === label && Array.isArray(n.props?.options))?.props;
const title = (view) => find(view, (n) => n.props?.id === "gw-q-title")?.props.children;
const nextButton = (view) => find(view, (n) => n.props?.className === "gw-next");
const settle = async (view, ms = 2) => { view.flush(); await view.settle(); await wait(ms); view.flush(); await view.settle(); };
const proceed = (view) => { nextButton(view).props.onClick(); view.flush(); };

function setup({ access = fullAccess, unavailable = false, clusters = [cluster], hosts = [hostA], storage = [repo("repo-1")], defaultHostID } = {}) {
  const posts = [], notices = [];
  let closed = 0;
  const ctx = {
    data: { sites: [], clusters, hosts, networks: nets, storage, vms: [], operations: [], media, bonds: [] },
    access, session: { username: "operator" }, unavailable,
    reload: async () => {},
    onNotice: (text, op) => notices.push([text, op]),
    api: async (path, method, body) => {
      if (path.endsWith("/members")) return { authoritative: true, members: hosts.map((h) => ({ host_id: h.id, maintenance: false })) };
      if (path.startsWith("hosts?")) return ctx.data.hosts;
      if (path === "vms" && method === "POST") { posts.push(body); return { vm_id: "vm-new", operation: { id: "op-new" } }; }
      return {};
    },
  };
  const view = mountUI(CreateVMModal, { opened: true, onClose: () => closed++, ctx, defaultClusterID: cluster.id, defaultHostID });
  return { view, posts, notices, closed: () => closed, ctx };
}

async function finale(view) {
  view.flush();
  await wait(400);
  await settle(view);
  await wait(500);
  await settle(view);
}

// Answering every question gives exactly the body the previous three-step wizard sent for the same answers.
{
  const { view, posts, notices, closed } = setup();
  await view.settle();
  assert.equal(title(view), "What will this machine run?");
  choices(view, "Guest operating system").options.find((o) => o.key === "windows").pick();
  await settle(view);

  // Per-question gating: Continue stays on the question and shows why.
  assert.equal(title(view), "What should we call it?");
  assert.equal(nextButton(view).props["aria-disabled"], true);
  proceed(view);
  assert.equal(title(view), "What should we call it?");
  assert.ok(find(view, (n) => n.props?.role === "alert" && textOf(n) === "Enter a VM name."));
  byLabel(view, "Machine name").props.onChange({ currentTarget: { value: "win-01" } });
  view.flush();
  assert.equal(nextButton(view).props["aria-disabled"], undefined);
  proceed(view);

  assert.equal(title(view), "Where should it live?");
  choices(view, "Placement host").options[0].pick();
  await settle(view);
  assert.equal(title(view), "Start from an installer disc?");
  find(view, (n) => n.type?.name?.startsWith("DiscList")).props.onCommit("iso-deb");
  await settle(view);

  assert.equal(title(view), "How much power?");
  choices(view, "Size").options.find((o) => o.key === "custom").pick();
  view.flush();
  byLabel(view, "vCPU").props.onChange(4);
  byLabel(view, "Memory (GiB)").props.onChange(8);
  view.flush();
  proceed(view);

  assert.equal(title(view), "How much space?");
  choices(view, "System disk size").options.find((o) => o.key === "40").pick();
  view.flush();
  find(view, (n) => n.props?.className === "gw-link" && JSON.stringify(n.props.children).includes("Add another disk")).props.onClick();
  view.flush();
  byLabel(view, "Disk 2 size in GiB").props.onChange(100);
  view.flush();
  proceed(view);

  assert.equal(title(view), "Keep the Windows extras?");
  proceed(view);

  assert.equal(title(view), "Which networks?");
  assert.deepEqual(choices(view, "Networks").options.map((o) => o.pressed), [false, false], "two networks: none is chosen for the operator");
  assert.ok(find(view, (n) => textOf(n).startsWith("No network chosen. The machine starts isolated")));
  assert.notEqual(nextButton(view).props["aria-disabled"], true, "an isolated VM may continue");
  choices(view, "Networks").options.find((o) => o.key === "net-2").pick();
  view.flush();
  byLabel(view, "Adapter and MAC for interface 1").props.onClick();
  view.flush();
  byLabel(view, "MAC address").props.onChange({ currentTarget: { value: "52-54-00-AA-BB-CC" } });
  view.flush();
  choices(view, "Networks").options.find((o) => o.key === "net-1").pick();
  view.flush();
  assert.deepEqual(choices(view, "Networks").options.map((o) => o.pressed), [true, true]);
  byLabel(view, "Adapter and MAC for interface 2").props.onClick();
  view.flush();
  byLabel(view, "Adapter").props.onChange("e1000");
  view.flush();
  proceed(view);

  assert.equal(title(view), "Anything else?");
  byLabel(view, "Start it once it's created").props.onChange({ currentTarget: { checked: true } });
  find(view, (n) => n.props?.["aria-label"] === "Description").props.onChange({ currentTarget: { value: "test box" } });
  view.flush();
  proceed(view);

  assert.equal(title(view).props.children[0], "Ready to build ");
  assert.ok(find(view, (n) => /^Firmware: UEFI, Secure Boot on, TPM 2\.0/.test(n.props?.["aria-label"] ?? "")), "the review names the TPM");
  find(view, (n) => textOf(n) === "Create VM").props.onClick();
  await finale(view);
  assert.equal(posts.length, 1);
  const { request_id: _, ...body } = JSON.parse(JSON.stringify(posts[0]));
  // The host reports no cluster CPU baseline, so the CPU defaults to host-model.
  assert.deepEqual(body, {
    host_id: "host-a", name: "win-01", description: "test box", guest_os: "windows",
    cpu: { count: 4, sockets: 0, cores: 0, threads: 0, model: "host-model", nested: false },
    memory: { mode: "dedicated", size_mib: 8192 },
    disks: [
      { storage_id: "repo-1", name: "win-01-disk1", size_gib: 40, bus: "virtio", thin: true, boot_order: 2, cache: "none" },
      { storage_id: "repo-1", name: "win-01-disk2", size_gib: 100, bus: "virtio", thin: true, boot_order: 3, cache: "none" },
    ],
    nics: [
      { network_id: "net-2", model: "virtio", mac: "52:54:00:aa:bb:cc", mtu: 0 },
      { network_id: "net-1", model: "e1000", mac: "", mtu: 0 },
    ],
    boot: { firmware: "uefi", machine: "", media_boot_order: 1, secure_boot: "on", tpm: "2.0" },
    media_id: "iso-deb", drivers_media_id: "iso-virtio", start_after_create: true, autostart: false, cluster_id: "cluster-a",
  });
  assert.deepEqual(notices, [["Creating win-01 on node-a.", "op-new"]]);
  assert.equal(closed(), 1);
  view.unmount();
}

// The recommended CPU in the wizard UI: live host reports update the CPU and warning through tune and review,
// and opening from a host (defaultHostID) sends the recommended CPU.
{
  const requireFeatures = (...names) => names.map((name) => ({ name, policy: "require" }));
  const intel = { model: "Broadwell-v4", machine: "q35", features: requireFeatures("avx2") };
  const newerIntel = { ...intel, features: requireFeatures("avx2", "avx512f") };
  let reports = 0;
  const reporting = (baseline, ...excluded_members) => host("host-a", {
    last_seen: `report ${++reports}`,
    inventory: { ...hostA.inventory, cpu_baseline: { ...baseline, excluded_members, generation: 1 } },
  });
  const unreadable = () => reporting({ machine: "q35", error: "Cluster CPU baseline unavailable: CPU peer refused capabilities" });
  const warning = ({ view }) => { const line = find(view, (n) => textOf(n).startsWith("This VM may not run on")); return line && textOf(line); };
  const openTune = async (first, options) => {
    const opened = setup({ hosts: [first], ...options }), { view } = opened;
    await view.settle();
    choices(view, "Guest operating system").options.find((o) => o.key === "linux").pick();
    await settle(view);
    byLabel(view, "Machine name").props.onChange({ currentTarget: { value: "web-01" } });
    view.flush();
    proceed(view);
    choices(view, "Placement host").options[0].pick();
    await settle(view);
    for (let i = 0; i < 5 && title(view) !== "Anything else?"; i++) proceed(view);
    assert.equal(title(view), "Anything else?");
    return opened;
  };
  const chooseCPU = ({ view }, value) => { find(view, (n) => n.props?.["aria-label"] === "Processor model").props.onChange(value); view.flush(); };
  // A newer report from the host reaches the open wizard when it next renders; reopening its question renders it.
  const report = async ({ ctx, view }, next) => {
    ctx.data = { ...ctx.data, hosts: [next] };
    find(view, (n) => n.props?.["aria-label"]?.startsWith("Name: ")).props.onClick();
    await settle(view);
    for (let i = 0; i < 9 && title(view) !== "Anything else?"; i++) proceed(view);
    assert.equal(title(view), "Anything else?");
  };
  const created = async ({ view, posts }) => {
    if (title(view) === "Anything else?") proceed(view);
    find(view, (n) => textOf(n) === "Create VM").props.onClick();
    await finale(view);
    view.unmount();
    const sent = JSON.parse(JSON.stringify(posts[0]));
    assert.equal(Object.hasOwn(sent, "left_out"), false, "the names stay in the wizard");
    assert.equal(Object.hasOwn(sent, "left_out_generation"), false, "the generation stays in the wizard");
    const { boot, cpu: { model, features, vendor_id } } = sent;
    return { model, ...(features && { features, machine: boot.machine }), ...(vendor_id && { vendor_id }) };
  };

  const nested = await openTune(reporting(intel, "node-b"));
  const toggle = () => byLabel(nested.view, "Nested virtualization").props;
  assert.equal(toggle().checked, false);
  toggle().onChange({ currentTarget: { checked: true } });
  nested.view.flush();
  assert.equal(warning(nested), undefined);
  chooseCPU(nested, "__cluster-baseline");
  assert.equal(toggle().checked, false);
  toggle().onChange({ currentTarget: { checked: true } });
  nested.view.flush();
  await report(nested, reporting(newerIntel));
  assert.equal(toggle().checked, true);
  assert.deepEqual(await created(nested), { model: "host-passthrough" });
  assert.equal(nested.posts[0].cpu.nested, true);

  // Live report progression: warning tracks excluded hosts on tune and review, survives unreadable reports,
  // and keeps tracking after switching away to host-passthrough and back to the cluster baseline.
  const live = await openTune(reporting(newerIntel, "node-b", "node-c"));
  assert.equal(warning(live), "This VM may not run on node-b and node-c, which Nex couldn't check. Bring every host online first.");
  assert.ok(find(live.view, (n) => textOf(n) === m.cpuMigrationHelp));
  chooseCPU(live, "host-passthrough");
  assert.equal(warning(live), undefined);
  chooseCPU(live, "__cluster-baseline");
  assert.match(warning(live), /^This VM may not run on node-b and node-c, /);
  await report(live, unreadable());
  assert.match(warning(live), /^This VM may not run on node-b and node-c, /);
  await report(live, reporting(intel, "node-c"));
  assert.equal(warning(live), "This VM may not run on node-c, which Nex couldn't check. Bring every host online first.");
  proceed(live.view);
  assert.equal(warning(live), "This VM may not run on node-c, which Nex couldn't check. Bring every host online first.");
  assert.deepEqual(await created(live), intel);

  // Opened from a host, the wizard recommends the same CPU as when the host is picked in it.
  assert.deepEqual(await created(await openTune(reporting(intel), { defaultHostID: "host-a" })), intel);
}

// The install disc list filters as you type and arrow keys move the choice.
{
  // DiscList is taken from the wizard's tree on the media question and mounted on its own.
  const { view } = setup();
  await view.settle();
  proceed(view);
  byLabel(view, "Machine name").props.onChange({ currentTarget: { value: "web" } });
  view.flush();
  proceed(view);
  choices(view, "Placement host").options[0].pick();
  await settle(view);
  const DiscList = find(view, (n) => n.type?.name?.startsWith("DiscList")).type;
  view.unmount();
  const picked = [];
  const discProps = { discs: media, value: "", inputRef: { current: null }, storageName: () => "Local", onPick: (id) => picked.push(id), onCommit() {} };
  const list = mountUI(DiscList, discProps);
  const options = () => list.nodes().filter((n) => n.props?.role === "option").map((n) => n.props.id);
  assert.deepEqual(options(), ["gw-disc-none", "gw-disc-iso-alma", "gw-disc-iso-deb", "gw-disc-iso-virtio"]);
  const search = () => find(list, (n) => n.props?.id === "gw-disc-search");
  search().props.onChange({ currentTarget: { value: "deb" } });
  list.flush();
  assert.deepEqual(options(), ["gw-disc-none", "gw-disc-iso-deb"]);
  search().props.onKeyDown({ key: "ArrowDown", preventDefault() {} });
  assert.deepEqual(picked, ["iso-deb"]);
  search().props.onChange({ currentTarget: { value: "zzz" } });
  list.flush();
  assert.ok(find(list, (n) => n.props?.className === "gw-disc-empty"));
  list.unmount();
}

// A request left without a final response opens on the retry view and resends the saved request.
{
  const saved = { ...m.blankDraft(), host_id: "host-a", name: "held-vm", cluster_id: cluster.id };
  delete saved.cpu.nested;
  session.set(`nex-pending/operator/${cluster.id}`, JSON.stringify({ vm: { id: "req-held", payload: JSON.stringify(saved) } }));
  const { view, posts } = setup();
  await view.settle();
  assert.equal(title(view), "Send it again?");
  assert.ok(find(view, (n) => n.props?.["aria-label"] === "Name: held-vm. Change"), "the ticket shows the saved request");
  find(view, (n) => textOf(n) === "Retry creation").props.onClick();
  await settle(view);
  assert.equal(posts.length, 1);
  assert.equal(posts[0].request_id, "req-held");
  assert.equal(posts[0].name, "held-vm");
  assert.equal("nested" in posts[0].cpu, false);
  assert.equal(session.get(`nex-pending/operator/${cluster.id}`), "{}", "an answered request is released");
  view.unmount();
}

// With more than one cluster the first question asks which; choosing another restarts the draft for it.
{
  const other = { id: "cluster-b", name: "Beta", site_id: "", master_host_id: "host-b" };
  const { view } = setup({ clusters: [cluster, other] });
  await view.settle();
  assert.equal(title(view), "Which cluster is it for?");
  assert.deepEqual(choices(view, "Cluster").options.map((o) => [o.key, o.pressed]), [["cluster-a", true], ["cluster-b", false]]);
  choices(view, "Cluster").options[1].pick();
  await settle(view);
  assert.equal(title(view), "What will this machine run?");
  assert.ok(find(view, (n) => n.props?.["aria-label"] === "Cluster: Beta. Change"));
  view.unmount();
}

// Without vm.create the wizard explains the refusal and offers no way to submit.
{
  const { view, posts } = setup({ access: { full_access: false, access: [] } });
  await view.settle();
  assert.equal(title(view), "You can't create a VM here.");
  assert.ok(find(view, (n) => textOf(n) === "You don't have permission to create VMs in this cluster."));
  assert.equal(find(view, (n) => textOf(n) === "Create VM"), undefined);
  assert.equal(posts.length, 0);
  view.unmount();
}

// A failed creation from an older wizard starts a new request when reopened.
{
  const draft = m.withHost({ ...m.blankDraft(), name: "web" }, "host-a", resources);
  delete draft.cpu.nested;
  session.set("nex-vm-reopen", JSON.stringify({ ...draft, cluster_id: cluster.id }));
  const { view, posts } = setup();
  await view.settle();
  find(view, (n) => textOf(n) === "Create VM").props.onClick();
  await finale(view);
  assert.equal(posts[0].cpu.nested, false);
  view.unmount();
}

// While inventory is unavailable, Create stays disabled with the reason.
{
  session.set("nex-vm-reopen", JSON.stringify({ ...m.withHost({ ...m.blankDraft(), name: "web" }, "host-a", { ...resources, networks: [nets[0]] }), cluster_id: cluster.id }));
  session.set("nex-vm-reopen/account", "operator");
  const { view, posts } = setup({ unavailable: true });
  await view.settle();
  assert.equal(title(view).props.children[0], "Ready to build ", "a reopened failed creation starts on its ticket");
  const create = find(view, (n) => textOf(n) === "Create VM");
  assert.equal(create.props["aria-disabled"], true);
  assert.ok(find(view, (n) => textOf(n) === "Controller inventory could not be loaded."));
  create.props.onClick();
  await finale(view);
  assert.equal(posts.length, 0);
  view.unmount();
}

console.log("Create VM wizard checks passed");
