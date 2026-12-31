// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { bundleExports, bundleTestModule, fullAccess } from "./test-helpers.mjs";
import { mountUI } from "./ui-state-test-helpers.mjs";

const m = await import(bundleTestModule(new URL("./vm-edit-model.ts", import.meta.url), "vm-edit-model"));
const createModel = await import(bundleTestModule(new URL("./vm-create-model.ts", import.meta.url), "vm-create-model"));

// A discovered ISO on a share is offered to a member that can read the share.
{
  const iso = { id: "iso", host_id: "master", storage_id: "nas", status: "succeeded" };
  const nas = [{ id: "nas", kind: "nfs", host_id: "master", member_access: [{ host_id: "h1", readable: true }] }];
  assert.equal(createModel.mediaUsable(iso, "h1", nas), true);
  assert.equal(createModel.mediaUsable(iso, "master", nas), true);
}

// Detached-disk discovery host routing: shared storage -> cluster master, local/ZFS -> repo/VM host.
assert.equal(m.detachedDisksHostID({ kind: "nfs", host_id: "h-repo" }, "h-vm", "h-master"), "h-master");
assert.equal(m.detachedDisksHostID({ kind: "smb", host_id: "h-repo" }, "h-vm", "h-master"), "h-master");
assert.equal(m.detachedDisksHostID({ kind: "iscsi", host_id: "h-repo" }, "h-vm", "h-master"), "h-master");
assert.equal(m.detachedDisksHostID({ kind: "local", host_id: "h-local" }, "h-vm", "h-master"), "h-local");
assert.equal(m.detachedDisksHostID({ kind: "zfs", host_id: "h-master", zfs_provisioned: true, zfs_scope: "cluster" }, "h-vm", "h-master"), "h-vm");
assert.equal(m.detachedDisksHostID({ kind: "zfs", host_id: "h-zfs", zfs_provisioned: false }, "h-vm", "h-master"), "h-zfs");

// Only-boot-device guard: detaching a VM's only disk is allowed (Core auto-sets media_boot_order=1),
// while multi-disk VMs still warn if detaching their only boot-ordered device.
const twoDisks = [
  { name: "web-disk1", boot_order: 1 },
  { name: "web-disk2", boot_order: 0 },
];
assert.equal(m.isOnlyBootDevice([{ name: "web-disk1", boot_order: 1 }], "web-disk1", 0), false);
assert.equal(m.isOnlyBootDevice([], "web-disk1", 0), false);
assert.equal(m.isOnlyBootDevice(twoDisks, "web-disk1", 0), true);
assert.equal(m.isOnlyBootDevice(twoDisks, "web-disk2", 0), false);
assert.equal(m.isOnlyBootDevice(twoDisks, "web-disk1", 2), false);
assert.equal(
  m.isOnlyBootDevice(
    [
      { name: "web-disk1", boot_order: 1 },
      { name: "web-disk2", boot_order: 2 },
    ],
    "web-disk1",
    0,
  ),
  false,
);

// Auto disk naming skips existing names and handles 0-disk VMs.
assert.equal(m.nextAutoDiskName("lab", "web", []), "web-disk1");
assert.equal(m.nextAutoDiskName("lab", "web", twoDisks), "web-disk3");
assert.equal(m.nextAutoDiskName("lab", "web", [{ name: "web-disk1" }, { name: "web-disk3" }]), "web-disk4");

// Attach disk input validation (both multi-disk and 0-disk VMs).
assert.equal(m.validateAttachDiskInput("web-disk1", "virtio", 0, [], 1), "");
assert.equal(m.validateAttachDiskInput("web-disk1", "virtio", 2, [], 1), "");
assert.match(m.validateAttachDiskInput("web-disk1", "virtio", 1, [], 1), /already assigned/i);
assert.equal(m.validateAttachDiskInput("web-disk3", "virtio", 0, twoDisks, 0), "");
assert.equal(m.validateAttachDiskInput("web-disk3", "scsi", 2, twoDisks, 0), "");
assert.match(m.validateAttachDiskInput("web-disk1", "virtio", 0, twoDisks, 0), /unique/i);
assert.match(m.validateAttachDiskInput("-bad", "virtio", 0, twoDisks, 0), /must start/i);
assert.match(m.validateAttachDiskInput("web-disk3", "virtio", 1, twoDisks, 0), /already assigned/i);
assert.match(m.validateAttachDiskInput("web-disk3", "virtio", 3, twoDisks, 3), /already assigned/i);
assert.match(m.validateAttachDiskInput("web-disk3", "ide", 0, twoDisks, 0), /Bus must be/i);

// 0-disk createPayload and updateBody guarantee boot.media_boot_order >= 1.
{
  const zeroDraft = {
    host_id: "h1",
    name: "diskless-vm",
    description: "",
    guest_os: "linux",
    cpu: { count: 2, sockets: 0, cores: 0, threads: 0, model: "host-model" },
    memory: { mode: "dedicated", size_mib: 2048 },
    disks: [],
    nics: [],
    boot: { firmware: "uefi", machine: "q35", media_boot_order: 0, secure_boot: "on", tpm: "none" },
    media_id: "",
    drivers_media_id: "",
    start_after_create: false,
    autostart: false,
    devices: [],
    usb_devices: [],
  };
  const payload = createModel.createPayload(zeroDraft, "c1", false);
  assert.deepEqual(payload.disks, []);
  assert.equal(payload.boot.media_boot_order, 1);

  const zeroVM = {
    id: "vm-0",
    cluster_id: "c1",
    host_id: "h1",
    name: "diskless-vm",
    status: "succeeded",
    state: "shut off",
    freshness: "fresh",
    protected: false,
    spec: {
      revision: 2,
      description: "",
      guest_os: "linux",
      cpu: { count: 2, sockets: 0, cores: 0, threads: 0, model: "host-model" },
      memory: { mode: "dedicated", size_mib: 2048 },
      disks: [],
      nics: [],
      boot: { firmware: "uefi", machine: "q35", media_boot_order: 0, secure_boot: "on", tpm: "none" },
      media_id: "",
      autostart: false,
    },
  };
  const edited = m.updateBody(zeroVM, m.draftOf(zeroVM));
  assert.deepEqual(edited.disks, []);
  assert.equal(edited.boot.media_boot_order, 1);
}

// UI component tests for HardwareEditorBody, DetachDiskModal, AttachDetachedDiskModal, and the Create VM wizard.
const { VMInspectorDrawer, CreateVMModal, AttachDetachedDiskModal, DetachDiskModal, MigrateDiskModal } = await bundleExports(`
  export { VMInspectorDrawer } from "./controller-ui/pages/vms/VMInspectorDrawer";
  export { CreateVMModal } from "./controller-ui/pages/vms/VMModals";
  export { AttachDetachedDiskModal, DetachDiskModal, MigrateDiskModal } from "./controller-ui/pages/vms/VMDetachedDiskModals";
`, "vm-disk-ui");

globalThis.window = globalThis;
const session = new Map();
globalThis.sessionStorage = {
  getItem: (key) => session.get(key) ?? null,
  setItem: (key, value) => session.set(key, value),
  removeItem: (key) => session.delete(key),
};

const cluster = { id: "cluster-a", name: "Alpha", master_host_id: "host-a" };
const makeHost = () => ({
  id: "host-a",
  hostname: "Host A",
  cluster_id: cluster.id,
  connection: "fresh",
  revoked: false,
  inventory: { cpu_count: 8, memory_bytes: 16 * 1024 ** 3, managed: { membership: { master_host_id: "host-a" } } },
});
const repo = { id: "repo-1", cluster_id: cluster.id, host_id: "host-a", name: "Local", kind: "dir", status: "succeeded" };
const net = { id: "net-1", cluster_id: cluster.id, host_id: "host-a", name: "LAN", kind: "bridge", source: "br0", status: "succeeded" };

const findNode = (view, pred) => view.nodes().find(pred);
const textOf = (node) => {
  const c = node?.props?.children;
  if (typeof c === "string") return c;
  if (Array.isArray(c)) return c.filter((x) => typeof x === "string").join("");
  return "";
};

// The hardware editor supports detaching the last disk and attaching the first.
{
  const host = makeHost();
  const oneDiskVM = {
    id: "vm-1",
    cluster_id: cluster.id,
    host_id: host.id,
    name: "app-1",
    status: "succeeded",
    state: "shut off",
    freshness: "fresh",
    protected: false,
    spec: {
      revision: 1,
      description: "",
      guest_os: "linux",
      cpu: { count: 2, sockets: 0, cores: 0, threads: 0, model: "host-model" },
      memory: { mode: "dedicated", size_mib: 2048 },
      disks: [{ storage_id: repo.id, name: "app-1-disk1", size_gib: 20, bus: "virtio", thin: true, boot_order: 1 }],
      nics: [],
      boot: { firmware: "uefi", machine: "q35", media_boot_order: 0, secure_boot: "on", tpm: "none" },
      media_id: "",
      autostart: false,
    },
  };

  const mountHardware = (vm, hosts = [host]) => {
    const ctx = {
      data: { sites: [], clusters: [cluster], hosts, networks: [net], storage: [repo], vms: [vm], operations: [], media: [], bonds: [] },
      access: fullAccess,
      session: { username: "operator" },
      unavailable: false,
      reload: async () => {},
      api: async () => ({}),
      onNotice() {},
    };
    const drawer = mountUI(VMInspectorDrawer, {
      vm,
      initialTab: "hardware",
      opened: true,
      onClose() {},
      ctx,
      onOpenConsole() {},
      onNavigate() {},
      onNotify() {},
      onRequestMigrate() {},
      onRequestCrossSite() {},
      onRequestDelete() {},
    });
    const hwTab = drawer.nodes().find(({ type }) => typeof type === "function" && type.name === "HardwareTab");
    assert.ok(hwTab, "VMInspectorDrawer should render HardwareTab");
    const hwBody = hwTab.type(hwTab.props);
    drawer.unmount();
    return mountUI(hwBody.type, hwBody.props);
  };

  const view = mountHardware(oneDiskVM);
  const attachBtn = findNode(view, (n) => textOf(n) === "Attach disk");
  assert.ok(attachBtn, "HardwareEditorBody should render 'Attach disk' button");
  assert.equal(attachBtn.props.disabled, false);

  const detachBtn = findNode(view, (n) => n.props?.["aria-label"] === "Detach disk app-1-disk1");
  assert.ok(detachBtn, "1-disk VM should render labeled Detach button on its only saved disk");
  assert.equal(textOf(detachBtn), "Detach");
  assert.equal(detachBtn.props.disabled, false);

  const migrateButton = v => findNode(v, n => n.props?.["aria-label"] === "Migrate disk app-1-disk1");
  assert.equal(migrateButton(view).props.disabled, false);
  for (const state of [{ state: "running" }, { freshness: "stale" }]) {
    const blocked = mountHardware({ ...oneDiskVM, ...state });
    assert.equal(migrateButton(blocked).props.disabled, true);
    blocked.unmount();
  }
  const source = {
    ...repo,
    access: { readable: true, writable: true, status: "healthy" },
    capabilities: { vm_disk: true, thin: true },
  };
  const storage = [
    source, { ...source, id: "local" }, { ...source, id: "shared", kind: "nfs" },
    { ...source, id: "member", host_id: "other" }, { ...source, id: "foreign", cluster_id: "other" },
    { ...source, id: "offline", access: {} }, { ...source, id: "lvm", source: { iscsi: { mode: "shared_lvm" } } },
  ];
  const calls = [];
  const copy = mountUI(MigrateDiskModal, {
    disk: oneDiskVM.spec.disks[0], vm: oneDiskVM, blocker: "",
    ctx: { data: { storage }, api: async (...args) => {
      if (args[0].endsWith("/snapshots")) return [];
      calls.push(args);
      throw new Error("Timeout");
    } },
  });
  const confirmCopy = () => findNode(copy, n => n.props?.confirmLabel === "Migrate disk").props;
  assert.equal(confirmCopy().disabled, true);
  const destination = findNode(copy, n => n.props?.label === "Destination repository").props;
  assert.deepEqual(destination.data.map(d => d.value), ["local", "shared"]);
  destination.onChange("shared");
  copy.flush();
  assert.equal(confirmCopy().disabled, true, "waits for the snapshot list");
  await copy.settle();
  assert.equal(confirmCopy().disabled, false);
  await confirmCopy().onConfirm();
  await confirmCopy().onConfirm();
  assert.deepEqual(calls[0], ["vms/vm-1/disks/migrate", "POST", {
    request_id: calls[0][2].request_id, expected_revision: 1, disk_name: "app-1-disk1", storage_id: "shared",
  }]);
  assert.ok(calls[0][2].request_id);
  assert.deepEqual(calls[1], calls[0]);
  copy.unmount();

  // Snapshots block the migration before it is sent; the notice waits for success to give the disk's ID.
  const notices = [];
  const migrate = async (snapshots) => {
    const view = mountUI(MigrateDiskModal, {
      disk: oneDiskVM.spec.disks[0], vm: oneDiskVM, blocker: "", onClose() {},
      onNotify: (...args) => notices.push(args),
      ctx: { data: { storage }, reload: async () => {}, api: async (path) =>
        path.endsWith("/snapshots") ? snapshots ?? Promise.reject(new Error("offline")) : { vm_id: "vm-1", detached_id: "disk-id-1", operation: { id: "op-1" } } },
    });
    await view.settle();
    return view;
  };
  const held = await migrate([{ name: "before" }]);
  const heldConfirm = findNode(held, n => n.props?.confirmLabel === "Migrate disk").props;
  assert.equal(heldConfirm.disabled, true);
  assert.ok(held.nodes().some(n => textOf(n) === "app-1 has a snapshot. Delete it before migrating this disk."), "the reason is shown");
  held.unmount();
  const free = await migrate([]);
  findNode(free, n => n.props?.label === "Destination repository").props.onChange("shared");
  free.flush();
  await findNode(free, n => n.props?.confirmLabel === "Migrate disk").props.onConfirm();
  assert.match(notices[0][0], /app-1-disk1 of app-1/);
  assert.doesNotMatch(notices[0][0], /disk-id-1/);
  assert.match(notices[0][1].done, /disk-id-1/);
  free.unmount();
  const unread = await migrate(null);
  const noteOf = (view) => findNode(view, n => n.type?.name === "SnapshotCheckNote")?.props;
  assert.equal(noteOf(unread).count, "unknown");
  findNode(unread, n => n.props?.label === "Destination repository").props.onChange("shared");
  unread.flush();
  assert.equal(findNode(unread, n => n.props?.confirmLabel === "Migrate disk").props.disabled, false, "Core decides");
  unread.unmount();

  // Detach follows the same rule: blocked by snapshots, and said plainly when they cannot be read.
  for (const [rows, disabled, count] of [[[{ name: "a" }, { name: "b" }], true], [[], false, 0], [null, false, "unknown"]]) {
    const sent = [];
    const view = mountUI(DetachDiskModal, {
      disk: oneDiskVM.spec.disks[0], vm: oneDiskVM, repoName: "Local", savedDisks: oneDiskVM.spec.disks, mediaBootOrder: 0,
      onClose() {}, onNotify() {}, reload: async () => {},
      apiRef: { current: async (path) => {
        if (path.endsWith("/snapshots")) return rows ?? Promise.reject(new Error("offline"));
        sent.push(path);
        return {};
      } },
    });
    await view.settle();
    const confirm = findNode(view, n => n.props?.confirmLabel === "Detach disk").props;
    assert.equal(confirm.disabled, disabled);
    assert.equal(noteOf(view)?.count, count);
    assert.equal(view.nodes().some(n => textOf(n) === "app-1 has 2 snapshots. Delete them before detaching this disk."), disabled);
    await confirm.onConfirm();
    assert.equal(sent.length, disabled ? 0 : 1);
    view.unmount();
  }

  // Adding a new unsaved draft disk renders a red labeled "Remove" button.
  const newDiskBtn = findNode(view, (n) => textOf(n) === "New disk");
  assert.ok(newDiskBtn);
  newDiskBtn.props.onClick();
  view.flush();
  assert.equal(migrateButton(view).props.disabled, true);
  const removeBtn = findNode(view, (n) => n.props?.["aria-label"] === "Remove disk app-1-disk2");
  assert.ok(removeBtn, "Unsaved draft disk should render Remove button");
  assert.equal(textOf(removeBtn), "Remove");
  assert.equal(removeBtn.props.color, "red");
  view.unmount();

  // 0-disk VM shows empty state and allows saving hardware changes (with media_boot_order normalized to 1).
  const zeroDiskVM = { ...oneDiskVM, id: "vm-0", spec: { ...oneDiskVM.spec, disks: [] } };
  const zeroView = mountHardware(zeroDiskVM);
  assert.ok(findNode(zeroView, (n) => textOf(n) === "No disks attached."), "0-disk VM should render empty state");
  const saveBtn = findNode(zeroView, (n) => textOf(n) === "Save hardware changes");
  assert.equal(saveBtn.props.disabled, false);
  zeroView.unmount();

  // DetachDiskModal does NOT block detaching a 1-disk VM's only disk.
  const detachModal = mountUI(DetachDiskModal, {
    disk: oneDiskVM.spec.disks[0],
    onClose() {},
    vm: oneDiskVM,
    repoName: "Local",
    savedDisks: oneDiskVM.spec.disks,
    mediaBootOrder: 0,
    apiRef: { current: async () => ({}) },
    reload: async () => {},
    onNotify() {},
  });
  await detachModal.settle();
  const confirmModal = findNode(detachModal, (n) => n.props?.confirmLabel === "Detach disk");
  assert.ok(confirmModal);
  assert.equal(confirmModal.props.disabled, false);
  detachModal.unmount();

  // AttachDetachedDiskModal title is "Attach disk".
  const attachModal = mountUI(AttachDetachedDiskModal, {
    opened: true,
    onClose() {},
    vm: zeroDiskVM,
    master: host,
    clusterName: cluster.name,
    hostStorage: [repo],
    existingDisks: [],
    mediaBootOrder: 1,
    apiRef: { current: async () => ({ detached_disks: [] }) },
    reload: async () => {},
    onNotify() {},
  });
  assert.ok(findNode(attachModal, (n) => n.props?.title === "Attach disk"), "Modal title should be 'Attach disk'");
  attachModal.unmount();

  // Attaching leaves the firmware files kept with the disk, which only file storage has.
  const lvm = { ...repo, kind: "iscsi", source: { iscsi: { mode: "shared_lvm" } } };
  for (const [store, told] of [[repo, true], [lvm, false]]) {
    const picker = mountUI(AttachDetachedDiskModal, {
      opened: true, onClose() {}, vm: zeroDiskVM, master: host, clusterName: cluster.name, hostStorage: [store],
      existingDisks: [], mediaBootOrder: 1, reload: async () => {}, onNotify() {},
      apiRef: { current: async () => ({ detached_disks: [{ id: "0123456789abcdef", size_gib: 20, identity: "i", attachable: true }] }) },
    });
    await picker.settle();
    const note = () => picker.nodes().some((n) => textOf(n) === "The UEFI settings and TPM state kept with this disk stay in nex/detached.");
    assert.equal(note(), false, "nothing is chosen yet");
    findNode(picker, (n) => n.props?.["aria-label"] === "Detached disk").props.onChange("0123456789abcdef");
    picker.flush();
    assert.equal(note(), told);
    picker.unmount();
  }
}

// Creating a diskless VM requires support from both host and master.
{
  // Reduced motion makes the wizard's own timers short: answers continue at once, the finale takes 0.8 s.
  globalThis.matchMedia = (query) => ({ matches: query.includes("reduced-motion"), addEventListener() {}, removeEventListener() {} });
  const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const choices = (view, label) => findNode(view, (n) => n.props?.label === label && Array.isArray(n.props?.options))?.props;
  const proceed = (view) => { findNode(view, (n) => textOf(n) === "Continue").props.onClick(); view.flush(); };
  const title = (view) => findNode(view, (n) => n.props?.id === "gw-q-title")?.props.children;

  const host = makeHost();
  const posts = [];
  const ctx = {
    data: { sites: [], clusters: [cluster], hosts: [host], networks: [net], storage: [repo], vms: [], operations: [], media: [], bonds: [] },
    access: fullAccess,
    session: { username: "operator" },
    unavailable: false,
    reload: async () => {},
    onNotice() {},
    api: async (path, method, body) => {
      if (path === `clusters/${cluster.id}/members`) {
        return { authoritative: true, members: [{ host_id: host.id, maintenance: false }] };
      }
      if (path.startsWith("hosts?")) {
        return [host];
      }
      if (path === "vms" && method === "POST") {
        posts.push(body);
        return { vm_id: "vm-created", operation: { id: "op-1" } };
      }
      return {};
    },
  };

  const view = mountUI(CreateVMModal, { opened: true, onClose() {}, ctx, defaultClusterID: cluster.id });
  await view.settle();
  proceed(view); // Linux
  findNode(view, (n) => n.props?.["aria-label"] === "Machine name").props.onChange({ currentTarget: { value: "diskless-test" } });
  view.flush();
  proceed(view);
  choices(view, "Placement host").options[0].pick();
  view.flush();
  await view.settle();
  await wait(5);
  view.flush();
  assert.equal(title(view), "Start from an installer disc?", "picking a ready host continues by itself");
  proceed(view); // no installer
  proceed(view); // power
  const none = choices(view, "System disk size").options.find((o) => o.key === "none");
  assert.ok(none, "the space question offers No disk");
  none.pick();
  view.flush();
  assert.ok(findNode(view, (n) => textOf(n) === "No disks configured. You can add or attach a disk later in the VM Hardware tab."));
  assert.equal(findNode(view, (n) => textOf(n) === "Continue").props["aria-disabled"], undefined, "0 disks may continue");
  proceed(view); // space
  proceed(view); // network: the only network is chosen
  proceed(view); // anything else
  assert.ok(findNode(view, (n) => n.props?.["aria-label"] === "Disks: None. Change"), "the ticket prints None for 0 disks");
  const createBtn = findNode(view, (n) => textOf(n) === "Create VM");
  assert.equal(createBtn.props["aria-disabled"], undefined);
  createBtn.props.onClick();
  view.flush();
  await wait(400); // stamp
  view.flush();
  await wait(500); // tear, then the request
  view.flush();
  await view.settle();

  assert.equal(posts.length, 1);
  assert.deepEqual(posts[0].disks, []);
  assert.equal(posts[0].boot.media_boot_order, 1);
  view.unmount();
}

console.log("VM detached disk and 0-disk checks passed");
