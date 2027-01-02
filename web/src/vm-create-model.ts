// SPDX-License-Identifier: AGPL-3.0-only
// Pure VM creation validation, CPU baseline, topology, disk-space, payload, and Create VM wizard
// draft helpers.
import type { Host, Media, Network, Storage, VMCPU, VMDevice } from "./managed";
import { sharedAccess } from "./shared-network";
import { diskProvisioningSupported, normalizeNewDisk, storageUsable } from "./storage-model";
import { duplicateNameIssue } from "./vm-draft";
import { hostDownReason } from "./vm-state";
import type { VMUSBDevice } from "./vm-usb";

const formatSize = (value: number) => {
  const [unit, name]: [number, string] =
    value > 0 && value < 1024 ** 2 ? [1024, "KiB"]
      : value > 0 && value < 1024 ** 3 ? [1024 ** 2, "MiB"]
        : value >= 1024 ** 4 ? [1024 ** 4, "TiB"]
          : [1024 ** 3, "GiB"];
  return `${(value / unit).toLocaleString(undefined, { maximumFractionDigits: 1 })} ${name}`;
};

export const describeNetwork = (n: Network) =>
  n.kind === "private"
    ? `Private network · MTU ${n.private?.mtu || "unknown"}`
    : n.kind === "shared"
      ? "Shared network"
      : n.kind === "network"
        ? `libvirt network ${n.source}`
        : n.uplink
          ? (n.vlan ? `VLAN ${n.vlan} on ${n.uplink}` : `Untagged on ${n.uplink}`)
          : `Existing bridge ${n.source}`;

// A bridge and a VLAN-0 network on one uplink are the same wire; list it once, keeping the one already chosen.
const networkWire = (n: Network) => n.uplink ? `${n.uplink}/${n.vlan || 0}` : n.id;
export const distinctNetworks = (list: Network[], keep = "") =>
  list.filter(n => (list.find(m => m.id === keep && networkWire(m) === networkWire(n)) ?? list.find(m => networkWire(m) === networkWire(n))) === n);

export const readyHost = (h: Host) => !h.revoked && h.connection === "fresh";
export type PlacementState = { maintenance?: boolean; reason?: string };

// Maintenance belongs to the cluster master. A fresh host inventory by itself is not enough to
// offer it as a VM target until that authoritative observation is available.
export function placementBlocker(h: Host, state?: PlacementState): string {
  if (!readyHost(h)) return hostDownReason(h);
  if (!state) return "Checking the cluster master's maintenance report.";
  if (state.reason) return state.reason;
  return state.maintenance ? "This host is in maintenance and can't take new VMs." : "";
}

/** Cluster VLAN usable on a host when registered there, or when the master reported member apply. A
 * shared network needs the host to be included, with its bridge checked. */
export const networkUsable = (n: Network, hostID: string, hosts: Host[] = []) => {
  if (n.status !== "succeeded") return false;
  if (n.kind === "private") {
    const master = hosts.find(h => h.id === n.host_id);
    const target = hosts.find(h => h.id === hostID);
    const membership = master?.inventory?.managed?.membership;
    if (!master || !target || !readyHost(master) || !readyHost(target) || membership?.master_host_id !== master.id || membership.cluster_id !== n.cluster_id) return false;
    return n.member_access?.some(a => a.host_id === hostID && a.network_id === n.id && a.generation === n.generation && a.membership_generation === membership.generation && (a.state === "ready" || a.state === "degraded") && a.policy_verified && Boolean(a.endpoint_digest) && a.effective_mtu === n.private?.mtu) === true;
  }
  if (n.kind === "shared") {
    const access = sharedAccess(n, hostID, hosts);
    return Boolean(access && !access.error);
  }
  if (n.kind !== "vlan") return n.host_id === hostID;
  if (n.host_id === hostID) return true;
  return n.member_access?.some(a => a.host_id === hostID && a.uplink_present && !a.error && !!a.bridge) === true;
};

/** ISO usable on a host when on that host's storage, or on shared storage accessible to that host. */
export const mediaUsable = (m: Media, hostID: string, storage: Storage[]) => {
  if (m.status !== "succeeded") return false;
  if (m.host_id === hostID) return true;
  const repo = storage.find(s => s.id === m.storage_id);
  if (!repo || (repo.kind !== "nfs" && repo.kind !== "smb")) return false;
  if (repo.host_id === hostID) return true;
  return repo.member_access?.some(a => a.host_id === hostID && a.readable && !a.error) === true;
};

export type DiskRow = { storage_id: string; name: string; size_gib: number; bus: string; thin: boolean; boot_order: number; cache?: string };
export type NICRow = { id?: string; network_id: string; model: string; mac: string; mtu: number; disable_rx_checksum_offload?: boolean };
export type BootRow = { firmware: string; machine: string; media_boot_order: number; secure_boot: string; tpm: string };

export type VMDraft = {
  host_id: string;
  name: string;
  description: string;
  guest_os: string;
  cpu: VMCPU;
  /** The hosts left out of the cluster CPU baseline the CPU came from, and its membership generation. Never sent. */
  left_out?: string[];
  left_out_generation?: number;
  memory: { mode: string; size_mib: number };
  disks: DiskRow[];
  nics: NICRow[];
  boot: BootRow;
  media_id: string;
  drivers_media_id: string;
  start_after_create: boolean;
  autostart: boolean;
  devices: VMDevice[];
  usb_devices: VMUSBDevice[];
};

export const guestNames: Record<string, string> = { linux: "Linux", windows: "Windows", other: "Other" };
export const busNames: Record<string, string> = { virtio: "VirtIO", sata: "SATA", scsi: "SCSI" };
export const cacheNames: Record<string, string> = {
  none: "No cache (recommended)",
  directsync: "Direct sync",
  writethrough: "Write through",
  writeback: "Write back",
  unsafe: "Write back (unsafe)",
};
export const cacheHelp: Record<string, string> = {
  none: "Reads and writes go straight to the disk.",
  directsync: "Like No cache, and every write waits for the disk. Safest, slowest.",
  writethrough: "The host caches reads; every write waits for the disk.",
  writeback: "The host caches reads and writes. Fast, uses host memory, and benchmarks look faster than the disk.",
  unsafe: "Ignores the guest's requests to save to disk. A host crash or power loss can corrupt the VM's disk. For throwaway VMs only.",
};
/** What each mode does and when to pick it, for the info icon beside each option. */
export const cacheTips: Record<string, string> = {
  none: "Skips the host's memory. Best for most VMs.",
  directsync: "Every write waits for the disk. Safest, slowest. For databases.",
  writethrough: "Host caches reads; writes wait for the disk.",
  writeback: "Host caches reads and writes. Fast, uses host memory.",
  unsafe: "Can corrupt the disk on a host crash. Test VMs only.",
};
/** A disk saved before cache settings existed has no mode; it behaves as Write back. */
export const legacyCacheLabel = "Write back (before cache settings)";
export const cacheLabel = (cache?: string) => (cache && cacheNames[cache]) || legacyCacheLabel;
export const adapterNames: Record<string, string> = {
  virtio: "VirtIO (paravirtualised)",
  e1000: "Intel E1000",
  e1000e: "Intel E1000E",
  rtl8139: "Realtek RTL8139",
  vmxnet3: "vmxnet3 adapter",
};
export const adapterNotes: Record<string, string> = {
  virtio: "Fastest and lowest host CPU. The guest needs a VirtIO driver: built into Linux, and on Windows supplied by the guest tools.",
  e1000: "Emulates an Intel gigabit card almost every operating system already has a driver for. Slower and more host CPU than VirtIO; use it when a guest or installer cannot see a VirtIO adapter.",
  e1000e: "Emulates a newer Intel gigabit card. Same purpose as E1000, for guests that expect the later model.",
  rtl8139: "Emulates a 100 Mbit Realtek card for guests too old to have a gigabit driver. The 100 Mbit limit is the emulated hardware, not a setting.",
  vmxnet3: "A paravirtualised adapter for guests that already have vmxnet3 drivers. Prefer VirtIO for anything else.",
};
export const cpuNames: Record<string, string> = { "host-passthrough": "Host passthrough", "host-model": "Host model", max: "Maximum host CPU" };
export const obsoleteCPU = (model: string) => /^(486|pentium[23]?|coreduo|core2duo|n270|athlon|phenom|kvm32|kvm64|qemu32)(-v\d+)?$/.test(model);
export const cpuName = (model: string) => cpuNames[model] || `QEMU model · ${model}`;

export function availableBaseline(h?: Host) {
  const baseline = h?.inventory?.cpu_baseline;
  return h && readyHost(h) && baseline?.model && baseline.machine && !baseline.error ? baseline : undefined;
}

export function baselineUnavailable(h?: Host): string {
  if (!h) return "";
  return availableBaseline(h) ? "" : h?.inventory?.cpu_baseline?.error || "Cluster CPU baseline unavailable. Wait for every host to report, or choose a CPU model.";
}

export const fixedCPU = (cpu: VMCPU) => cpu.features != null;

export function recommendedCPU(cpu: VMCPU, machine: string | undefined, host?: Host): boolean {
  const baseline = availableBaseline(host);
  const signature = (features: NonNullable<VMCPU["features"]>) => features.map(f => `${f.policy}:${f.name}`).sort().join(",");
  return Boolean(
    baseline
      && cpu.model === baseline.model
      && (machine || "q35") === baseline.machine
      && cpu.features
      && signature(cpu.features) === signature(baseline.features || [])
      && (cpu.vendor_id || "") === (baseline.vendor_id || ""),
  );
}

/** Names the hosts Nex could not check for the baseline this VM's CPU came from. A reopened draft goes by the current report. */
export function leftOutWarning(draft: VMDraft, h?: Host): string {
  const names = fixedCPU(draft.cpu) ? draft.left_out ?? availableBaseline(h)?.excluded_members ?? [] : [];
  if (!names.length) return "";
  const list = names.length === 1 ? names[0] : `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
  return `This VM may not run on ${list}, which Nex couldn't check. Bring every host online first.`;
}

export function selectCPU(cpu: VMCPU, selection: string, h?: Host): VMCPU {
  if (selection === "__saved-baseline") return cpu;
  const next = { ...cpu, limit: undefined, keep: undefined };
  if (next.nested && selection !== "host-passthrough") next.nested = false;
  if (selection === "__cluster-baseline") {
    const baseline = availableBaseline(h);
    return baseline
      ? { ...next, model: baseline.model, features: (baseline.features || []).map(f => ({ ...f })), vendor_id: baseline.vendor_id }
      : { ...next, model: "", features: undefined, vendor_id: undefined };
  }
  const genericCPU = /^qemu64(?:-v[1-9][0-9]*)?$/.test(selection);
  const fixedVendor = genericCPU ? availableBaseline(h)?.vendor_id : undefined;
  return { ...next, model: selection, features: undefined, vendor_id: fixedVendor };
}

export function selectNested(cpu: VMCPU, nested: boolean | undefined, h?: Host): VMCPU {
  if (nested === undefined) {
    const { nested: _, ...rest } = cpu;
    return rest;
  }
  const next = nested ? selectCPU(cpu, "host-passthrough", h) : cpu;
  return { ...next, nested };
}

export const nestedHelp = "Lets this VM run its own VMs. Uses the Host passthrough CPU.";

export function cpuSelectionIssue(cpu: VMCPU): string {
  if (!cpu.model) return "Choose the cluster CPU baseline or a CPU model.";
  return "";
}

export const cpuMigrationHelp = "The recommended CPU runs on every host Nex could check. If you add hosts later, Nex adjusts it to suit them the next time you shut the VM down and start it with every host online. If you later mix Intel and AMD hosts, choose Cluster CPU baseline again to move it live between them.";

export const driversDriveReady = (h?: Host) => Boolean(h && !h.revoked && h.connection === "fresh");
export const defaultTPM = (guestOS: string) => guestOS === "windows" ? "2.0" : "none";

export function defaultDriversMedia(guestOS: string, media: Media[], installMediaID = ""): string {
  if (guestOS !== "windows") return "";
  const match = media.find(m => m.id !== installMediaID && /^virtio-win/i.test(m.name));
  return match?.id || "";
}

export function nextDriversMedia(current: string, fromOS: string, toOS: string, media: Media[], installMediaID: string, ready: boolean): string {
  if (!ready) return "";
  return !current || current === defaultDriversMedia(fromOS, media, installMediaID) ? defaultDriversMedia(toOS, media, installMediaID) : current;
}

export function effectiveBoot<T extends { firmware: string; secure_boot: string; tpm: string }>(boot: T): T {
  return boot.firmware === "uefi" ? boot : { ...boot, secure_boot: "", tpm: "none" };
}

export const secureBootText = (boot: { firmware: string; secure_boot?: string }) =>
  boot.firmware !== "uefi" ? "Not available · BIOS firmware has no Secure Boot"
    : boot.secure_boot === "off" ? "Off · unsigned boot media and drivers are allowed"
      : "On · the firmware runs only signed boot software";

export const tpmText = (boot: { tpm?: string }) =>
  boot.tpm === "2.0" ? "TPM 2.0 · emulated device in this VM" : "None";

export const wholeMiB = <M extends { size_mib: number }>(m: M): M => ({ ...m, size_mib: Math.round(m.size_mib) });
const whole = (v: number) => Number.isNaN(v) ? 0 : v;

export const createPayload = (draft: VMDraft, clusterID: string, driversReady: boolean) => {
  const boot = effectiveBoot(draft.boot);
  const { left_out: _leftOut, left_out_generation: _leftOutGen, ...rest } = draft;
  return {
    ...rest,
    memory: wholeMiB(draft.memory),
    drivers_media_id: driversReady ? draft.drivers_media_id : "",
    boot:
      draft.disks.length === 0 && !(boot.media_boot_order > 0)
        ? { ...boot, media_boot_order: 1 }
        : boot,
    devices: draft.devices.length ? draft.devices : undefined,
    usb_devices: draft.usb_devices?.length ? draft.usb_devices : undefined,
    cluster_id: clusterID,
  };
};

export function applyTopology(cpu: VMDraft["cpu"], field: "sockets" | "cores" | "threads", raw: number): VMDraft["cpu"] {
  const v = whole(raw);
  if (v < 1) return { ...cpu, sockets: 0, cores: 0, threads: 0 };
  let { sockets, cores, threads } = cpu;
  if (!sockets && !cores && !threads) {
    sockets = 1;
    cores = cpu.count || 1;
    threads = 1;
  }
  return { ...cpu, sockets, cores, threads, [field]: v };
}

export function topologyIssue(cpu: VMDraft["cpu"]): string {
  const { count, sockets, cores, threads } = cpu;
  if (!Number.isInteger(count) || count < 1) return "Virtual CPUs must be a whole number of at least 1.";
  if (!(sockets || cores || threads)) return "";
  if (sockets < 1 || cores < 1 || threads < 1) {
    return "Set sockets, cores and threads together, or clear any of them for the default.";
  }
  if (sockets * cores * threads !== count) {
    return `Sockets × cores × threads must equal ${count || "the"} vCPU${count === 1 ? "" : "s"}; ${sockets} × ${cores} × ${threads} = ${sockets * cores * threads}.`;
  }
  return "";
}

const storageAccess = (s: Storage | undefined, hostID: string) =>
  s?.kind === "zfs" && s.zfs_provisioned ? s.zfs_host_access?.find(a => a.host_id === hostID) : s?.access;
export const storageFree = (s: Storage | undefined, hostID: string) => storageAccess(s, hostID)?.available_bytes;

export function diskSpace(disks: DiskRow[], storage: Storage[], hostID: string): { error: string; warning: string } {
  const out = { error: [] as string[], warning: [] as string[] };
  for (const s of storage) {
    const mine = disks.filter(d => d.storage_id === s.id);
    const free = storageFree(s, hostID);
    if (!mine.length || free === undefined) continue;
    const gib = (list: DiskRow[]) => list.reduce((sum, d) => sum + (d.size_gib || 0), 0) * 1024 ** 3;
    const total = storageAccess(s, hostID)?.total_bytes;
    const thick = gib(mine.filter(d => !d.thin));
    if (thick > free) out.error.push(`${s.name} has ${formatSize(free)} free; its thick disks need ${formatSize(thick)} allocated now.`);
    else if (gib(mine) > free) out.warning.push(`${s.name} has ${formatSize(free)} free, less than the ${formatSize(gib(mine))} of disks placed on it. Thin disks can fill it.`);
    else if (total && free / total < 0.05) out.warning.push(`${s.name} is ${Math.round((1 - free / total) * 100)}% full (${formatSize(free)} free).`);
  }
  return { error: out.error.join(" "), warning: out.warning.join(" ") };
}

export function vmNameIssue(name: string): string {
  if (!name.trim()) return "Enter a VM name.";
  if (new TextEncoder().encode(name).length > 200) return "Use at most 200 UTF-8 bytes for the VM name.";
  if (/[\/\u0000-\u001f\u007f-\u009f\ufffe\uffff]/u.test(name)) return "VM names cannot contain slashes or control characters.";
  return "";
}

export function autoDiskName(_cluster: string, vm: string, index: number) {
  const base = (vm || "").toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^[^a-z0-9]+/, "")
    .replace(/[-._]+$/, "")
    .slice(0, 56);
  return base ? `${base}-disk${index + 1}` : `disk${index + 1}`;
}

// Wizard drafts, options and validation

const MAC_PATTERN = /^[0-9a-f][02468ace](:[0-9a-f]{2}){5}$/;

export function blankDraft(): VMDraft {
  return {
    host_id: "",
    name: "",
    description: "",
    guest_os: "linux",
    cpu: { count: 2, sockets: 0, cores: 0, threads: 0, model: "host-passthrough", nested: false },
    memory: { mode: "dedicated", size_mib: 2048 },
    disks: [{ storage_id: "", name: "disk1", size_gib: 20, bus: "virtio", thin: true, boot_order: 1, cache: "none" }],
    nics: [],
    boot: { firmware: "uefi", machine: "", media_boot_order: 0, secure_boot: "on", tpm: "none" },
    media_id: "",
    drivers_media_id: "",
    start_after_create: false,
    autostart: false,
    devices: [],
    usb_devices: [],
  };
}

/** The install disc boots first, then the disks in order. A VM without disks boots its disc. */
export function renumberBoot(d: VMDraft): VMDraft {
  const keys = d.disks.map((_, i) => `disk-${i}`);
  if (d.media_id) keys.unshift("media");
  const mediaBootOrder = d.disks.length === 0 ? 1 : d.media_id ? keys.indexOf("media") + 1 : 0;
  return {
    ...d,
    disks: d.disks.map((disk, i) => ({ ...disk, boot_order: keys.indexOf(`disk-${i}`) + 1 })),
    boot: { ...d.boot, media_boot_order: mediaBootOrder },
  };
}

/** One cluster's registrations, as the wizard reads them. */
export type ClusterResources = { hosts: Host[]; storage: Storage[]; networks: Network[]; media: Media[] };

/** What a placement host can use: storage it reaches, networks verified on it, and discs it can read. */
export function hostResources(c: ClusterResources, hostID: string) {
  return {
    storage: c.storage.filter(s => storageUsable(s, hostID)),
    networks: distinctNetworks(
      c.networks
        .filter(n => networkUsable(n, hostID, c.hosts))
        .sort((a, b) => (a.vlan || 0) - (b.vlan || 0) || a.name.localeCompare(b.name)),
    ),
    media: c.media.filter(m => mediaUsable(m, hostID, c.storage)),
  };
}

/** Place the draft on a host. Choices the host cannot serve are cleared, and interfaces on networks
 *  it lacks are dropped. Storage defaults, and a VM with no interface joins a network, only when
 *  exactly one is usable. */
export function withHost(draft: VMDraft, hostID: string, c: ClusterResources): VMDraft {
  const usable = hostResources(c, hostID);
  return renumberBoot({
    ...draft,
    host_id: hostID,
    media_id: usable.media.some(m => m.id === draft.media_id) ? draft.media_id : "",
    drivers_media_id: nextDriversMedia("", draft.guest_os, draft.guest_os, usable.media, "", driversDriveReady(c.hosts.find(h => h.id === hostID))),
    disks: draft.disks.map(d => {
      const sid = d.storage_id && usable.storage.some(s => s.id === d.storage_id) ? d.storage_id
        : usable.storage.length === 1 ? usable.storage[0].id : "";
      return normalizeNewDisk({ ...d, storage_id: sid }, usable.storage.find(s => s.id === sid));
    }),
    nics: nicsFor(draft.nics, usable.networks),
  });
}

function nicsFor(nics: NICRow[], networks: Network[]): NICRow[] {
  const kept = nics.filter(n => networks.some(x => x.id === n.network_id));
  return kept.length || networks.length !== 1 ? kept : [{ network_id: networks[0].id, model: "virtio", mac: "", mtu: 0 }];
}

function sameExcluded(a?: string[], b?: string[]): boolean {
  if (!a || !b || a.length !== b.length) return false;
  return a.every((name, i) => name === b[i]);
}

/** The CPU for the host's latest report: its cluster baseline, which changes as hosts come and go, unless the operator chose another CPU. */
export function withHostCPU(draft: VMDraft, host: Host, cpuChosen: boolean): VMDraft {
  if (draft.host_id !== host.id) return draft;
  const baseline = availableBaseline(host);
  if (!fixedCPU(draft.cpu)) {
    if (cpuChosen) return draft;
    if (!baseline) {
      const alreadyHostModel =
        draft.cpu.model === "host-model"
        && !draft.cpu.vendor_id
        && !draft.cpu.limit
        && !draft.cpu.keep
        && draft.left_out === undefined
        && draft.left_out_generation === undefined;
      return alreadyHostModel ? draft : withCPUModel(draft, "host-model", host);
    }
    return withCPUModel(draft, "__cluster-baseline", host);
  }
  if (!baseline) return draft;
  const membershipChanged =
    draft.left_out_generation !== undefined
    && baseline.generation !== undefined
    && baseline.generation > draft.left_out_generation;
  if (!membershipChanged) {
    // A newer report in the same membership that leaves out a host this CPU covers does not replace it.
    const currentExcluded = draft.left_out ?? [];
    const baselineCoversCurrentCPU = (baseline.excluded_members ?? []).every((name) => currentExcluded.includes(name));
    if (!baselineCoversCurrentCPU) return draft;
  }
  const nextExcluded = baseline.excluded_members ?? [];
  if (
    recommendedCPU(draft.cpu, draft.boot.machine, host)
    && draft.boot.machine === baseline.machine
    && sameExcluded(draft.left_out, nextExcluded)
    && draft.left_out_generation === baseline.generation
  ) {
    return draft;
  }
  return withCPUModel(draft, "__cluster-baseline", host);
}

/** Rename the VM; automatically named disks follow the name. */
export function withName(draft: VMDraft, name: string, clusterName: string): VMDraft {
  return renumberBoot({
    ...draft,
    name,
    disks: draft.disks.map((d, i) =>
      d.name === autoDiskName(clusterName, draft.name, i) || d.name === "disk1" ? { ...d, name: autoDiskName(clusterName, name, i) } : d),
  });
}

export function withGuestOS(draft: VMDraft, guestOS: string, media: Media[], driversReady: boolean, tpmChosen: boolean): VMDraft {
  return renumberBoot({
    ...draft,
    guest_os: guestOS,
    drivers_media_id: nextDriversMedia(draft.drivers_media_id, draft.guest_os, guestOS, media, draft.media_id, driversReady),
    boot: tpmChosen ? draft.boot : { ...draft.boot, tpm: defaultTPM(guestOS) },
  });
}

export function withMedia(draft: VMDraft, mediaID: string): VMDraft {
  return renumberBoot({ ...draft, media_id: mediaID, drivers_media_id: mediaID && mediaID === draft.drivers_media_id ? "" : draft.drivers_media_id });
}

/** Add a disk with the next free automatic name, on the only usable storage when there is just one. */
export function withDisk(draft: VMDraft, usableStorage: Storage[], clusterName: string): VMDraft {
  let n = draft.disks.length;
  while (draft.disks.some(d => d.name === autoDiskName(clusterName, draft.name, n))) n++;
  const store = usableStorage.length === 1 ? usableStorage[0] : undefined;
  const disk = normalizeNewDisk(
    { storage_id: store?.id ?? "", name: autoDiskName(clusterName, draft.name, n), size_gib: 20, bus: "virtio", thin: true, boot_order: 0, cache: "none" },
    store,
  );
  return renumberBoot({ ...draft, disks: [...draft.disks, disk] });
}

/** Change one disk; moving it to other storage keeps a provisioning mode that storage supports. */
export function updateDisk(draft: VMDraft, index: number, patch: Partial<DiskRow>, storage: Storage[]): VMDraft {
  return {
    ...draft,
    disks: draft.disks.map((d, i) => {
      if (i !== index) return d;
      const next = { ...d, ...patch };
      return patch.storage_id !== undefined ? normalizeNewDisk(next, storage.find(s => s.id === patch.storage_id)) : next;
    }),
  };
}

export function removeDisk(draft: VMDraft, index: number): VMDraft {
  return renumberBoot({ ...draft, disks: draft.disks.filter((_, i) => i !== index) });
}

export function updateNIC(draft: VMDraft, index: number, patch: Partial<NICRow>): VMDraft {
  return { ...draft, nics: draft.nics.map((n, i) => (i === index ? { ...n, ...patch } : n)) };
}

/** Networks are a multiple choice: each chosen network is one interface, in the order picked. */
export function toggleNetwork(draft: VMDraft, networkID: string): VMDraft {
  return draft.nics.some(n => n.network_id === networkID)
    ? { ...draft, nics: draft.nics.filter(n => n.network_id !== networkID) }
    : { ...draft, nics: [...draft.nics, { network_id: networkID, model: "virtio", mac: "", mtu: 0 }] };
}

/** Core accepts at most this many disks and network interfaces on a VM. */
export const MAX_DEVICES = 8;

export type CPUChoice = { value: string; label: string; disabled?: boolean };

/** Creation drafts keep (Recommended) on a baseline-derived CPU even if a host goes offline (the hardware editor uses recommendedCPU against the current baseline). */
export function cpuChoices(draft: VMDraft, host?: Host): CPUChoice[] {
  const baseline = availableBaseline(host);
  const onBaseline = fixedCPU(draft.cpu);
  const options: CPUChoice[] = [];
  if (onBaseline) options.push({ value: "__saved-baseline", label: `${draft.cpu.model} (Recommended)` });
  if (host) {
    options.push({
      value: "__cluster-baseline",
      label: baseline ? `Cluster CPU baseline · ${baseline.model}${onBaseline ? "" : " (Recommended)"}` : "Cluster CPU baseline · unavailable",
      disabled: !baseline,
    });
  }
  options.push({ value: "host-passthrough", label: "Host passthrough" }, { value: "host-model", label: "Host model" });
  for (const model of host?.inventory?.cpu_models ?? []) {
    if (model !== "host-passthrough" && model !== "host-model") options.push({ value: model, label: cpuName(model) });
  }
  return options;
}

export function withCPUModel(draft: VMDraft, value: string, host?: Host): VMDraft {
  if (value === "__saved-baseline") return draft;
  const baseline = availableBaseline(host);
  const useBaseline = value === "__cluster-baseline" && Boolean(baseline);
  return {
    ...draft,
    cpu: selectCPU(draft.cpu, value, host),
    left_out: useBaseline ? (baseline!.excluded_members ?? []) : undefined,
    left_out_generation: useBaseline ? baseline!.generation : undefined,
    ...(useBaseline ? { boot: { ...draft.boot, machine: baseline!.machine } } : {}),
  };
}

export function hostLimits(host?: Host) {
  const maxMiB = Math.min(host?.inventory ? Math.floor(host.inventory.memory_bytes / 1024 ** 2) : 262144, 262144);
  return { maxCPUs: Math.min(host?.inventory?.cpu_count || 64, 64), maxMiB, maxGiB: Math.floor(maxMiB / 102.4) / 10 };
}

/** Each cluster host with why it cannot take a new VM, and the vCPU and memory its VMs do not yet claim. */
export function hostChoices(hosts: Host[], vms: { host_id?: string; spec?: { cpu: { count: number }; memory: { size_mib: number } } }[], placement: Record<string, PlacementState> | null) {
  return hosts.map(host => {
    const mine = vms.filter(v => v.host_id === host.id);
    return {
      host,
      blocker: placementBlocker(host, placement?.[host.id]),
      freeCPUs: Math.max(0, (host.inventory?.cpu_count ?? 0) - mine.reduce((sum, v) => sum + (v.spec?.cpu.count ?? 0), 0)),
      totalCPUs: host.inventory?.cpu_count ?? 0,
      freeBytes: Math.max(0, (host.inventory?.memory_bytes ?? 0) - mine.reduce((sum, v) => sum + (v.spec?.memory.size_mib ?? 0), 0) * 1024 ** 2),
      totalBytes: host.inventory?.memory_bytes ?? 0,
    };
  });
}

const NAME_SEEDS = ["web", "app", "files", "lab", "media", "dev"];

/** A friendly name nobody in the cluster uses yet: the seed after the current one, numbered web-01, web-02… */
export function suggestName(current: string, taken: string[]): string {
  const seed = NAME_SEEDS[(NAME_SEEDS.indexOf(current.split("-")[0]) + 1) % NAME_SEEDS.length];
  let n = 1;
  while (taken.includes(`${seed}-${String(n).padStart(2, "0")}`)) n++;
  return `${seed}-${String(n).padStart(2, "0")}`;
}

const driverDisc = (m: Media) => /^virtio-win/i.test(m.name);

/** Install discs sorted by name and filtered by a search, with driver discs grouped apart. */
export function discGroups(media: Media[], query: string) {
  const q = query.trim().toLowerCase();
  const match = [...media].sort((a, b) => a.name.localeCompare(b.name)).filter(m => !q || m.name.toLowerCase().includes(q));
  return [
    { label: "Installers", items: match.filter(m => !driverDisc(m)) },
    { label: "Driver discs", items: match.filter(driverDisc) },
  ].filter(g => g.items.length);
}

export type CreateChecks = {
  clusterID: string;
  clusterName: string;
  vms: { name: string; host_id?: string; status?: string }[];
  storage: Storage[];
  usableNetworks: Network[];
  /** The selected host: its full inventory once reported, else the summary. */
  host?: Host;
  summaryHost?: Host;
  placement: Record<string, PlacementState> | null;
  placementLoading: boolean;
  inventory: { loading: boolean; error?: string };
};

/** Every rule the wizard enforces, with the question that owns it. `first` is the first blocking issue. */
export function createIssues(draft: VMDraft, c: CreateChecks) {
  const name = vmNameIssue(draft.name) || duplicateNameIssue(draft.name, draft.host_id, c.vms);
  const host = !c.clusterID ? "Select a cluster."
    : !c.host ? (c.placementLoading ? "Checking eligible cluster hosts…" : "Select an eligible placement host.")
      : placementBlocker(c.summaryHost ?? c.host, c.placement?.[c.host.id])
        || (c.inventory.loading ? "Reading the host's CPU details…" : c.inventory.error || "");
  const cpuModel = cpuSelectionIssue(draft.cpu);
  const topology = topologyIssue(draft.cpu);
  const { maxCPUs, maxMiB, maxGiB } = hostLimits(c.host);
  const vcpus = topologyIssue({ ...draft.cpu, sockets: 0, cores: 0, threads: 0 })
    || (draft.cpu.count > maxCPUs ? `Virtual CPUs cannot exceed ${maxCPUs} on this host.` : "");
  const memoryMiB = wholeMiB(draft.memory).size_mib;
  const memory = !(memoryMiB >= 512) ? "Memory must be at least 0.5 GiB."
    : memoryMiB > maxMiB ? `Memory cannot exceed ${maxGiB} GiB reported by this host.` : "";

  const usableStorage = c.storage.filter(s => storageUsable(s, draft.host_id));
  const space = diskSpace(draft.disks, c.storage, draft.host_id);
  const missingStorage = draft.disks.findIndex(d => !d.storage_id);
  const names = draft.disks.map(d => d.name);
  const storage = missingStorage >= 0 ? `Select a storage repository for Disk ${missingStorage + 1}.` : "";
  const diskNames = names.some((n, i) => names.indexOf(n) !== i) ? "Disk names must be unique within this VM." : "";
  const sizes = draft.disks.some(d => !(d.size_gib >= 1 && d.size_gib <= 2048)) ? "Disk sizes must be from 1 to 2048 GiB." : "";
  const provisioning = draft.disks.some(d => !diskProvisioningSupported(usableStorage.find(s => s.id === d.storage_id), d.thin))
    ? "Select VM-ready storage and a supported provisioning mode for every disk." : "";
  const diskSetup = storage || sizes || provisioning || space.error;

  const macs = draft.nics.map(n => n.mac).filter(Boolean);
  const missingNetwork = draft.nics.findIndex(n => !c.usableNetworks.some(network => network.id === n.network_id));
  const network = missingNetwork >= 0 ? `Select a network for Interface ${missingNetwork + 1}, or remove it.`
    : macs.some(m => !MAC_PATTERN.test(m)) ? "Manual MAC must be six lower-case hex octets separated by colons (unicast)."
      : macs.includes("00:00:00:00:00:00") ? "00:00:00:00:00:00 is not a valid MAC address."
        : macs.some((m, i) => macs.indexOf(m) !== i) ? "MAC addresses must be unique within this VM." : "";

  return {
    name, host, cpuModel, topology, vcpus, memory, network, diskNames,
    /** Disk issues the size and storage question owns; disk names belong to the last question. */
    diskSetup,
    diskWarning: space.warning,
    /** In question order, so Fix it opens the question that owns this message. */
    first: name || host || vcpus || memory || diskSetup || network || topology || cpuModel || diskNames,
  };
}

export type CreateIssues = ReturnType<typeof createIssues>;
export type CreateStep = "cluster" | "os" | "name" | "host" | "media" | "power" | "space" | "extras" | "network" | "tune" | "review";

/** The questions asked, in order. The cluster question appears only when there is a choice, and the
 *  follow-up only for Windows (its extras) or when an installer disc sets the boot order. */
export function createSteps(manyClusters: boolean, draft: VMDraft): CreateStep[] {
  const all: CreateStep[] = ["cluster", "os", "name", "host", "media", "power", "space", "extras", "network", "tune", "review"];
  return all.filter(s => (s !== "cluster" || manyClusters) && (s !== "extras" || draft.guest_os === "windows" || Boolean(draft.media_id)));
}

/** The issue that keeps a question from continuing. */
export function stepIssue(step: CreateStep, i: CreateIssues): string {
  switch (step) {
    case "name": return i.name;
    case "host": return i.host;
    case "power": return i.vcpus || i.memory;
    case "space": return i.diskSetup;
    case "network": return i.network;
    case "tune": return i.topology || i.cpuModel || i.diskNames;
    case "review": return i.first;
    default: return "";
  }
}

/** The question where the first blocking issue is fixed. */
export function issueStep(i: CreateIssues): CreateStep {
  return (["name", "host", "power", "space", "network", "tune"] as const).find(s => stepIssue(s, i)) ?? "review";
}
