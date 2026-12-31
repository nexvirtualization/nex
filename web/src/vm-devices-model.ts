// SPDX-License-Identifier: AGPL-3.0-only
// Pure PCI passthrough device bundle helpers.
import type { VMDevice } from "./managed";
import type { PCIDevice } from "./types";

export const hostBoundNote = "This VM uses physical devices of its host; remove them (VM must be stopped) before moving it.";

// A bundle is what Core says must be given away together; Core decides which can be, the editor only offers them.
export type Bundle = { key: string; members: PCIDevice[]; assignable: boolean; blocker: string; assignedVMID: string };

export const deviceName = (d: PCIDevice) => [d.vendor, d.device].filter(Boolean).join(" ") || `${d.vendor_id}:${d.device_id}`;

export function deviceBundles(pci: PCIDevice[]): Bundle[] {
  const byAddress = new Map(pci.map(d => [d.address, d]));
  const seen = new Set<string>();
  const out: Bundle[] = [];
  for (const d of pci) {
    if (seen.has(d.address)) continue;
    const members = (d.bundle?.length ? d.bundle : [d.address]).map(a => byAddress.get(a)).filter((m): m is PCIDevice => Boolean(m));
    members.forEach(m => seen.add(m.address));
    out.push({
      key: members.map(m => m.address).sort().join(" "),
      members,
      assignable: members.every(m => m.assignable),
      blocker: members.find(m => m.blocker)?.blocker || "",
      assignedVMID: members.find(m => m.assigned_vm_id)?.assigned_vm_id || "",
    });
  }
  return out;
}

export const bundleDevices = (b: Bundle): VMDevice[] => b.members.map(m => ({ address: m.address, vendor_id: m.vendor_id, device_id: m.device_id, name: deviceName(m) }));
export const bundleSelected = (b: Bundle, selected: VMDevice[]) => b.members.every(m => selected.some(s => s.address === m.address));

export function toggleBundle(selected: VMDevice[], b: Bundle, on: boolean): VMDevice[] {
  const addresses = new Set(b.members.map(m => m.address));
  const rest = selected.filter(s => !addresses.has(s.address));
  return on ? [...rest, ...bundleDevices(b)] : rest;
}

export function bundleChoice(b: Bundle, selected: VMDevice[], vmID: string): { disabled: boolean; reason: string } {
  if (bundleSelected(b, selected) || (vmID && b.assignedVMID === vmID)) return { disabled: false, reason: "" };
  if (b.assignedVMID) return { disabled: true, reason: "In use by another VM" };
  return b.assignable ? { disabled: false, reason: "" } : { disabled: true, reason: b.blocker || "Not assignable" };
}

export const unlistedDevices = (selected: VMDevice[], bundles: Bundle[]) =>
  selected.filter(s => !bundles.some(b => b.members.some(m => m.address === s.address)));

export const deviceType = (d: PCIDevice) => {
  const id = d.class_id.toLowerCase().replace(/^0x/, "");
  if (id.startsWith("03")) return "GPUs";
  if (id.startsWith("02")) return "Network adapters";
  if (id.startsWith("0c03")) return "USB controllers";
  return "Other PCI devices";
};

export const primaryDevice = (b: Bundle) => b.members.find(m => deviceType(m) === "GPUs") || b.members[0];

export const bundleMatches = (b: Bundle, search: string, type: string) =>
  (type === "All" || b.members.some(m => deviceType(m) === type)) &&
  b.members.some(m => [m.vendor, m.device, m.address, m.vendor_id, m.device_id, `${m.vendor_id}:${m.device_id}`].join(" ").toLowerCase().includes(search.trim().toLowerCase()));
