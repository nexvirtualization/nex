// SPDX-License-Identifier: AGPL-3.0-only
// Pure USB device passthrough types and helpers.

export type USBDeviceSelector = { vendor_id: string; product_id: string; serial?: string };
export type USBPortSelector = { controller: string; vendor_id: string; device_id: string; root_hub: string; ports: string };
export type VMUSBDevice = { id: string; name: string } & ({ device: USBDeviceSelector; port?: never } | { device?: never; port: USBPortSelector });
export type USBDevice = {
  device: USBDeviceSelector;
  port: USBPortSelector;
  name: string;
  bus: number;
  address: number;
  assignable: boolean;
  reason?: string;
  assigned_vm_id?: string;
  assigned_id?: string;
  assigned_application_id?: string;
  assigned_application_service?: string;
};
export type USBAssignment = { vm_id: string; id: string; status: "missing" | "ambiguous" | "blocked" | "reconnecting" | "unknown" | "connected"; reason?: string; observed_at: string };
export type HardwareUSB = { devices?: USBDevice[] | null; assignments?: USBAssignment[] | null; unavailable?: boolean; reason?: string };

export const usbRoute = (port: USBPortSelector) => `${port.controller} · ${port.root_hub} · ${port.ports}`;
export const usbSelector = (assignment: VMUSBDevice) =>
  assignment.device
    ? `This device · ${assignment.device.vendor_id}:${assignment.device.product_id}${assignment.device.serial ? ` · ${assignment.device.serial}` : " · no serial"}`
    : `This port · ${usbRoute(assignment.port)}`;
export const usbMatches = (device: USBDevice, search: string) =>
  [device.name, device.device.vendor_id, device.device.product_id, `${device.device.vendor_id}:${device.device.product_id}`, device.device.serial, usbRoute(device.port)]
    .join(" ")
    .toLowerCase()
    .includes(search.trim().toLowerCase());
export const usbSelected = (device: USBDevice, selected: VMUSBDevice[]) =>
  selected.some(assignment =>
    assignment.device
      ? assignment.device.vendor_id === device.device.vendor_id && assignment.device.product_id === device.device.product_id && (!assignment.device.serial || assignment.device.serial === device.device.serial)
      : Object.keys(device.port).every(key => assignment.port[key as keyof USBPortSelector] === device.port[key as keyof USBPortSelector]),
  );

export function usbChoice(device: USBDevice, vmID: string, vms: { id: string; name: string }[]) {
  const owner = device.assigned_vm_id && device.assigned_vm_id !== vmID ? `In use by VM ${vms.find(vm => vm.id === device.assigned_vm_id)?.name || device.assigned_vm_id}` : "";
  return [owner, !device.assignable ? device.reason || "Not assignable" : ""].filter(Boolean).join(" · ");
}

export function usbSelection(device: USBDevice, mode: "device" | "port"): VMUSBDevice {
  let name = "";
  for (const character of device.name || `${device.device.vendor_id}:${device.device.product_id}`) {
    if (new TextEncoder().encode(name + character).length > 160) break;
    name += character;
  }
  return mode === "device" ? { id: crypto.randomUUID(), name, device: { ...device.device } } : { id: crypto.randomUUID(), name, port: { ...device.port } };
}
