// SPDX-License-Identifier: AGPL-3.0-only
// Pure VM edit validation and payload helpers.
import type { Host, Storage, VM, VMDevice, VMSpec } from "./managed";
import { autoDiskName, effectiveBoot, wholeMiB, type DiskRow, type NICRow } from "./vm-create-model";
import { hostDownReason } from "./vm-state";
import type { VMUSBDevice } from "./vm-usb";

export type DetachedDisk = {
  id: string;
  size_gib: number;
  identity: string;
  attachable: boolean;
  reason?: string;
};

const DISK_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;

export type VMEditDraft = {
  name: string;
  description: string;
  guest_os: string;
  cpu: VMSpec["cpu"];
  memory: VMSpec["memory"];
  disks: DiskRow[];
  nics: NICRow[];
  boot: VMSpec["boot"] & { secure_boot: string; tpm: string };
  media_id: string;
  drivers_media_id: string;
  autostart: boolean;
  tags: string[];
  devices: VMDevice[];
  usb_devices: VMUSBDevice[];
};

export function draftOf(vm: VM): VMEditDraft {
  const spec = vm.spec!;
  return {
    name: vm.name,
    description: spec.description,
    guest_os: spec.guest_os || "other",
    cpu: { ...spec.cpu },
    memory: { ...spec.memory },
    disks: (spec.disks || []).map(d => ({ ...d })),
    nics: (spec.nics || []).map(n => ({ ...n, mtu: n.mtu || 0 })),
    boot: { ...spec.boot, secure_boot: spec.boot.secure_boot || (spec.boot.firmware === "uefi" ? "on" : ""), tpm: spec.boot.tpm || "none" },
    media_id: spec.media_id,
    drivers_media_id: spec.drivers_media_id || "",
    autostart: spec.autostart,
    tags: spec.tags ?? [],
    devices: spec.devices ?? [],
    usb_devices: spec.usb_devices ?? [],
  };
}

export const updateBody = (vm: VM, draft: VMEditDraft) => {
  const boot = effectiveBoot(draft.boot);
  return {
    cluster_id: vm.cluster_id,
    host_id: vm.host_id,
    ...draft,
    usb_devices: draft.usb_devices.length || vm.spec?.usb_devices?.length ? draft.usb_devices : undefined,
    memory: wholeMiB(draft.memory),
    boot:
      draft.disks.length === 0 && !(boot.media_boot_order > 0)
        ? { ...boot, media_boot_order: 1 }
        : boot,
    start_after_create: false,
  };
};

export function normalizationBody(vm: VM) {
  const { revision: _revision, ...spec } = vm.spec!;
  return { ...spec, name: vm.name, cluster_id: vm.cluster_id, host_id: vm.host_id, start_after_create: false };
}

export function renameBody(vm: VM, name: string) {
  return { ...normalizationBody(vm), name };
}

export function editBlocker(vm: VM, host?: Host): string {
  const down = hostDownReason(host);
  return vm.protected ? "The Controller appliance is managed from its host's local page."
    : vm.status === "failed" || vm.status === "needs_attention" ? "The creation task did not succeed; check it in Tasks."
      : vm.status && vm.status !== "succeeded" ? "Wait for the creation task to finish."
        : !vm.spec ? "This VM has no definition to edit."
          : down;
}

export function firmwareIssue(current: string, next: string, acknowledged: boolean): string {
  return current === "uefi" && next === "bios" && !acknowledged
    ? "Confirm that switching to BIOS deletes this VM's UEFI variable store."
    : "";
}

export function thickGrowIssue(running: boolean, disks: DiskRow[], savedSizes: Map<string, number>, storage: Storage[]): string {
  const blocked = running
    ? disks.find(d => !d.thin && d.size_gib > (savedSizes.get(d.name) ?? Infinity) && storage.find(s => s.id === d.storage_id)?.kind !== "iscsi")
    : undefined;
  return blocked ? `Disk ${blocked.name} is thick: shut the VM down to grow a thick disk.` : "";
}

export function detachedDisksHostID(
  store: Pick<Storage, "kind" | "host_id" | "zfs_provisioned" | "zfs_scope">,
  vmHostID: string,
  masterHostID?: string,
): string {
  if (store.kind === "nfs" || store.kind === "smb" || store.kind === "iscsi") {
    return masterHostID || store.host_id;
  }
  if (store.kind === "zfs" && (store.zfs_provisioned || store.zfs_scope === "cluster")) {
    return vmHostID;
  }
  return store.host_id || vmHostID;
}

export function isOnlyBootDevice(
  disks: Pick<DiskRow, "name" | "boot_order">[],
  diskName: string,
  mediaBootOrder: number,
): boolean {
  if (disks.length <= 1) return false;
  if ((mediaBootOrder || 0) > 0) return false;
  const target = disks.find(d => d.name === diskName);
  if (!target || (target.boot_order || 0) <= 0) return false;
  return !disks.some(d => d.name !== diskName && (d.boot_order || 0) > 0);
}

export function nextAutoDiskName(clusterName: string, vmName: string, existingDisks: Pick<DiskRow, "name">[]): string {
  let n = existingDisks.length;
  while (existingDisks.some(d => d.name === autoDiskName(clusterName, vmName, n))) n++;
  return autoDiskName(clusterName, vmName, n);
}

export function validateAttachDiskInput(
  name: string,
  bus: string,
  bootOrder: number,
  existingDisks: Pick<DiskRow, "name" | "boot_order">[],
  mediaBootOrder: number,
): string {
  const trimmed = name.trim();
  if (!DISK_NAME_PATTERN.test(trimmed)) {
    return "Disk name must start with a letter or digit and use only letters, digits, dot, dash or underscore (max 63 chars).";
  }
  if (existingDisks.some(d => d.name === trimmed)) {
    return "Disk names must be unique within this VM.";
  }
  if (bus !== "virtio" && bus !== "scsi" && bus !== "sata") {
    return "Bus must be VirtIO, SCSI, or SATA.";
  }
  if (!Number.isInteger(bootOrder) || bootOrder < 0) {
    return "Boot order must be 0 (none) or a positive whole number.";
  }
  if (bootOrder > 0) {
    if (bootOrder === (mediaBootOrder || 0) || existingDisks.some(d => (d.boot_order || 0) === bootOrder)) {
      return `Boot order ${bootOrder} is already assigned to another device.`;
    }
  }
  return "";
}
