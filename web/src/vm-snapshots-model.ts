// SPDX-License-Identifier: AGPL-3.0-only
// Pure VM snapshot and snapshot-clone types and validation helpers.
import type { Host, Storage, VM } from "./managed";
import { diskProvisioningSupported, storageUsable } from "./storage-model";
import { hostDownReason } from "./vm-state";

export type ClusterSnapshot = {
  id: string;
  vm_id: string;
  name: string;
  description?: string;
  created_at: string;
  spec_revision: number;
  capture?: "stopped" | "quiesced" | "crash";
  capture_note?: string;
  origin?: string;
  origin_id?: string;
};

export function snapshotTextIssue(name: string, description: string): string {
  const bytes = (text: string) => new TextEncoder().encode(text).length;
  return bytes(name.trim()) > 64
    ? "Use a snapshot name of at most 64 bytes in UTF-8; non-English characters take 2 to 4 bytes each."
    : bytes(description.trim()) > 512
      ? "Use a description of at most 512 bytes in UTF-8; non-English characters take 2 to 4 bytes each."
      : "";
}

export function snapshotBlocker(vm: VM, host: Host | undefined, unavailable: boolean, busy: boolean): string {
  if (vm.protected) return "Controller appliance: use its own panel.";
  if (unavailable) return "Controller inventory could not be loaded.";
  if (busy) return "Another task is already in progress.";
  if (!host || host.revoked || host.connection !== "fresh") return hostDownReason(host);
  if (vm.freshness !== "fresh") return "Current VM state is unknown.";
  return "";
}

// cloneStorageChoices lists the storage of the host a copy goes to that can hold its disks.
export function cloneStorageChoices(storage: Storage[] | null, hostID: string): Storage[] {
  return (storage ?? []).filter(s => !s.tombstone && storageUsable(s, hostID) && (diskProvisioningSupported(s, true) || diskProvisioningSupported(s, false)));
}

const encoder = new TextEncoder();

export function defaultCloneName(vmName: string, taken: readonly string[] = []) {
  const held = new Set(taken);
  for (let n = 1; ; n++) {
    const suffix = n === 1 ? " (clone)" : ` (clone ${n})`;
    let room = 200 - encoder.encode(suffix).length;
    let base = "";
    for (const ch of vmName) {
      room -= encoder.encode(ch).length;
      if (room < 0) break;
      base += ch;
    }
    if (!held.has(base + suffix)) return base + suffix;
  }
}
