// SPDX-License-Identifier: AGPL-3.0-only
export type StorageVolume = {
  name: string; size: number; active_local: boolean; kind: string;
  owner: "vm" | "awaiting_import" | "operation" | "metadata" | "detached" | "none" | "foreign";
  vm_id?: string; vm_name?: string; host_id?: string; deletable: boolean; reason?: string;
};
export type VolumeSort = { by: "name" | "size" | "owner"; desc: boolean };

export function ownerLabel(v: StorageVolume, hostName: (id: string) => string | undefined): string {
  switch (v.owner) {
    case "vm": { const host = v.host_id && hostName(v.host_id); return host ? `${v.vm_name} (on ${host})` : v.vm_name || ""; }
    case "awaiting_import": return `Awaiting import: ${v.vm_name}`;
    case "operation": return "In use by an unfinished operation";
    case "metadata": return "Nex metadata";
    case "detached": return "Detached from VM";
    case "none": case "foreign": return "Not used by any VM in this cluster";
  }
}

// Secondary explanation for why a non-deletable volume is protected, omitting redundant labels.
export function volumeReasonText(v: Pick<StorageVolume, "owner" | "deletable" | "reason">, ownerText: string): string {
  const reason = (v.reason || "").trim();
  if (!reason || v.deletable || v.owner === "vm") return "";
  if (reason.toLowerCase() === ownerText.toLowerCase()) return "";
  if (v.owner === "metadata" && /nex\b.*\bmetadata/i.test(reason)) return "";
  return reason;
}

const kinds: Record<string, string> = {
  disk: "VM disk", detached_disk: "Detached disk", disk_layer: "VM disk layer (move)", snapshot: "Snapshot layer", restore: "Restore copy", nvram: "UEFI variables",
  tpm: "TPM state", vm_other: "Other VM volume", recovery_record: "Nex recovery record", lock_leases: "Lock leases", other: "Not a Nex volume",
};
export const kindLabel = (v: StorageVolume) => kinds[v.kind] ?? v.kind;

// Each volume the operator selected and Core may still delete, in list order.
export const selectedVolumes = (volumes: StorageVolume[], names: ReadonlySet<string>) => volumes.filter(v => v.deletable && names.has(v.name));

// One volume's deletion: a 409 is Core's refusal, so nothing was deleted; any other failure
// (timeout, lost connection) leaves the outcome unknown until the list is read again.
export type DeleteOutcome = { name: string; state: "deleted" | "gone" | "refused" | "unknown"; text: string };
export function deleteOutcome(name: string, reply?: { status?: string }, error?: unknown): DeleteOutcome {
  if (!error) return reply?.status === "absent" ? { name, state: "gone", text: "Already gone" } : { name, state: "deleted", text: "Deleted" };
  const message = error instanceof Error ? error.message : String(error);
  return (error as { status?: number }).status === 409 ? { name, state: "refused", text: `Not deleted: ${message}` }
    : { name, state: "unknown", text: `Outcome unknown: ${message}` };
}

const compare = (a: string, b: string) => a.localeCompare(b, undefined, { numeric: true, sensitivity: "base" });

// Volumes of one VM stay together when sorting by name: each group sorts by its first name.
export function visibleVolumes(volumes: StorageVolume[], filter: string, onlyDeletable: boolean, { by, desc }: VolumeSort): StorageVolume[] {
  const query = filter.trim().toLowerCase();
  const shown = volumes.filter(v => (!onlyDeletable || v.deletable) && v.name.toLowerCase().includes(query));
  const first = new Map<string, string>();
  for (const v of shown) {
    const earliest = v.vm_id ? first.get(v.vm_id) : undefined;
    if (v.vm_id && (earliest === undefined || compare(v.name, earliest) < 0)) first.set(v.vm_id, v.name);
  }
  const group = (v: StorageVolume) => (v.vm_id && first.get(v.vm_id)) || v.name;
  const order = desc ? -1 : 1;
  return shown.sort((a, b) => order * (by === "size" ? a.size - b.size : by === "owner" ? a.owner.localeCompare(b.owner) : compare(group(a), group(b))) || order * compare(a.name, b.name));
}

export function deletableTotal(volumes: StorageVolume[]) {
  const deletable = volumes.filter(v => v.deletable);
  return { count: deletable.length, bytes: deletable.reduce((n, v) => n + v.size, 0) };
}

// One volume is confirmed by its exact name, several by their count.
export const confirmMatches = (volumes: StorageVolume[], typed: string) => typed === (volumes.length === 1 ? volumes[0].name : String(volumes.length));
