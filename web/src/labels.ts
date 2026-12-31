// SPDX-License-Identifier: AGPL-3.0-only
// Operator-facing names for the identifiers Core and the Controller report. Unknown values fall
// back to a readable form of the raw string, so an unlabelled one never renders blank;
// the raw identifier stays available beside the label where an operator may need to grep it.
import type { Operation } from "./types";

export const capitalize = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
// Acronyms keep their casing, so "vm-backup" reads "VM backup", never "Vm backup"; a plural keeps its lower case s ("VMs").
const humanize = (s: string) => capitalize(s.replaceAll(/[-_.]+/g, " ").trim()).replaceAll(/\b(vm|iso|zfs|nfs|smb|iscsi|usb|gpu|cpu|ha|ip|api)(s?)\b/gi,
  (_, acronym: string, plural: string) => (acronym.toLowerCase() === "iscsi" ? "iSCSI" : acronym.toUpperCase()) + plural.toLowerCase());

const operations: Record<string, string> = {
  "refresh-inventory": "Refresh inventory", "vm-create": "Create VM", "vm-update": "Edit VM", "vm-delete": "Delete VM",
  "vm-power": "VM power", "vm-start": "Start VM", "start-vm": "Start VM", "vm-media": "Change VM media", "vm-disk-detach": "Detach VM disk", "vm-disk-attach": "Attach disk", "vm-disk-migrate": "Migrate disk", "vm-release-retained": "Delete old disks", "cluster-migrate": "Migrate VM",
  "cluster-migrate-site": "Move VM to another site", "cluster-migrate-site-cancel": "Cancel site move", "cluster-migrate-site-cleanup": "Remove source copy",
  "snapshot-create": "Take snapshot", "snapshot-revert": "Revert to snapshot", "snapshot-delete": "Delete snapshot", "snapshot-metadata": "Edit snapshot", "snapshot-clone": "Clone snapshot",
  "iso-import": "Import ISO", "media-remove": "Remove ISO",
  "storage-register": "Register storage", "storage-update": "Update storage", "storage-recheck": "Recheck storage",
  "storage-detach": "Detach storage", "storage-zfs-provision": "Provision ZFS storage", "storage-zfs-replace": "Replace ZFS disk",
  "storage-credential-retire": "Retire storage credential", "storage-import-vms": "Import VMs from storage", "storage-volume-delete": "Delete storage volume",
  "host-system-disk-replace": "Replace system disk",
  "network-register": "Register network", "network-update": "Update network", "network-remove": "Remove network", "network-map": "Map network uplink",
  "management-network": "Change management network",
  "cluster-join": "Join cluster", "cluster-maintenance": "Maintenance mode", "cluster-transfer": "Change cluster master", "cluster-rename": "Rename cluster", "cluster-tag-colour": "Tag colour",
  "cluster-promote": "Promote cluster master", enroll: "Enroll host",
  "backup-repository-register": "Register backup repository", "backup-repository-test": "Test backup repository", "backup-repository-forget": "Forget backup repository", "backup-orphan-cleanup": "Delete backups",
  "backup-policy-upsert": "Save backup job", "backup-policy-pause": "Pause or resume backup job", "backup-policy-delete": "Delete backup job", "backup-policy-run-now": "Run backup now",
  "backup-now": "Back up now", "backup-restore-as-new": "Restore as new",
  "backup-restore-replace": "Restore replace",
  "app-backup-now": "Back up application", "app-restore-replace": "Restore application", "app-restore-recreate": "Recreate application",
  "backup-protect": "Protect backup", "backup-repository-refresh": "Refresh backup repository",
  "apps-host": "Turn applications on or off", "app-install": "Install application", "app-update": "Change application", "app-power": "Start or stop application",
  "app-remove": "Remove application", "app-clear-kept": "Clear removed application", "app-move": "Migrate application", "app-rebalance": "Rebalance application", "app-reinstall": "Reinstall application",
  "apps-registry": "Save registry sign-in", "apps-registry-remove": "Remove registry sign-in",
  "apps-swarm-network-create": "Create app network", "apps-swarm-network-remove": "Remove app network",
};
export function operationLabel(kind: string): string { return operations[kind] ?? humanize(kind); }
// A backup run is labelled by its kind, except that Core marks a job's run an operator started as manual.
export const runLabel = (run: { kind: string; manual?: boolean }) => run.manual ? "Manual" : operationLabel(run.kind);

// Google Drive is the one kind of backup repository whose name is not an acronym.
export const backupKindLabel = (kind: string) => kind === "gdrive" ? "Google Drive" : kind.toUpperCase();

// The wording of each power request, shared with the power buttons.
export const powerActionLabels = { start: "Start", shutdown: "Shut down", reboot: "Reboot", "force-stop": "Force stop", "force-reboot": "Force reboot" } as const;
// Tasks on one application say what they do to which ("Install Jellyfin", "Restart Jellyfin").
const appTaskVerbs: Record<string, string> = {
  "app-install": "Install", "app-update": "Change", "app-remove": "Remove", "app-clear-kept": "Clear", "app-move": "Migrate",
  "app-backup-now": "Back up", "app-restore-replace": "Restore", "app-restore-recreate": "Recreate",
  "app-rebalance": "Rebalance", "app-reinstall": "Reinstall",
};
const appPowerVerbs: Record<string, string> = { start: "Start", stop: "Stop", restart: "Restart" };
// A task's name: a power task says what it does to which VM ("Shut down web-1") and an application
// task names the application. VM backups name their VM when it is listed, and their job's runs the job.
export function taskLabel(o: Pick<Operation, "kind" | "vm_id" | "action" | "app_name" | "backup_job">, vms: { id: string; name: string }[]): string {
  const action = o.kind === "vm-power" && o.vm_id ? powerActionLabels[o.action as keyof typeof powerActionLabels] : undefined;
  if (action) return `${action} ${vms.find(v => v.id === o.vm_id)?.name ?? "VM"}`;
  if (o.kind === "backup-now" || o.kind === "backup-policy-run-now") {
    const name = vms.find(v => v.id === o.vm_id)?.name;
    if (o.backup_job) return `Back up ${name ?? "VM"} for job ${o.backup_job}`;
    if (name) return `Back up ${name}`;
  }
  const verb = o.kind === "app-power" ? appPowerVerbs[o.action ?? ""] : appTaskVerbs[o.kind];
  return verb && o.app_name ? `${verb} ${o.app_name}` : operationLabel(o.kind);
}
// A task's name where nothing else says which VM it is about: taskLabel, plus the VM's name.
export function taskTitle(o: Parameters<typeof taskLabel>[0] & { id: string }, vms: { id: string; name: string; operation_id?: string }[]): string {
  const label = taskLabel(o, vms);
  const name = vms.find(v => o.kind === "vm-create" ? v.operation_id === o.id : v.id === o.vm_id)?.name;
  if (!name || label !== operationLabel(o.kind)) return label;
  return label.endsWith(" VM") ? `${label} ${name}` : `${label} · ${name}`;
}
// What a finished disk detach or migration kept, as the host reports it.
export function detachedDiskNote(o: Pick<Operation, "kind" | "status" | "detached_id">): string {
  if (o.status !== "succeeded" || !o.detached_id) return "";
  return `${o.kind === "vm-disk-migrate" ? "Original kept" : "Kept"} as detached disk ${o.detached_id}`;
}
type Target = Pick<Operation, "kind" | "host_id" | "vm_id" | "action" | "app_id" | "app_name">;
const targetVM = (o: Target, vms: { id: string; name: string }[]) => o.vm_id && (o.kind !== "vm-power" || o.action) ? vms.find(v => v.id === o.vm_id) : undefined;
// What a task acts on: its VM or application while that is still listed, otherwise the host.
export function taskTarget(o: Target, vms: { id: string; name: string }[], hostName: (id: string) => string): string {
  return targetVM(o, vms)?.name ?? (o.app_id && o.app_name ? o.app_name : hostName(o.host_id));
}
// Where taskTarget's link goes; appHref gives an application's page.
export function taskTargetHref(o: Target, vms: { id: string; name: string }[], appHref: (appID: string) => string): string {
  return targetVM(o, vms) ? `#/vms/${o.vm_id}` : o.app_id && o.app_name ? appHref(o.app_id) : `#/hosts/${o.host_id}`;
}

// Core's own stage names for a VM move in progress, said as what the hosts are doing.
const migrationStages: Record<string, string> = {
  prepare: "preparing the target host",
  "copy-disks": "copying disks to the target host",
  "target-defined": "defined on the target host",
  "target-prepared": "the target host is ready to receive it",
  migrating: "copying memory to the target host",
  "release-source": "finishing the handover and cleaning up the old host",
  "abort-target": "the move failed; waiting for the hosts to undo it",
};
export function migrationStageLabel(stage: string): string { return migrationStages[stage] ?? stage; }

// Stages of a move to another cluster, as the source cluster master reports them.
const crossSiteStages: Record<string, string> = {
  preparing: "checking the VM and the destination",
  stopping: "shutting the VM down",
  copying: "copying the disks",
  committing: "the destination is creating the VM",
  committed: "moved; the source copy is kept",
  cancelling: "cancelling and cleaning up the destination",
  cleaning: "removing the source copy",
};
export function crossSiteStageLabel(stage: string): string { return crossSiteStages[stage] ?? stage; }

const statuses: Record<string, string> = { needs_attention: "Needs attention", in_sync: "In sync", nearly_full: "Nearly full", will_not_converge: "Fix after join", refuses_join: "Blocks join" };
export function statusLabel(value: string): string {
  if (!value) return "Unknown";
  return statuses[value] ?? humanize(value);
}

// Core reports its version in Debian's form (0.6.7~~dev.51); operators read the release form (0.6.7-dev.51).
export const releaseVersion = (version: string) => version.replace("~~", "-").replace("~", "-");

export type Tone = "ok" | "warn" | "bad" | "info" | "neutral";
const badgeTones: [Tone, string[]][] = [
  ["ok", ["fresh", "healthy", "ok", "succeeded", "up", "verified", "passed", "current", "available", "confirmed", "connected", "ready", "in_sync", "running", "online", "met", "enabled"]],
  ["warn", ["stale", "degraded", "timeout", "dispatched", "warning", "pending", "needs_attention", "unverified", "uncertain", "behind", "disconnected", "unresponsive", "staged", "applied", "unmet", "paused"]],
  ["bad", ["failed", "error", "revoked", "down", "blocked", "faulted", "rejected", "unavailable", "offline", "critical", "crashed", "nearly_full"]],
  ["info", ["queued", "uploading", "master", "cluster master", "provisioned", "connecting"]],
];
export function badgeTone(value: string): Tone {
  const key = value.trim().toLowerCase();
  return badgeTones.find(([, values]) => values.includes(key))?.[0] ?? "neutral";
}

const checks: Record<string, string> = { libvirt: "libvirt", kvm: "KVM", "management-network": "Management network", "cluster-storage-reconciliation": "Cluster storage sync", "storage-credentials": "Storage credentials", system: "System", web: "Web service", guest: "Guest agent", "zfs-pool": "ZFS pool" };
export function checkLabel(name: string): string { return checks[name] ?? humanize(name); }

const audits: Record<string, string> = {
  "site.create": "Site created", "host.add": "Host added", "host.revoke": "Host access revoked", "console.open": "VM console opened",
  "host.console.open": "Host console opened", "enrollment-token.create": "Enrollment token created",
  "appliance.adopt": "Appliance adopted", "appliance.bootstrap": "Appliance bootstrapped", "media.discard": "ISO discarded",
  "operation.create": "Task requested", "cluster.promote": "Cluster master promoted",
};
export function auditLabel(action: string): string { return audits[action] ?? humanize(action); }

// Relative for the last week, an ISO date after that; the absolute value belongs in a title attribute.
export function relativeTime(iso: string, now = Date.now()): string {
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return iso;
  const s = Math.round((now - t) / 1000);
  if (s < 45) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  if (s < 7 * 86400) return `${Math.round(s / 86400)} d ago`;
  return new Date(t).toISOString().slice(0, 10);
}

// sentence ends a message with a full stop when it has no terminal punctuation of its own.
export const sentence = (text: string) => /[.!?]$/.test(text) ? text : `${text}.`;

// The typed confirmation must match the name exactly: no trimming, no case folding. A name that
// differs only by a space the operator cannot see must not arm a destructive button.
export const confirmMatches = (typed: string, name: string) => name !== "" && typed === name;

// One request identity per unchanged signature: a retry after a lost reply replays the same id.
export function heldRequestID(held: { id: string; signature: string }, signature: string, mint: () => string = () => crypto.randomUUID()) {
  if (held.signature !== signature || !held.id) { held.id = mint(); held.signature = signature; }
  return held.id;
}
