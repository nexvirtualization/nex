// SPDX-License-Identifier: AGPL-3.0-only
// What a VM's observed state means and which requests it allows. Kept apart from the VM screens so
// the shell can use these on first paint without loading them.
import { unfinished } from "./dock";
import { powerActionLabels } from "./labels";
import type { Host, VM } from "./managed";
import type { Host as InventoryHost, Operation } from "./types";

// staleNote is what an operator is told about a VM whose host has not reported recently: the
// host's stored inventory still holds the last state it reported, which is not the current one.
export function staleNote(vm: VM, host?: Host): string {
  const lastReport = host?.inventory?.vms?.find(v => v.id === vm.id);
  const reportedAt = host?.inventory?.observed_at ? new Date(host.inventory.observed_at) : null;
  return `Current execution state is unknown. Last reported state: ${lastReport?.state || "unknown"}${lastReport && reportedAt && !isNaN(reportedAt.getTime()) ? ` at ${reportedAt.toLocaleString()}` : ""}. An unreachable host does not prove that this VM stopped; power actions wait until the host reports again.`;
}

// A guest that put itself to sleep (libvirt "pmsuspended") is an active VM that runs nothing:
// Start wakes it, Shut down and Reboot wake it first, the force actions act on it directly.
export const asleep = "pmsuspended";
const active = (state: string) => state === "running" || state === asleep;
export const powerActions = [
  { action: "start", label: powerActionLabels.start, icon: "start", when: (state: string) => state === "shut off" || state === asleep, confirm: "", permission: "vm.power" },
  { action: "shutdown", label: powerActionLabels.shutdown, icon: "shutdown", when: active, confirm: "Asks the guest to shut down (ACPI). A guest without ACPI support ignores it; use Force stop if it stays running.", permission: "vm.power" },
  { action: "reboot", label: powerActionLabels.reboot, icon: "reboot", when: active, confirm: "Asks the guest to reboot (ACPI). A guest without ACPI support ignores it.", permission: "vm.power" },
  // A paused or crashed VM still has a process that only Force stop ends; Core refuses it the rest.
  { action: "force-stop", label: powerActionLabels["force-stop"], icon: "stop", when: (state: string) => active(state) || state === "paused" || state === "crashed", confirm: "Cuts power immediately, like pulling the plug. Unsaved guest data is lost.", permission: "vm.power.force" },
  { action: "force-reboot", label: powerActionLabels["force-reboot"], icon: "reboot", when: active, confirm: "Hard-resets the guest immediately (like the reset button). Unsaved guest data is lost.", permission: "vm.power.force" },
] as const;

// stateText names an observed libvirt state for operators; every other state is shown as reported.
// A VM's state in one word for lists and maps; a VM whose state is not current is Unknown, never Stopped.
export function vmStateLabel(vm: Pick<VM, "state" | "freshness">, known = vm.freshness === "fresh"): string {
  if (!known) return "Unknown";
  return vm.state === "running" ? "Running" : vm.state === "shut off" ? "Stopped" : vm.state === asleep ? "Asleep" : stateText(vm.state).replace(/^./, c => c.toUpperCase());
}
export function stateText(state?: string): string {
  return state === asleep ? "asleep (the guest suspended itself; Start wakes it)" : state || "unknown";
}

export function vmAddressReason(vm: VM, known: boolean): string {
  if (!known || !vm.state || vm.state === "unknown") return "Unknown";
  if (vm.state !== "running") return `VM ${vmStateLabel(vm, true).toLowerCase()}`;
  switch (vm.guest?.agent) {
    case "disconnected": return "Guest agent disconnected";
    case "unresponsive": return "Guest agent not responding";
    case "no-channel": return "No guest agent channel";
    case "connected": return "No IP reported";
    default: return "Unknown";
  }
}

export function diskMigrating(vm: VM, host: InventoryHost | undefined, operations: Operation[] = []): boolean {
  return operations.some(o => o.kind === "vm-disk-migrate" && o.vm_id === vm.id && unfinished.has(o.status)) ||
    Boolean(host?.inventory?.managed?.disk_migrations?.some(m => m.vm_id === vm.id &&
      !operations.some(o => o.id === m.operation_id && !unfinished.has(o.status))));
}

// While a power task for the VM is unfinished its state reads as what the task is doing. The
// oldest unfinished task is the one in flight; later ones wait behind it. Display only: the
// reported state and the allowed actions are unchanged.
const transitions: Record<string, string> = { start: "Starting", shutdown: "Stopping", "force-stop": "Stopping", reboot: "Restarting", "force-reboot": "Restarting" };
export function transitionalState(vmID: string, operations: Operation[]): string {
  const current = operations.filter(o => o.kind === "vm-power" && o.vm_id === vmID && unfinished.has(o.status))
    .reduce<Operation | undefined>((oldest, o) => !oldest || o.created_at < oldest.created_at ? o : oldest, undefined);
  return transitions[current?.action ?? ""] ?? "";
}

// hostDownReason says plainly why a host cannot take a request now; empty means it is online and
// reporting. A host the Controller does not know is named as such, not as offline.
export function hostDownReason(host?: Host): string {
  if (!host) return "The VM's host is not known to Nex Controller.";
  const name = host.hostname || host.id;
  return host.revoked ? `Host ${name} has been revoked.` : host.connection !== "fresh" ? `Host ${name} is offline or not reporting.` : "";
}

// powerBlocker explains why central power requests are unavailable for a VM now; an empty
// result means they can be submitted. Which action a state allows is each action's own `when`.
export function powerBlocker(vm: VM, host?: Host): string {
  const down = hostDownReason(host);
  return down ? down
    : vm.freshness !== "fresh" ? "The VM's current state is unknown. Wait for its host to report again."
    : "";
}

// powerConfirmText is the confirmation a power action needs on this VM; empty means it is sent
// straight away. Start has no confirmation of its own, but a protected Controller appliance that
// this Controller sees shut off is not this Controller, so starting it could run two Controllers.
export function powerConfirmText(item: typeof powerActions[number], vm: VM): string {
  if (!vm.protected) return item.confirm;
  return item.action === "start" ? "This is a Controller appliance. If another Controller now manages this host, starting it runs two Controllers; never do that. Recover it from the host-local page instead."
    : `${item.confirm} This is the Controller appliance: central management stops until it runs again; recover it from the host-local page.`;
}

export function deleteBlocker(vm: VM, host?: Host): string {
  const down = hostDownReason(host);
  return vm.protected ? "The Controller appliance is managed from its host's local page, not deleted here."
    : down ? down
    : vm.freshness !== "fresh" ? "The VM's current state is unknown. Wait for its host to report again."
    // A fresh host that does not define the VM: Nex Core decides whether it can be deleted.
    : vm.state !== "shut off" && vm.state !== "unknown" ? "Stop the VM before deleting it."
    : "";
}
