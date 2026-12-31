// SPDX-License-Identifier: AGPL-3.0-only
import { allows, clusterPlace, refusal, vmAllows } from "./access";
import { currentMembers, evacuationActions, maintenanceInFlight, membershipVersionReady, transferInProgress, type MembersReport } from "./cluster-types";
import { hostConsoleBlocker } from "./host-model";
import type { VM } from "./managed";
import type { ShellContext } from "./shell-types";
import type { Host } from "./types";
import { moveBlocker } from "./vm-migrate-model";
import { vmOperationBlocker } from "./vm-operations";
import { diskMigrating, hostDownReason, powerActions, powerBlocker } from "./vm-state";

export function consolePageBlocker(vm: VM, host?: Host, unavailable = false): string {
  if (unavailable) return "Controller inventory could not be loaded, so the VM's current state is unknown. Retry loading it first.";
  if (!host || host.revoked || host.connection !== "fresh") return `${hostDownReason(host)} Its console cannot be opened until the host reports again.`;
  if (vm.freshness !== "fresh") return "The VM's current state is unknown. Wait for its host to report again.";
  return "";
}

export type ActionContext = Pick<ShellContext, "data" | "access" | "busy" | "unavailable">;
export type PowerAction = typeof powerActions[number];

// Why each VM action cannot run now, or "" when it can.
export function vmActionBlocks(vm: VM, { data, access, unavailable }: Pick<ActionContext, "data" | "access" | "unavailable">) {
  const host = data.hosts.find(h => h.id === vm.host_id);
  const place = clusterPlace(data, vm.cluster_id);
  const denied = (id: string, what: string) => vmAllows(access, id, place, vm.protected) ? "" : refusal(what);
  const copying = diskMigrating(vm, host, data.operations) ? "Wait for disk migration to finish." : "";
  const powerWhy = unavailable
    ? "Controller inventory could not be loaded, so the VM's current state is unknown. Retry loading it first."
    : powerBlocker(vm, host);
  return {
    denied,
    power: (item: PowerAction) => denied(item.permission, "change VM power") || powerWhy || copying,
    console: denied("vm.console", "open a console") || consolePageBlocker(vm, host, unavailable),
    snapshot: denied("snapshot.create", "take snapshots") || vmOperationBlocker(vm, "snapshot", data, unavailable),
    move: denied("vm.migrate", "migrate this VM") || copying || moveBlocker(vm, data, unavailable, access),
    backup: denied("backup.run", "back up VMs")
      || (unavailable ? "Controller inventory could not be loaded."
        : vm.protected ? "Controller appliance: use its own panel."
        : vm.freshness !== "fresh" ? "Current VM state is unknown."
        : vm.state !== "shut off" && vm.state !== "running" ? `The VM must be stopped or running to back up. It is ${vm.state}.`
        : !host || host.revoked || host.connection !== "fresh" ? hostDownReason(host)
        : ""),
  };
}

// Host console, maintenance and evacuation button states, read from a cluster membership report.
export function hostActionStates(host: Host, report: MembersReport | null, { data, access, busy, unavailable }: ActionContext, readError = "") {
  const place = clusterPlace(data, host.cluster_id);
  const member = currentMembers(report).find(m => m.host_id === host.id);
  const transferring = transferInProgress(report?.transfer) || Boolean(report?.members?.some(m => transferInProgress(m.transfer)));
  const ready = membershipVersionReady(report) && !unavailable && !readError && !busy && !transferring;
  const maintenance = allows(access, "host.maintenance", place) ? "" : refusal("change host maintenance");
  const canPlan = ready && !maintenance && !maintenanceInFlight(member?.last_evacuation);
  const actions = evacuationActions(member || { host_id: host.id }, !!report?.authoritative);
  const consoleWhy = (allows(access, "host.console", place) ? "" : refusal("open the host console"))
    || (unavailable ? "Inventory is unavailable." : hostConsoleBlocker(host));
  return {
    member, transferring, ready, maintenance, canPlan, actions, consoleWhy,
    maintenanceLabel: !ready || member?.maintenance == null ? "Maintenance" : member.maintenance ? "Exit maintenance" : "Enter maintenance",
    maintenanceDisabled: !ready || !!maintenance || !member || maintenanceInFlight(member.last_maintenance),
    evacuateDisabled: !canPlan || !actions.evacuate || member?.connection !== "fresh",
  };
}
