// SPDX-License-Identifier: AGPL-3.0-only
// Pure VM operation blockers shared across Nex Controller actions and modals.
import type { Data } from "./types";
import { clusterPlace, refusal, vmAllows, type Access } from "./access";
import type { VM } from "./managed";
import { deleteBlocker, diskMigrating, powerActions, powerBlocker, vmStateLabel } from "./vm-state";
import { moveBlocker } from "./vm-migrate-model";
import { snapshotBlocker } from "./vm-snapshots-model";

type PowerOperation = typeof powerActions[number]["action"];
export type VMOperation = PowerOperation | "migrate" | "snapshot" | "clone" | "delete";

// vmOperationBlocker says why an operation cannot be requested now; empty means it can. A VM whose
// host is stale, or any VM while the inventory cannot load, has an unknown state and is never
// treated as stopped. Each case follows the check the operation's own control makes.
export function vmOperationBlocker(vm: VM, op: VMOperation, data: Data, unavailable: boolean, access?: Access): string {
  const host = data.hosts.find(h => h.id === vm.host_id);
  if (unavailable) return "Controller inventory could not be loaded, so the VM's current state is unknown. Retry loading it first.";
  if (diskMigrating(vm, host, data.operations)) return "Wait for disk migration to finish.";
  if (op === "delete") return deleteBlocker(vm, host);
  if (op === "migrate") return moveBlocker(vm, data, false, access);
  if (op === "snapshot" || op === "clone") {
    return snapshotBlocker(vm, host, false, false)
      || (vm.state !== "running" && vm.state !== "shut off" ? "The VM must be stopped or running." : "");
  }
  const power = powerActions.find(a => a.action === op)!;
  return powerBlocker(vm, host) || (power.when(vm.state) ? "" : `Not available while the VM is ${vmStateLabel(vm).toLowerCase()}.`);
}

// A failed or unanswered request keeps its identity if the same target is selected again.
const powerAttempts = new Map<string, { id: string; flight?: Promise<unknown> }>();

export async function submitBulkPower(
  account: string, action: PowerOperation, vms: VM[], send: (vm: VM, requestID: string) => Promise<unknown>,
) {
  const accepted: string[] = [];
  const errors: Record<string, string> = {};
  await Promise.all(vms.map(async vm => {
    const key = JSON.stringify([account, action, vm.cluster_id, vm.id]);
    const attempt = powerAttempts.get(key) ?? { id: crypto.randomUUID() };
    powerAttempts.set(key, attempt);
    const flight = attempt.flight ??= Promise.resolve().then(() => send(vm, attempt.id));
    try {
      await flight;
      if (powerAttempts.get(key) === attempt) powerAttempts.delete(key);
      accepted.push(vm.id);
    } catch (err) {
      if (attempt.flight === flight) delete attempt.flight;
      errors[vm.id] = err instanceof Error ? err.message : String(err);
    }
  }));
  return { accepted, errors };
}

export function bulkPowerBlocker(vm: VM, action: PowerOperation, data: Data, unavailable: boolean, access: Access): string {
  const current = data.vms.find(v => v.id === vm.id && v.cluster_id === vm.cluster_id);
  if (!current || current.name !== vm.name) return "Target changed. Review the selection again.";
  const power = powerActions.find(a => a.action === action)!;
  if (!vmAllows(access, power.permission, clusterPlace(data, vm.cluster_id), current.protected)) return refusal(`${power.label.toLowerCase()} this VM`);
  if (current.protected) return "Controller appliance: use its own panel.";
  return vmOperationBlocker(current, action, data, unavailable, access);
}
