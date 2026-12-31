// SPDX-License-Identifier: AGPL-3.0-only
import type { Data, Host } from "./types";

export const hostPowerActions = [
  { action: "reboot", label: "Reboot", forced: false },
  { action: "force-reboot", label: "Force reboot", forced: true },
  { action: "shutdown", label: "Shut down", forced: false },
  { action: "force-shutdown", label: "Force shutdown", forced: true },
] as const;

export type HostPowerAction = typeof hostPowerActions[number]["action"];
export type HostPowerReport = { request: { action: HostPowerAction }; stage: string; message?: string };

export function hostPowerBlocker(host: Host, { data, unavailable }: { data: Data; unavailable: boolean }) {
  const masterID = data.clusters.find(cluster => cluster.id === host.cluster_id)?.master_host_id;
  const master = data.hosts.find(candidate => candidate.id === masterID);
  if (unavailable || host.revoked || host.connection !== "fresh" || master?.connection !== "fresh") {
    return "The host and its cluster master must be online.";
  }
  return "";
}
