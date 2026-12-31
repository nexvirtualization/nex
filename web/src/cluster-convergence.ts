// SPDX-License-Identifier: AGPL-3.0-only
import type { Host } from "./types";

export function convergenceLive(host: Host, unavailable = false) {
  return !unavailable && !host.revoked && host.connection === "fresh";
}

function clusterConvergences(hosts: Host[]) {
  return hosts.flatMap(host => {
    const progress = host.inventory?.managed?.cluster_convergence;
    return progress ? [{ host, progress }] : [];
  });
}

export function convergenceRunningCount(hosts: Host[], unavailable = false) {
  return clusterConvergences(hosts).filter(({ host, progress }) => convergenceLive(host, unavailable) && progress.status === "running").length;
}
