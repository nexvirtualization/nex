// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useRef, useState } from "react";
import { allows, clusterPlace } from "../../../access";
import { loadFullHosts } from "../../../inventory-data";
import type { ShellContext } from "../../../shell-types";
import type { Host } from "../../../types";

export function useVMHostInventory(ctx: ShellContext, host?: Host) {
  const api = useRef(ctx.api);
  api.current = ctx.api;
  const enabled = Boolean(host && !host.revoked && host.connection === "fresh" && !ctx.unavailable
    && allows(ctx.access, "config.read", clusterPlace(ctx.data, host.cluster_id)));
  const scope = enabled && host ? JSON.stringify([ctx.session.username, host.cluster_id, host.id]) : "";
  const observation = host?.inventory?.observed_at || host?.last_seen;
  const hostID = host?.id;
  const clusterID = host?.cluster_id;
  const [report, setReport] = useState<{ scope: string; host?: Host; error?: string }>();
  useEffect(() => {
    if (!scope || !hostID) return;
    let active = true;
    loadFullHosts(api.current, hostID).then(hosts => {
      const full = hosts.find(h => h.id === hostID && h.cluster_id === clusterID);
      if (!full?.inventory || full.revoked || full.connection !== "fresh") throw new Error("The host did not send a current report. Check that it is online.");
      if (active) setReport({ scope, host: full });
    }).catch(error => {
      if (active) setReport({ scope, error: String(error) });
    });
    return () => { active = false; };
  }, [scope, hostID, clusterID, observation]);
  const current = report?.scope === scope ? report : undefined;
  return { host: current?.host, error: current?.error, loading: Boolean(scope && !current) };
}
