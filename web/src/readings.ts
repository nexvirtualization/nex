// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useMemo, useRef, useState } from "react";
import type { MembersReport } from "./cluster-types";
import type { HAReport } from "./ha-policy";
import type { API, CurrentUsage } from "./types";

export type ReadingOutcome = { result: string; time?: string };

export type ClusterReadings = {
  ha?: HAReport;
  members?: MembersReport;
  /** The last read of the members report failed. */
  membersFailed?: boolean;
  usage?: { cluster_id: string; applications: Record<string, CurrentUsage> };
  protection?: { cluster_id: string; vms: Record<string, ReadingOutcome>; apps: Record<string, ReadingOutcome> };
};

export type ClusterReadingsOptions = {
  members?: boolean;
  ha?: boolean;
  usage?: boolean;
  protection?: boolean;
};

function useReading<K extends keyof ClusterReadings>(
  api: API,
  cluster: string,
  endpoint: string,
  generation: unknown,
  paused: boolean,
) {
  const path = cluster && endpoint && `clusters/${encodeURIComponent(cluster)}/${endpoint}`;
  const latestAPI = useRef(api);
  latestAPI.current = api;
  const [answer, setAnswer] = useState<{ path: string; value?: ClusterReadings[K] }>();
  useEffect(() => {
    if (!path) { setAnswer(undefined); return; }
    if (paused) return;
    if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
    const controller = new AbortController();
    latestAPI.current<ClusterReadings[K]>(path, "GET", undefined, undefined, undefined, controller.signal)
      .then(
        value => {
          if (!controller.signal.aborted) {
            setAnswer(prev => (prev && prev.path === path && prev.value === value ? prev : { path, value }));
          }
        },
        () => {
          if (!controller.signal.aborted) setAnswer({ path });
        },
      );
    return () => controller.abort();
  }, [path, generation, paused]);
  return answer && answer.path === path ? answer : undefined;
}

export function useClusterReadings(
  api: API,
  clusterID: string,
  options: ClusterReadingsOptions,
  generation: unknown,
  canReadConfig = false,
  paused = false,
): ClusterReadings {
  const configCluster = canReadConfig ? clusterID : "";
  const members = useReading<"members">(api, configCluster, options.members ? "members" : "", generation, paused);
  const ha = useReading<"ha">(api, configCluster, options.ha ? "ha" : "", generation, paused);
  const usage = useReading<"usage">(api, clusterID, options.usage ? "apps/usage" : "", generation, paused);
  const protection = useReading<"protection">(api, clusterID, options.protection ? "protection-summary" : "", generation, paused);
  return useMemo(
    () => ({
      members: members?.value,
      membersFailed: Boolean(members && !members.value),
      ha: ha?.value,
      usage: usage?.value,
      protection: protection?.value,
    }),
    [members, ha, usage, protection],
  );
}
