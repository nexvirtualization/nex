// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { backupProgressByOperation, backupRunKinds, type BackupProgress, type BackupRun, type BackupRunPage } from "../backup-types";
import { unfinished } from "../dock";
import type { API, Host, Operation } from "../types";

export const ADOPTED_OUTCOME_PREFIX = "adopt-outcome:";

export type ScheduledBackupProgress = { run: BackupRun; progress: BackupProgress };

function runID(op: Operation) {
  return op.request_id?.startsWith(ADOPTED_OUTCOME_PREFIX)
    ? op.request_id.slice(op.request_id.lastIndexOf(":") + 1)
    : op.id;
}

export function useLiveBackupProgress(
  api: API,
  operations: Operation[],
  hosts: Host[],
  scheduledClusters: string[] = [],
) {
  const apiRef = useRef(api);
  apiRef.current = api;

  const activeOps = useMemo(
    () => operations.filter((o) => backupRunKinds[o.kind] && unfinished.has(o.status)),
    [operations],
  );

  const clusterKey = useMemo(() => {
    const ids = new Set(scheduledClusters);
    for (const op of activeOps) {
      const cid = hosts.find((h) => h.id === op.host_id)?.cluster_id;
      if (cid) ids.add(cid);
    }
    return [...ids].sort().join("\n");
  }, [activeOps, hosts, scheduledClusters]);

  const [snapshot, setSnapshot] = useState<{
    key: string;
    pages: (BackupRunPage | undefined)[];
  }>();
  const pages = snapshot?.key === clusterKey ? snapshot.pages : undefined;
  const samples = useMemo(() => backupProgressByOperation(pages ?? []), [pages]);

  useEffect(() => {
    if (!clusterKey) {
      setSnapshot(undefined);
      return;
    }
    let active = true;
    const abort = new AbortController();
    let inFlight = false;

    const poll = async () => {
      if (!active || inFlight || document.visibilityState !== "visible") return;
      inFlight = true;
      try {
        const ids = clusterKey.split("\n");
        const pages = await Promise.all(
          ids.map((cid) =>
            apiRef
              .current<BackupRunPage>(
                `clusters/${encodeURIComponent(cid)}/backup-runs`,
                "GET",
                undefined,
                undefined,
                undefined,
                abort.signal,
              )
              .catch(() => undefined),
          ),
        );
        if (active && !abort.signal.aborted) {
          setSnapshot({ key: clusterKey, pages });
        }
      } finally {
        inFlight = false;
      }
    };

    void poll();
    const timer = window.setInterval(() => void poll(), 3000);
    const onVisible = () => void poll();
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      active = false;
      abort.abort();
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [clusterKey]);

  const forOperation = useCallback(
    (op: Operation) => backupRunKinds[op.kind] && unfinished.has(op.status) ? samples[runID(op)] : undefined,
    [samples],
  );
  const scheduled = useMemo(() => {
    if (!scheduledClusters.length || !pages) return [];
    const operationIDs = new Set(operations.map(runID));
    return pages.flatMap(page => (page?.items ?? []).flatMap(run => {
      const progress = samples[run.operation_id];
      return run.kind === "backup-scheduled" && unfinished.has(run.status) && progress && !operationIDs.has(run.operation_id)
        ? [{ run, progress }]
        : [];
    }));
  }, [operations, pages, samples, scheduledClusters]);
  return { forOperation, scheduled };
}
