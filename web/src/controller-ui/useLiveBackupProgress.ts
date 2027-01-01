// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { allows, clusterPlace } from "../access";
import { backupCreationKinds, backupRunKinds, type BackupProgress, type BackupRun, type BackupRunPage } from "../backup-types";
import { convergenceLive } from "../cluster-convergence";
import { unfinished } from "../dock";
import type { ShellContext } from "../shell-types";
import type { API, Host, Operation } from "../types";

export const ADOPTED_OUTCOME_PREFIX = "adopt-outcome:";

const LIVE_POLL_LIMIT = 20;
const ACTIVE_POLL_MS = 3_000;
const IDLE_POLL_MS = 15_000;

export type ScheduledBackupProgress = { run: BackupRun; progress: BackupProgress; clusterID?: string };
export type UnlistedBackupProgress = { clusterID: string; progress: BackupProgress };

type TimerID = ReturnType<typeof setTimeout>;
type ClusterEntry = { clusterID: string; page: BackupRunPage | undefined };
type Subscriber = {
  apiRef: { current: API };
  fast: boolean;
  onChange: () => void;
};
type ClusterSubscription = {
  clusterID: string;
  subscribers: Set<Subscriber>;
  page: BackupRunPage | undefined;
  inFlight: boolean;
  abort: AbortController | null;
  timer: TimerID | null;
  timerDelay: number | null;
  onVisible: () => void;
};

const clusterSubscriptions = new Map<string, ClusterSubscription>();

const scheduleTimer = (fn: () => void, ms: number): TimerID =>
  typeof window !== "undefined" && typeof window.setTimeout === "function"
    ? window.setTimeout(fn, ms)
    : setTimeout(fn, ms);

const clearScheduledTimer = (id: TimerID) => {
  if (typeof window !== "undefined" && typeof window.clearTimeout === "function") {
    window.clearTimeout(id);
  } else {
    clearTimeout(id);
  }
};

function relevantRunsKey(page: BackupRunPage | undefined): string {
  if (!page?.items?.length) return "";
  const progressIDs = new Set((page.progress ?? []).map((p) => p.operation_id));
  return page.items
    .filter((run) => (run.kind === "backup-scheduled" && unfinished.has(run.status)) || progressIDs.has(run.operation_id))
    .map((run) => `${run.operation_id}:${run.kind}:${run.status}:${run.host_id ?? ""}:${run.vm_id ?? ""}:${run.app_id ?? ""}:${run.updated_at ?? ""}:${run.error ?? ""}`)
    .join("\n");
}

function sameLivePage(a: BackupRunPage | undefined, b: BackupRunPage | undefined): boolean {
  if (a === b) return true;
  const pa = a?.progress ?? [];
  const pb = b?.progress ?? [];
  if (pa.length === 0 && pb.length === 0) return true;
  if (pa.length !== pb.length) return false;
  return relevantRunsKey(a) === relevantRunsKey(b) && JSON.stringify(pa) === JSON.stringify(pb);
}

function isClusterActive(entry: ClusterSubscription): boolean {
  if ((entry.page?.progress?.length ?? 0) > 0) return true;
  for (const sub of entry.subscribers) {
    if (sub.fast) return true;
  }
  return false;
}

function clearEntryTimer(entry: ClusterSubscription) {
  if (entry.timer !== null) {
    clearScheduledTimer(entry.timer);
    entry.timer = null;
    entry.timerDelay = null;
  }
}

function scheduleNext(entry: ClusterSubscription) {
  clearEntryTimer(entry);
  if (entry.subscribers.size === 0 || document.visibilityState !== "visible") return;
  const delay = isClusterActive(entry) ? ACTIVE_POLL_MS : IDLE_POLL_MS;
  entry.timerDelay = delay;
  entry.timer = scheduleTimer(() => {
    entry.timer = null;
    entry.timerDelay = null;
    void pollCluster(entry);
  }, delay);
}

async function pollCluster(entry: ClusterSubscription) {
  if (entry.subscribers.size === 0 || entry.inFlight || document.visibilityState !== "visible") return;
  clearEntryTimer(entry);
  const first = entry.subscribers.values().next().value;
  if (!first) return;
  entry.inFlight = true;
  const abort = new AbortController();
  entry.abort = abort;
  try {
    const next = await first.apiRef
      .current<BackupRunPage>(
        `clusters/${encodeURIComponent(entry.clusterID)}/backup-runs?limit=${LIVE_POLL_LIMIT}`,
        "GET",
        undefined,
        undefined,
        undefined,
        abort.signal,
      )
      .catch(() => undefined);
    if (abort.signal.aborted || entry.subscribers.size === 0) return;
    const changed = !sameLivePage(entry.page, next);
    entry.page = next;
    if (changed) {
      for (const sub of [...entry.subscribers]) sub.onChange();
    }
  } finally {
    if (entry.abort === abort) entry.abort = null;
    entry.inFlight = false;
    if (!abort.signal.aborted && entry.subscribers.size > 0) {
      scheduleNext(entry);
    }
  }
}

function subscribeCluster(clusterID: string, sub: Subscriber): () => void {
  let entry = clusterSubscriptions.get(clusterID);
  if (!entry) {
    const created: ClusterSubscription = {
      clusterID,
      subscribers: new Set([sub]),
      page: undefined,
      inFlight: false,
      abort: null,
      timer: null,
      timerDelay: null,
      onVisible: () => {
        if (document.visibilityState === "visible") void pollCluster(created);
      },
    };
    entry = created;
    clusterSubscriptions.set(clusterID, entry);
    document.addEventListener("visibilitychange", entry.onVisible);
    void pollCluster(entry);
  } else {
    const wasActive = isClusterActive(entry);
    entry.subscribers.add(sub);
    if ((!wasActive && sub.fast) || (entry.timer === null && !entry.inFlight && document.visibilityState === "visible")) {
      void pollCluster(entry);
    }
  }
  const subscribed = entry;
  return () => {
    subscribed.subscribers.delete(sub);
    if (subscribed.subscribers.size === 0) {
      subscribed.abort?.abort();
      subscribed.abort = null;
      clearEntryTimer(subscribed);
      document.removeEventListener("visibilitychange", subscribed.onVisible);
      clusterSubscriptions.delete(clusterID);
    } else if (!subscribed.inFlight && subscribed.timer !== null && subscribed.timerDelay === ACTIVE_POLL_MS && !isClusterActive(subscribed)) {
      scheduleNext(subscribed);
    }
  };
}

function updateSubscriberCadence(clusterID: string, sub: Subscriber, fast: boolean) {
  const entry = clusterSubscriptions.get(clusterID);
  if (!entry || !entry.subscribers.has(sub) || sub.fast === fast) return;
  const wasActive = isClusterActive(entry);
  sub.fast = fast;
  const nowActive = isClusterActive(entry);
  if (!wasActive && nowActive && !entry.inFlight) {
    void pollCluster(entry);
  } else if (wasActive && !nowActive && !entry.inFlight && entry.timer !== null && entry.timerDelay !== IDLE_POLL_MS) {
    scheduleNext(entry);
  }
}

export function scheduledBackupClusters({ data, access, unavailable }: ShellContext, hosts: Host[]) {
  if (unavailable) return [];
  const freshClusters = new Set(hosts.filter(host => convergenceLive(host)).map(host => host.cluster_id));
  return data.clusters
    .filter(item => freshClusters.has(item.id) && allows(access, "inventory.read", clusterPlace(data, item.id)))
    .map(item => item.id);
}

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

  const scheduledKey = scheduledClusters.join("\n");
  const scheduledIDs = useMemo(
    () => (scheduledKey ? scheduledKey.split("\n") : []),
    [scheduledKey],
  );

  const hostClusters = useMemo(
    () => new Map(hosts.map((h) => [h.id, h.cluster_id] as const)),
    [hosts],
  );

  const activeOps = useMemo(
    () => operations.filter((o) => backupRunKinds[o.kind] && unfinished.has(o.status)),
    [operations],
  );

  const activeClusterKey = useMemo(() => {
    const ids = new Set<string>();
    for (const op of activeOps) {
      const cid = hostClusters.get(op.host_id);
      if (cid) ids.add(cid);
    }
    return [...ids].sort().join("\n");
  }, [activeOps, hostClusters]);

  const clusterKey = useMemo(() => {
    const ids = new Set(scheduledIDs);
    if (activeClusterKey) {
      for (const cid of activeClusterKey.split("\n")) ids.add(cid);
    }
    return [...ids].sort().join("\n");
  }, [activeClusterKey, scheduledIDs]);

  const [snapshot, setSnapshot] = useState<{
    key: string;
    entries: ClusterEntry[];
  }>();
  const entries = snapshot?.key === clusterKey ? snapshot.entries : undefined;

  const activeClusterSetRef = useRef<Set<string>>(new Set());
  activeClusterSetRef.current = useMemo(
    () => new Set(activeClusterKey ? activeClusterKey.split("\n") : []),
    [activeClusterKey],
  );
  const subsRef = useRef<Map<string, Subscriber>>(new Map());

  useEffect(() => {
    if (!clusterKey) {
      setSnapshot((prev) => (prev === undefined ? prev : undefined));
      return;
    }
    const ids = clusterKey.split("\n");
    const sync = () => {
      const nextEntries: ClusterEntry[] = ids.map((clusterID) => ({
        clusterID,
        page: clusterSubscriptions.get(clusterID)?.page,
      }));
      setSnapshot((prev) => {
        const prevEntries = prev?.key === clusterKey ? prev.entries : undefined;
        if (!prevEntries) {
          const hasLive = nextEntries.some(({ page }) => (page?.progress?.length ?? 0) > 0);
          if (!hasLive) return prev === undefined ? prev : undefined;
          return { key: clusterKey, entries: nextEntries };
        }
        if (
          prevEntries.length === nextEntries.length &&
          prevEntries.every((item, i) => item.clusterID === nextEntries[i].clusterID && sameLivePage(item.page, nextEntries[i].page))
        ) {
          return prev;
        }
        return { key: clusterKey, entries: nextEntries };
      });
    };

    const subs = new Map<string, Subscriber>();
    const unsubscribes = ids.map((cid) => {
      const sub: Subscriber = {
        apiRef,
        fast: activeClusterSetRef.current.has(cid),
        onChange: sync,
      };
      subs.set(cid, sub);
      return subscribeCluster(cid, sub);
    });
    subsRef.current = subs;
    sync();

    return () => {
      subsRef.current = new Map();
      for (const unsub of unsubscribes) unsub();
    };
  }, [clusterKey]);

  useEffect(() => {
    const activeSet = activeClusterSetRef.current;
    for (const [cid, sub] of subsRef.current) {
      updateSubscriberCadence(cid, sub, activeSet.has(cid));
    }
  }, [clusterKey, activeClusterKey]);

  const { samplesByCluster, sampleEntries } = useMemo(() => {
    const byCluster = new Map<string, Record<string, BackupProgress>>();
    const byOp: Record<string, { clusterID: string; progress: BackupProgress }> = {};
    for (const { clusterID, page } of entries ?? []) {
      const map: Record<string, BackupProgress> = {};
      for (const progress of page?.progress ?? []) {
        map[progress.operation_id] = progress;
        byOp[progress.operation_id] = { clusterID, progress };
      }
      byCluster.set(clusterID, map);
    }
    return { samplesByCluster: byCluster, sampleEntries: byOp };
  }, [entries]);

  const forOperation = useCallback(
    (op: Operation) => {
      if (!backupRunKinds[op.kind] || !unfinished.has(op.status)) return undefined;
      const id = runID(op);
      const cid = hostClusters.get(op.host_id);
      if (cid) return samplesByCluster.get(cid)?.[id];
      return sampleEntries[id]?.progress;
    },
    [hostClusters, sampleEntries, samplesByCluster],
  );

  const clusterForOperation = useCallback(
    (op: Operation) => {
      if (!backupRunKinds[op.kind] || !unfinished.has(op.status)) return undefined;
      const id = runID(op);
      const cid = hostClusters.get(op.host_id);
      if (cid) return samplesByCluster.get(cid)?.[id] ? cid : undefined;
      return sampleEntries[id]?.clusterID;
    },
    [hostClusters, sampleEntries, samplesByCluster],
  );

  const { scheduled, unlisted } = useMemo(() => {
    const scheduled: ScheduledBackupProgress[] = [];
    const unlisted: UnlistedBackupProgress[] = [];
    if (!scheduledIDs.length || !entries) return { scheduled, unlisted };
    const scheduledSet = new Set(scheduledIDs);
    const known = new Set(operations.map(runID));
    for (const { clusterID, page } of entries) {
      if (!scheduledSet.has(clusterID) || !page?.progress?.length) continue;
      const runs = new Map((page.items ?? []).map(run => [run.operation_id, run] as const));
      for (const progress of page.progress) {
        if (known.has(progress.operation_id)) continue;
        const run = runs.get(progress.operation_id);
        if (run && (!unfinished.has(run.status) || !backupCreationKinds.has(run.kind))) continue;
        if (run?.kind === "backup-scheduled") scheduled.push({ run, progress, clusterID });
        // Core reports live transfers even when the task and run are both on older pages.
        else if (progress.cancel_host_id) unlisted.push({ clusterID, progress });
      }
    }
    return { scheduled, unlisted };
  }, [operations, entries, scheduledIDs]);

  return { forOperation, clusterForOperation, scheduled, unlisted };
}
