// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useMemo, useRef, useState, type MouseEvent } from "react";
import { Stack } from "@mantine/core";
import {
  IconChevronDown,
  IconChevronRight,
  IconCluster,
  IconError,
  IconInformation,
  IconRefresh,
  IconWarning,
} from "../../icons";
import { Button } from "@ui-sdk/react/button";
import { Collapsible, CollapsiblePanel, CollapsibleTrigger } from "@ui-sdk/react/collapsible";
import { Radio, RadioGroup } from "@ui-sdk/react/radio";
import {
  ClusterTelemetryChart,
  EmptyOrStaleState,
  HostLoadBarChart,
  StatusBadge,
  statusTone,
  WorkloadDonutChart,
  type AttentionCondition,
  type DonutSegment,
  type ControllerPageProps,
  type RouteId,
  type StackedBarItem,
  type TelemetryPoint,
} from "..";
import { allows, clusterPlace, pageAllowed } from "../../access";
import { backupOutcome } from "../../backup-types";
import { unfinished } from "../../dock";
import { clusterState, hostHealth } from "../../host-model";
import { relativeTime, statusLabel, taskLabel, taskTarget } from "../../labels";
import { clusterUsage } from "../../overview-model";
import { useClusterReadings } from "../../readings";
import { vmStates } from "../../shell-types";
import { storageAccess, storageOwnerFresh, storagePoolProblems } from "../../storage-model";
import type { CurrentUsage, Operation, Place, StatsHistory } from "../../types";
import { errorMessage, formatBytes as formatBytesBase } from "../format";
import { buildRouteHash } from "../routes";
import { formatAxisTime, lastNonNull, type MonitorRange } from "../vm-telemetry";
import { ClusterCard } from "./ClusterCard";

import "./overview.css";

const formatBytes = (bytes: number) => formatBytesBase(bytes, "0 B");

type OverviewRange = Exclude<MonitorRange, "1y">;
const TIMEFRAMES = {
  "10m": { label: "10 minutes", seconds: 600 },
  "24h": { label: "24 hours", seconds: 86400 },
  "30d": { label: "30 days", seconds: 30 * 86400 },
} satisfies Record<OverviewRange, { label: string; seconds: number }>;
const rangeOptions = Object.keys(TIMEFRAMES) as OverviewRange[];
const noHistories: StatsHistory[] = [];

const MAX_TELEMETRY_HOSTS = 16;
const MAX_CHART_POINTS = 60;
const MAX_LOAD_BAR_HOSTS = 10;
const MAX_RECENT_TASKS = 8;
const LIVE_STATS_POLL_MS = 10000;
function clampPercent(value: number): number {
  return Math.max(0, Math.min(100, Math.round(value * 10) / 10));
}

function currentUsage(sample: CurrentUsage | undefined, now: number) {
  return sample && Date.parse(sample.valid_until) > now ? sample : undefined;
}

function recentHostStat(history: StatsHistory | undefined, key: string, now: number) {
  if (!history) return null;
  const bucket = Math.floor((now - Date.parse(history.start)) / (history.step_seconds * 1000));
  if (!Number.isFinite(bucket) || bucket < 0) return null;
  const values = history.series.find((series) => series.key === key)?.values;
  return lastNonNull(values?.slice(Math.max(0, bucket - 1), bucket + 1));
}

function shortHostLabel(hostname: string): string {
  const short = hostname.split(".")[0] || hostname;
  return short.length > 14 ? `${short.slice(0, 13)}…` : short;
}

export function OverviewPage({
  ctx,
  clusterID,
  onSelectCluster,
  searchQuery,
  onNavigate,
  onNotify,
  conditions,
  onClearConditions,
}: ControllerPageProps) {
  const { data } = ctx;

  const [activeResource, setActiveResource] = useState<string | null>(null);
  const [timeframe, setTimeframe] = useState<OverviewRange>("10m");
  const [stats, setStats] = useState<{ key: string; histories: StatsHistory[]; error?: string }>();
  const [liveStats, setLiveStats] = useState<{ key: string; histories: StatsHistory[] }>();
  const [refreshing, setRefreshing] = useState(false);
  const [refreshTick, setRefreshTick] = useState(0);

  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  const isAllClusters = !clusterID || clusterID === "*";
  const selectedCluster = useMemo(
    () => (isAllClusters ? undefined : data.clusters.find((c) => c.id === clusterID)),
    [data.clusters, isAllClusters, clusterID],
  );
  const selectedSite = useMemo(
    () => (selectedCluster ? data.sites.find((s) => s.id === selectedCluster.site_id) : undefined),
    [data.sites, selectedCluster],
  );

  const scopedClusters = useMemo(
    () => (isAllClusters ? data.clusters : selectedCluster ? [selectedCluster] : []),
    [data.clusters, isAllClusters, selectedCluster],
  );

  const scopedHosts = useMemo(
    () => (isAllClusters ? data.hosts : data.hosts.filter((h) => h.cluster_id === clusterID)),
    [data.hosts, isAllClusters, clusterID],
  );

  const scopedHostIDs = useMemo(() => new Set(scopedHosts.map((h) => h.id)), [scopedHosts]);

  const freshHosts = useMemo(
    () => (ctx.unavailable ? [] : scopedHosts.filter((h) => h.connection === "fresh" && !h.revoked)),
    [scopedHosts, ctx.unavailable],
  );

  const staleHosts = useMemo(
    () => scopedHosts.filter((h) => h.connection !== "fresh" || h.revoked),
    [scopedHosts],
  );

  const scopedVMs = useMemo(
    () => (isAllClusters ? data.vms : data.vms.filter((v) => v.cluster_id === clusterID)),
    [data.vms, isAllClusters, clusterID],
  );

  const scopedStorage = useMemo(
    () => data.storage.filter((s) => !s.tombstone && (isAllClusters || s.cluster_id === clusterID)),
    [data.storage, isAllClusters, clusterID],
  );

  const scopedNetworks = useMemo(
    () => data.networks.filter((n) => isAllClusters || n.cluster_id === clusterID),
    [data.networks, isAllClusters, clusterID],
  );

  const scopedOperations = useMemo(() => {
    const ops = isAllClusters
      ? data.operations
      : data.operations.filter((o) => scopedHostIDs.has(o.host_id));
    return ops.map(backupOutcome).sort((a, b) => Date.parse(b.updated_at) - Date.parse(a.updated_at));
  }, [data.operations, isAllClusters, scopedHostIDs]);

  const scopedApps = useMemo(() => {
    const reports = ctx.apps?.reports;
    if (!reports) return [];
    return scopedClusters.flatMap((c) => reports[c.id]?.applications ?? []);
  }, [ctx.apps?.reports, scopedClusters]);

  const hostNameMap = useMemo(
    () => new Map(data.hosts.map((h) => [h.id, h.hostname || h.id])),
    [data.hosts],
  );
  const hostName = useCallback((id: string) => hostNameMap.get(id) ?? id, [hostNameMap]);

  // Core-owned protection summary for the active cluster (or the sole cluster when viewing All Clusters).
  const readingsClusterID = selectedCluster
    ? selectedCluster.id
    : data.clusters.length === 1
      ? data.clusters[0].id
      : "";
  const canReadClusterInventory = readingsClusterID
    ? allows(ctx.access, "inventory.read", clusterPlace(data, readingsClusterID))
    : false;
  const canReadClusterConfig = readingsClusterID
    ? allows(ctx.access, "config.read", clusterPlace(data, readingsClusterID))
    : false;
  const readings = useClusterReadings(
    ctx.api,
    canReadClusterInventory ? readingsClusterID : "",
    { protection: Boolean(readingsClusterID && canReadClusterInventory) },
    `${ctx.sseVersion ?? 0}:${refreshTick}`,
    canReadClusterConfig,
    ctx.unavailable,
  );

  // Choose up to MAX_TELEMETRY_HOSTS fresh hosts, prioritizing cluster masters.
  const masterHostIDs = useMemo(
    () => new Set(scopedClusters.map((c) => c.master_host_id)),
    [scopedClusters],
  );
  const telemetryHosts = useMemo(() => {
    const sorted = [...freshHosts].sort((a, b) => {
      const aMaster = masterHostIDs.has(a.id) ? 0 : 1;
      const bMaster = masterHostIDs.has(b.id) ? 0 : 1;
      if (aMaster !== bMaster) return aMaster - bMaster;
      return a.hostname.localeCompare(b.hostname);
    });
    return sorted.slice(0, MAX_TELEMETRY_HOSTS);
  }, [freshHosts, masterHostIDs]);

  const telemetryHostIDKey = useMemo(
    () => telemetryHosts.map((h) => h.id).join(","),
    [telemetryHosts],
  );
  const scopeKey = JSON.stringify([clusterID, telemetryHostIDKey, refreshTick]);
  const statsKey = `${scopeKey}:${timeframe}`;
  const canReadStats = !ctx.unavailable && Boolean(telemetryHostIDKey);
  const statsLoading = canReadStats && stats?.key !== statsKey;
  const histories = canReadStats && stats?.key === statsKey ? stats.histories : noHistories;
  const telemetryError = canReadStats && stats?.key === statsKey ? stats.error : undefined;
  const liveHistories = canReadStats && liveStats?.key === scopeKey ? liveStats.histories : noHistories;

  useEffect(() => {
    if (!canReadStats) {
      setStats(undefined);
      setLiveStats(undefined);
      return;
    }

    const ids = telemetryHostIDKey.split(",").filter(Boolean);
    let activeController: AbortController | null = null;
    let disposed = false;

    const fetchHistories = async (initial: boolean) => {
      if (disposed || activeController) return;
      if (!initial && typeof document !== "undefined" && document.visibilityState === "hidden") {
        return;
      }
      const controller = new AbortController();
      activeController = controller;
      const results = await Promise.allSettled(
        ids.map((id) =>
          apiRef.current<StatsHistory>(
            `hosts/${encodeURIComponent(id)}/stats?range=${timeframe}`,
            "GET",
            undefined,
            undefined,
            undefined,
            controller.signal,
          ),
        ),
      );
      if (disposed || controller.signal.aborted) return;
      activeController = null;
      const samples = results.flatMap((result) =>
        result.status === "fulfilled" && result.value
          ? [{ ...result.value, series: result.value.series || [] }]
          : [],
      );
      const rejected = results.filter(
        (result): result is PromiseRejectedResult => result.status === "rejected",
      );
      const errDetail =
        rejected.length > 0
          ? rejected.length === ids.length
            ? `Could not load host telemetry: ${errorMessage(rejected[0].reason)}`
            : `Could not load telemetry from ${rejected.length} of ${ids.length} reporting hosts.`
          : undefined;
      setStats({ key: statsKey, histories: samples, error: errDetail });
      if (timeframe === "10m") setLiveStats({ key: scopeKey, histories: samples });
    };

    void fetchHistories(true);
    const timer =
      timeframe === "10m"
        ? window.setInterval(() => {
            void fetchHistories(false);
          }, LIVE_STATS_POLL_MS)
        : undefined;

    return () => {
      disposed = true;
      if (timer !== undefined) window.clearInterval(timer);
      activeController?.abort();
    };
  }, [statsKey, scopeKey, telemetryHostIDKey, timeframe, canReadStats]);

  const handleRefresh = useCallback(async () => {
    setRefreshing(true);
    try {
      await ctx.reload();
      setRefreshTick((t) => t + 1);
    } catch {
      onNotify("Could not refresh inventory from Nex Controller", { tone: "error" });
    } finally {
      setRefreshing(false);
    }
  }, [ctx, onNotify]);

  // Aggregate cluster telemetry with the shared overview-model calculation.
  const usage = useMemo(
    () => clusterUsage(histories, scopedHosts, TIMEFRAMES[timeframe].seconds),
    [histories, scopedHosts, timeframe],
  );

  const now = Date.now();
  const historyByHost = new Map(liveHistories.map((history) => [history.id, history]));
  const hostReadings = freshHosts.map((host) => {
    const current = currentUsage(host.inventory?.current_usage, now);
    const history = historyByHost.get(host.id);
    const cpu = current?.cpu_percent ?? recentHostStat(history, "cpu.total", now);
    const used = current?.memory_used_bytes ?? recentHostStat(history, "memory.used", now);
    const total = host.inventory?.memory_bytes || recentHostStat(history, "memory.total", now);
    return { host, cpu, used, total };
  });
  let cpuSum = 0;
  let cpuCores = 0;
  let usedMemory = 0;
  let sampledMemory = 0;
  for (const { host, cpu, used, total } of hostReadings) {
    if (cpu != null && Number.isFinite(cpu)) {
      const cores = host.inventory?.cpu_count || 1;
      cpuSum += cpu * cores;
      cpuCores += cores;
    }
    if (used != null && Number.isFinite(used) && total != null && total > 0) {
      usedMemory += used;
      sampledMemory += total;
    }
  }
  const currentCPU = cpuCores > 0 ? clampPercent(cpuSum / cpuCores) : null;
  const currentMemory = sampledMemory > 0 ? clampPercent((usedMemory / sampledMemory) * 100) : null;

  const telemetryPoints = useMemo<TelemetryPoint[]>(() => {
    const length = usage.times.length;
    const cutoff = Date.now() - TIMEFRAMES[timeframe].seconds * 1000;
    const first = timeframe === "10m" ? usage.times.findIndex((time) => time >= cutoff) : 0;
    if (first >= 0 && first < length) {
      const bucketSize = Math.max(1, Math.ceil((length - first) / MAX_CHART_POINTS));
      const points: TelemetryPoint[] = [];
      for (let start = first; start < length; start += bucketSize) {
        const end = Math.min(length, start + bucketSize);
        let cpuSum = 0;
        let cpuCount = 0;
        let memSum = 0;
        let memCount = 0;
        for (let i = start; i < end; i += 1) {
          const c = usage.cpu[i];
          const m = usage.memory[i];
          if (c != null && Number.isFinite(c)) {
            cpuSum += c;
            cpuCount += 1;
          }
          if (m != null && Number.isFinite(m)) {
            memSum += m;
            memCount += 1;
          }
        }
        points.push({
          label: formatAxisTime(usage.times[end - 1], timeframe),
          cpu: cpuCount > 0 ? clampPercent(cpuSum / cpuCount) : null,
          memory: memCount > 0 ? clampPercent(memSum / memCount) : null,
        });
      }
      if (points.some((p) => p.cpu !== null || p.memory !== null)) {
        return points;
      }
    }
    if (timeframe === "10m" && (currentCPU !== null || currentMemory !== null)) {
      return [
        {
          label: "Now",
          cpu: currentCPU,
          memory: currentMemory,
        },
      ];
    }
    return [];
  }, [usage, timeframe, currentCPU, currentMemory]);

  // KPI 1: Running VMs & active migrations
  const vmSummary = useMemo(() => {
    const { running, unknown } = vmStates(scopedVMs, scopedHosts, ctx.unavailable);
    const stopped = Math.max(0, scopedVMs.length - running.length - unknown);
    const migratingIDs = new Set<string>();
    const reportingMasters = new Set(freshHosts.map(host => host.id));
    const reportingClusters = new Set(scopedClusters.filter(cluster => reportingMasters.has(cluster.master_host_id)).map(cluster => cluster.id));
    for (const vm of scopedVMs) {
      if (!reportingClusters.has(vm.cluster_id)) continue;
      if (vm.pending_migration && vm.pending_migration.stage !== "abort-target") migratingIDs.add(vm.id);
      if (vm.cross_site && !vm.cross_site.committed) migratingIDs.add(vm.id);
    }
    for (const h of freshHosts) {
      for (const m of h.inventory?.managed?.cluster_vm_migrations ?? []) {
        if (m.stage !== "abort-target") migratingIDs.add(m.vm_id);
      }
    }
    return {
      running: running.length,
      unknown,
      stopped,
      total: scopedVMs.length,
      migrations: migratingIDs.size,
    };
  }, [scopedVMs, scopedHosts, scopedClusters, freshHosts, ctx.unavailable]);

  // KPI 2: Online hosts & master
  const hostSummary = useMemo(() => {
    const total = scopedHosts.length;
    const online = freshHosts.length;
    const offline = total - online;
    const pct = total > 0 ? Math.round((online / total) * 100) : 0;
    const degradedFresh = freshHosts.filter((h) => hostHealth(h).status !== "healthy").length;
    const masterHost = selectedCluster
      ? scopedHosts.find((h) => h.id === selectedCluster.master_host_id)
      : undefined;
    const parts: string[] = [];
    if (masterHost) {
      parts.push(`${masterHost.hostname} master`);
    } else if (scopedClusters.length > 0) {
      parts.push(`${scopedClusters.length} ${scopedClusters.length === 1 ? "cluster" : "clusters"}`);
    }
    if (offline > 0) {
      parts.push(`${offline} not reporting`);
    } else if (degradedFresh > 0) {
      parts.push(`${degradedFresh} degraded`);
    } else if (online > 0) {
      parts.push("all healthy");
    }
    return { total, online, offline, degradedFresh, pct, caption: parts.join(" · ") || "No hosts in scope" };
  }, [scopedHosts, freshHosts, selectedCluster, scopedClusters.length]);

  const memorySummary = currentMemory === null
    ? {
        primary: "Unknown",
        denominator: undefined as string | undefined,
        meterPct: null as number | null,
        accent: "muted" as const,
        delta: undefined as string | undefined,
        deltaTone: "neutral" as const,
        caption: "No current host memory readings",
      }
    : {
        primary: formatBytes(usedMemory),
        denominator: undefined as string | undefined,
        meterPct: Math.round(currentMemory),
        accent: (currentMemory >= 85 ? "bad" : "info") as "bad" | "info",
        delta: `${Math.round(currentMemory)}%`,
        deltaTone: (currentMemory >= 85 ? "negative" : "positive") as "negative" | "positive",
        caption: `Of ${formatBytes(sampledMemory)} sampled capacity`,
      };

  // KPI 4: Storage & Core-owned backups
  const scopePlace: Place | undefined = selectedCluster
    ? clusterPlace(data, selectedCluster.id)
    : undefined;
  const canOpenBackups = pageAllowed(ctx.access, "backups", scopePlace);
  const canOpenApps = pageAllowed(ctx.access, "apps", scopePlace);

  const storageBackupSummary = useMemo(() => {
    let healthy = 0;
    let degraded = 0;
    let unreported = 0;
    for (const store of scopedStorage) {
      if (ctx.unavailable || !storageOwnerFresh(store, scopedHosts)) {
        unreported += 1;
      } else if (store.status !== "succeeded" || store.access?.error) {
        degraded += 1;
      } else if (!store.access?.status || store.access.status === "unknown") {
        if (storagePoolProblems(store).length > 0) degraded += 1;
        else unreported += 1;
      } else if (statusTone(storageAccess(store)) === "ok") {
        healthy += 1;
      } else {
        degraded += 1;
      }
    }

    const vmOutcomes = Object.values(readings.protection?.vms ?? {});
    const appOutcomes = Object.values(readings.protection?.apps ?? {});
    const allOutcomes = [...vmOutcomes, ...appOutcomes];
    const successfulBackups = allOutcomes.filter((outcome) => outcome.result === "succeeded").length;

    const activeBackups = scopedOperations.filter(
      (o) =>
        unfinished.has(o.status) &&
        (o.kind.startsWith("backup-") || o.kind === "app-backup-now"),
    ).length;

    let delta: string | undefined;
    let deltaTone: "positive" | "negative" | "neutral" = "neutral";
    if (allOutcomes.length > 0) {
      delta = `${successfulBackups}/${allOutcomes.length} succeeded`;
      deltaTone = successfulBackups === allOutcomes.length ? "positive" : "negative";
    } else if (scopedStorage.length > 0) {
      if (degraded > 0) {
        delta = `${degraded} need attention`;
        deltaTone = "negative";
      } else if (unreported > 0) {
        delta = `${unreported} unknown`;
      } else {
        delta = "Healthy";
        deltaTone = "positive";
      }
    }

    let caption = "Storage & backups on your hosts";
    if (activeBackups > 0) {
      caption = `${activeBackups} backup ${activeBackups === 1 ? "run" : "runs"} active`;
    } else if (allOutcomes.length > 0) {
      caption = "Latest recorded backup results";
    } else if (scopedStorage.length > 0) {
      caption = "Pools with confirmed health";
    }
    if (unreported > 0) caption += ` · ${unreported} unknown`;

    const accent: "ok" | "warn" | "bad" | "muted" =
      degraded > 0 || deltaTone === "negative"
        ? "bad"
        : unreported > 0
          ? "warn"
          : scopedStorage.length > 0
            ? "ok"
            : "muted";
    const meterPct = scopedStorage.length > 0 ? Math.round((healthy / scopedStorage.length) * 100) : null;

    return {
      primary: String(healthy),
      denominator: `/ ${scopedStorage.length}`,
      meterPct,
      accent,
      delta,
      deltaTone,
      caption,
    };
  }, [scopedStorage, scopedHosts, readings.protection, scopedOperations, ctx.unavailable]);

  const resources: (DonutSegment & { route?: RouteId })[] = [
    { name: "Virtual machines", value: scopedVMs.length, color: "var(--nex-workload-vms)", route: "vms" },
    ...(canOpenApps
      ? [{ name: "Applications", value: scopedApps.length, color: "var(--nex-workload-apps)", route: "apps" as const }]
      : []),
    {
      name: "Storage pools", value: scopedStorage.length, color: "var(--nex-workload-storage)",
      route: canReadClusterConfig || scopedStorage.length > 0 ? "storage" : undefined,
    },
    {
      name: "Networks", value: scopedNetworks.length, color: "var(--nex-workload-networks)",
      route: canReadClusterConfig || scopedNetworks.length > 0 ? "networks" : undefined,
    },
  ];

  const reportingRows = hostReadings
    .map(({ host, cpu, used, total }) => ({
      label: shortHostLabel(host.hostname),
      primary: cpu != null && Number.isFinite(cpu) ? clampPercent(cpu) : null,
      secondary: used != null && Number.isFinite(used) && total != null && total > 0
        ? clampPercent((used / total) * 100)
        : null,
    }))
    .filter(({ primary, secondary }) => primary !== null || secondary !== null)
    .sort((a, b) => a.label.localeCompare(b.label));
  const bars: StackedBarItem[] = reportingRows.slice(0, MAX_LOAD_BAR_HOSTS);
  const missingHostReadings = scopedHosts.length - reportingRows.length;
  const missingMetric = bars.some(({ primary, secondary }) => primary === null || secondary === null);
  const truncatedHosts = reportingRows.length > MAX_LOAD_BAR_HOSTS;

  // Recent tasks filtered by topbar searchQuery
  const filteredTasks = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const matched = !q
      ? scopedOperations
      : scopedOperations.filter((op: Operation) => {
          const label = taskLabel(op, data.vms).toLowerCase();
          const target = taskTarget(op, data.vms, hostName).toLowerCase();
          const host = hostName(op.host_id).toLowerCase();
          const actor = (op.actor || "").toLowerCase();
          const status = `${op.status} ${statusLabel(op.status)} ${op.status === "running" ? "in progress" : ""}`.toLowerCase();
          const error = (op.error || "").toLowerCase();
          return (
            label.includes(q) ||
            target.includes(q) ||
            host.includes(q) ||
            actor.includes(q) ||
            status.includes(q) ||
            error.includes(q) ||
            op.kind.toLowerCase().includes(q)
          );
        });
    return {
      totalMatches: matched.length,
      items: matched.slice(0, MAX_RECENT_TASKS),
    };
  }, [scopedOperations, searchQuery, data.vms, hostName]);

  // Navigate when clicking an AttentionCondition row
  const handleConditionClick = useCallback(
    (condition: AttentionCondition) => {
      const href = condition.href || "";
      const cleaned = href.startsWith("#") ? href.slice(1) : href;
      const parts = cleaned.split("/").filter(Boolean).map((p) => {
        try {
          return decodeURIComponent(p);
        } catch {
          return p;
        }
      });
      const [first, second] = parts;
      if (first === "hosts" && second) {
        onNavigate("hosts", { drawer: second, drawerKind: "host" });
        return;
      }
      if (first === "vms" && second) {
        onNavigate("vms", { drawer: second, drawerKind: "vm" });
        return;
      }
      if (first === "storage") {
        if (second) {
          onNavigate("storage", { drawer: second, drawerKind: "storage" });
        } else {
          onNavigate("storage");
        }
        return;
      }
      if (first === "networks") {
        if (second) {
          onNavigate("networks", { drawer: second, drawerKind: "network" });
        } else {
          onNavigate("networks");
        }
        return;
      }
      if (first === "tasks") {
        onNavigate("activity", second ? { tab: "tasks", item: second } : { tab: "tasks" });
        return;
      }
      if (href) {
        window.location.hash = href;
      }
    },
    [onNavigate],
  );

  // Loading state before first inventory hydration
  if (ctx.loading && data.hosts.length === 0) {
    return (
      <Stack gap="md">
        <header className="overview-heading">
          <div>
            <h1>Cluster overview</h1>
            <p>Loading inventory</p>
          </div>
        </header>
        <EmptyOrStaleState
          variant="loading"
          title="Loading cluster inventory"
          description="Connecting to Nex Controller to read live host, storage, and workload status."
        />
      </Stack>
    );
  }

  // Unreachable Controller with no cached inventory yet
  if (ctx.unavailable && data.hosts.length === 0) {
    return (
      <Stack gap="md">
        <header className="overview-heading">
          <div>
            <h1>Cluster overview</h1>
            <p>Controller unreachable</p>
          </div>
        </header>
        <EmptyOrStaleState
          variant="error"
          title="Nex Controller is unreachable"
          description="Live inventory cannot be read right now. Running workloads on Nex Core hosts continue unaffected and are never assumed stopped."
          actionLabel="Retry"
          onAction={() => void handleRefresh()}
          busy={ctx.busy || refreshing}
        />
      </Stack>
    );
  }

  // Empty state: fresh Controller with zero enrolled hosts
  if (!ctx.loading && !ctx.unavailable && data.hosts.length === 0) {
    const enrollableSite = data.sites.find((s) =>
      allows(ctx.access, "host.enroll", { site_id: s.id }),
    );
    const canEnrollAny = Boolean(enrollableSite) || allows(ctx.access, "host.enroll");
    const canCreateSite = data.sites.length === 0 && allows(ctx.access, "site.manage", {});

    let emptyActionLabel: string | undefined;
    let emptyAction: (() => void) | undefined;
    if (data.sites.length > 0 && canEnrollAny) {
      emptyActionLabel = "Add first host";
      emptyAction = () => ctx.dialogs.addHost(enrollableSite?.id ?? data.sites[0]?.id);
    } else if (canCreateSite) {
      emptyActionLabel = "Create first site";
      emptyAction = () => ctx.dialogs.createSite();
    } else if (canEnrollAny) {
      emptyActionLabel = "Add first host";
      emptyAction = () => ctx.dialogs.addHost(data.sites[0]?.id);
    }

    return (
      <Stack gap="md">
        <header className="overview-heading">
          <div>
            <h1>Cluster overview</h1>
            <p>0 hosts enrolled</p>
          </div>
        </header>
        <EmptyOrStaleState
          variant="empty"
          title="No Nex Core hosts enrolled yet"
          description={
            data.sites.length === 0
              ? "Create a site and enroll your first Nex Core host to form a cluster. Each host keeps its own workload settings."
              : "Enroll your first Nex Core host to automatically create its cluster and start managing VMs, storage, networks, and backups."
          }
          actionLabel={emptyActionLabel}
          onAction={emptyAction}
        />
      </Stack>
    );
  }

  const scopeName = isAllClusters
    ? `${data.sites.length} ${data.sites.length === 1 ? "site" : "sites"} · ${data.clusters.length} ${data.clusters.length === 1 ? "cluster" : "clusters"}`
    : `${selectedSite?.name ?? "Unknown site"} / ${selectedCluster?.name ?? clusterID}`;
  const staleNames = staleHosts.slice(0, 3).map((h) => h.hostname || h.id).join(", ");
  const staleOverflow = staleHosts.length > 3 ? ` and ${staleHosts.length - 3} more` : "";
  const storageRoute = canOpenBackups ? "backups" : "storage";
  const metrics = [
    {
      label: "Running VMs",
      primary: String(vmSummary.running),
      denominator: `/ ${vmSummary.total}`,
      meterPct: vmSummary.total > 0 ? Math.round((vmSummary.running / vmSummary.total) * 100) : null,
      accent: ctx.unavailable || vmSummary.unknown > 0 ? "warn" : vmSummary.total > 0 ? "info" : "muted",
      delta: vmSummary.unknown > 0 ? `${vmSummary.unknown} unknown` : `${vmSummary.stopped} stopped`,
      deltaTone: vmSummary.unknown > 0 ? "negative" : "neutral",
      caption: vmSummary.migrations > 0
        ? `${vmSummary.migrations} active ${vmSummary.migrations === 1 ? "migration" : "migrations"}`
        : "Virtual machines in scope",
      route: "vms",
    },
    {
      label: "Reporting hosts",
      primary: String(hostSummary.online),
      denominator: `/ ${hostSummary.total}`,
      meterPct: hostSummary.total > 0 ? hostSummary.pct : null,
      accent: ctx.unavailable || hostSummary.offline > 0 || hostSummary.degradedFresh > 0
        ? "warn"
        : hostSummary.total > 0
          ? "ok"
          : "muted",
      delta: hostSummary.total > 0 ? `${hostSummary.pct}%` : undefined,
      deltaTone: hostSummary.offline > 0 ? "negative" : "positive",
      caption: hostSummary.caption,
      route: "hosts",
    },
    {
      label: "Memory used",
      ...memorySummary,
      route: "hosts",
    },
    {
      label: "Storage & backups",
      ...storageBackupSummary,
      route: storageRoute,
    },
  ] as const;
  const criticalCount = conditions.filter((condition) => condition.tone === "bad").length;
  const isPlainClick = (event: MouseEvent<HTMLAnchorElement>) =>
    !event.defaultPrevented &&
    event.button === 0 &&
    !event.metaKey &&
    !event.ctrlKey &&
    !event.shiftKey &&
    !event.altKey;
  const routeHref = (route: RouteId, params?: Record<string, string>) =>
    buildRouteHash(route, {
      ...params,
      cluster: params?.cluster ?? (!isAllClusters ? clusterID : undefined),
    });

  return (
    <div className="overview-page">
      <header className="overview-heading">
        <div>
          <h1>Cluster overview</h1>
          <p>{scopeName}</p>
        </div>
        <Button
          className="overview-control overview-refresh"
          aria-label="Refresh inventory and telemetry"
          disabled={refreshing}
          focusableWhenDisabled
          pendingAnnouncement="Refreshing inventory and telemetry"
          onClick={handleRefresh}
        >
          <IconRefresh size={17} aria-hidden="true" />
          Refresh
        </Button>
      </header>

      {ctx.unavailable && (
        <EmptyOrStaleState
          variant="error"
          compact
          title="Nex Controller is unreachable"
          description="Showing last observed inventory. VM states are reported as Unknown until connectivity returns."
          actionLabel="Retry"
          onAction={() => void handleRefresh()}
          busy={ctx.busy || refreshing}
        />
      )}
      {!ctx.unavailable && staleHosts.length > 0 && (
        <EmptyOrStaleState
          variant="stale"
          compact
          title={`${staleHosts.length} ${staleHosts.length === 1 ? "host is" : "hosts are"} not reporting`}
          description={`${staleNames}${staleOverflow}. VMs on these hosts are shown as Unknown and never assumed stopped.`}
          actionLabel="Inspect hosts"
          onAction={() => onNavigate("hosts")}
        />
      )}

      {conditions.length > 0 && (
        <Collapsible className="overview-attention">
          <CollapsibleTrigger className="overview-row overview-attention-trigger">
            <strong>Needs attention</strong>
            {criticalCount !== conditions.length && (
              <span className="overview-attention-count">
                {conditions.length} {conditions.length === 1 ? "notice" : "notices"}
              </span>
            )}
            {criticalCount > 0 && <span className="overview-attention-critical">{criticalCount} critical</span>}
            <IconChevronDown size={15} aria-hidden="true" className="overview-disclosure" />
          </CollapsibleTrigger>
          <CollapsiblePanel className="overview-attention-panel">
            <ul className="overview-list">
              {conditions.map((condition) => {
                const critical = condition.tone === "bad";
                const warning = condition.tone === "warn";
                const Icon = critical ? IconError : warning ? IconWarning : IconInformation;
                return (
                  <li key={`${condition.href}:${condition.title}:${condition.detail}`}>
                    <Button className="overview-row overview-notice" onClick={() => handleConditionClick(condition)}>
                      <Icon
                        size={16}
                        className="overview-notice-status"
                        data-tone={condition.tone}
                        role="img"
                        aria-label={critical ? "Critical" : warning ? "Warning" : "Notice"}
                      />
                      <span className="overview-row-text">
                        <strong>{condition.title}</strong>
                        {condition.detail && <span>{condition.detail}</span>}
                      </span>
                      <IconChevronRight className="overview-arrow" size={15} aria-hidden="true" />
                    </Button>
                  </li>
                );
              })}
            </ul>
            <Button className="overview-control overview-clear-notices" onClick={() => onClearConditions(clusterID || "*")}>
              Clear notices
            </Button>
          </CollapsiblePanel>
        </Collapsible>
      )}

      {readingsClusterID && <ClusterCard ctx={ctx} clusterID={readingsClusterID} />}

      <div className="overview-metrics nex-card">
        {metrics.map(({ label, primary, denominator, meterPct, accent, delta, deltaTone, caption, route }) => (
          <a
            className="overview-metric"
            data-accent={accent}
            key={label}
            href={routeHref(route)}
            onClick={(event) => {
              if (isPlainClick(event)) {
                event.preventDefault();
                onNavigate(route);
              }
            }}
          >
            <span className="overview-metric-top">
              <span className="overview-metric-label">{label}</span>
              <span className="overview-metric-dot" aria-hidden="true" />
            </span>
            <span className="overview-metric-values">
              <strong>
                {primary}
                {denominator && <span className="overview-metric-denom"> {denominator}</span>}
              </strong>
              {delta && <span className="overview-metric-delta" data-tone={deltaTone}>{delta}</span>}
            </span>
            <span className="overview-metric-meter" aria-hidden="true">
              {meterPct !== null && (
                <span
                  className="overview-metric-meter-fill"
                  style={{ width: `${Math.max(0, Math.min(100, meterPct))}%` }}
                />
              )}
            </span>
            <span className="overview-metric-caption">{caption}</span>
          </a>
        ))}
      </div>

      <div className="overview-columns">
        <section className="overview-panel overview-telemetry nex-card">
          <header className="overview-panel-heading">
            <div>
              <h2>Cluster CPU &amp; memory utilization (%)</h2>
              <p>
                {timeframe === "10m" ? "Live 10-minute cluster average (%)" : `Last ${TIMEFRAMES[timeframe].label} · cluster average (%)`}
                {freshHosts.length > MAX_TELEMETRY_HOSTS ? ` · ${MAX_TELEMETRY_HOSTS} of ${freshHosts.length} reporting hosts` : ""}
              </p>
            </div>
            <RadioGroup<OverviewRange>
              aria-label="Telemetry timeframe"
              className="overview-range"
              value={timeframe}
              onValueChange={(range) => { if (range) setTimeframe(range); }}
            >
              {rangeOptions.map((range) => (
                <Radio key={range} value={range} aria-label={`${range}, ${TIMEFRAMES[range].label}`}>{range}</Radio>
              ))}
            </RadioGroup>
          </header>
          {telemetryError && telemetryPoints.length === 0 ? (
            <EmptyOrStaleState
              variant="error"
              compact
              title="Cluster telemetry unavailable"
              description={telemetryError}
              actionLabel="Retry"
              onAction={() => setRefreshTick((t) => t + 1)}
              busy={statsLoading || refreshing}
            />
          ) : (
            <>
              {telemetryError && (
                <EmptyOrStaleState
                  variant="error"
                  compact
                  title="Partial telemetry"
                  description={telemetryError}
                  actionLabel="Retry"
                  onAction={() => setRefreshTick((t) => t + 1)}
                  busy={statsLoading || refreshing}
                />
              )}
              <ClusterTelemetryChart
                data={telemetryPoints}
                height={244}
                primaryLabel="CPU"
                secondaryLabel="Memory"
                emptyMessage={ctx.unavailable
                  ? "Telemetry unavailable while Nex Controller is unreachable."
                  : statsLoading
                    ? "Loading host telemetry…"
                    : freshHosts.length === 0
                      ? "No hosts are currently reporting telemetry."
                      : "No samples in this timeframe."}
              />
            </>
          )}
        </section>

        <section className="overview-panel nex-card">
          <header className="overview-panel-heading">
            <div>
              <h2>Inventory mix by category</h2>
              <p>Configured resources in scope</p>
            </div>
          </header>
          <WorkloadDonutChart data={resources} totalLabel="Resources" size={116}
            activeSegment={activeResource} onActiveSegmentChange={setActiveResource}
          />
          <ul className="overview-list overview-resources">
            {resources.map(({ name, value, color, route }) => {
              const content = (
                <>
                  <span className="overview-resource-dot" style={{ background: color }} />
                  <span className="overview-row-text">{name}</span>
                  <strong>{value}</strong>
                  <IconChevronRight size={14} aria-hidden="true" visibility={route ? "visible" : "hidden"} />
                </>
              );
              return (
                <li key={name}
                  data-highlighted={activeResource === name || undefined}
                  onMouseEnter={() => setActiveResource(name)}
                  onMouseLeave={() => setActiveResource(null)}
                >
                  {route
                    ? (
                      <a
                        className="overview-row"
                        href={routeHref(route)}
                        onClick={(event) => {
                          if (isPlainClick(event)) {
                            event.preventDefault();
                            onNavigate(route);
                          }
                        }}
                        onFocus={() => setActiveResource(name)}
                        onBlur={() => setActiveResource(null)}
                      >
                        {content}
                      </a>
                    )
                    : <div className="overview-row">{content}</div>}
                </li>
              );
            })}
          </ul>
        </section>
      </div>

      <div className="overview-columns overview-detail-columns">
        <section className="overview-panel nex-card">
          <header className="overview-panel-heading">
            <div>
              <h2>Per-host CPU &amp; memory load (%)</h2>
              <p>Latest reported utilization per host (%)</p>
            </div>
            <a
              className="overview-control"
              href={routeHref("hosts")}
              onClick={(event) => {
                if (isPlainClick(event)) {
                  event.preventDefault();
                  onNavigate("hosts");
                }
              }}
            >
              View hosts
            </a>
          </header>
          <HostLoadBarChart
            data={bars}
            primaryLabel="CPU"
            secondaryLabel="Memory"
            height={212}
            grouped
          />
          {(missingHostReadings > 0 || missingMetric || truncatedHosts) && (
            <p className="overview-note">
              {missingHostReadings > 0 && `${missingHostReadings} ${missingHostReadings === 1 ? "host has" : "hosts have"} no current readings. `}
              {missingMetric && "Missing metrics are omitted. "}
              {truncatedHosts && `Showing the first ${MAX_LOAD_BAR_HOSTS} reporting hosts.`}
            </p>
          )}
        </section>

        <section className="overview-panel nex-card">
          <header className="overview-panel-heading">
            <div>
              <h2>Recent tasks</h2>
              {searchQuery.trim() && <p>{filteredTasks.totalMatches} {filteredTasks.totalMatches === 1 ? "match" : "matches"}</p>}
            </div>
            <a
              className="overview-control"
              href={routeHref("activity")}
              onClick={(event) => {
                if (isPlainClick(event)) {
                  event.preventDefault();
                  onNavigate("activity");
                }
              }}
            >
              View all
            </a>
          </header>
          {filteredTasks.items.length === 0 ? (
            <p className="overview-note">
              {searchQuery.trim() ? `No cluster tasks match "${searchQuery.trim()}"` : "No recent cluster tasks reported yet."}
            </p>
          ) : (
            <ul className="overview-list overview-tasks">
              {filteredTasks.items.map((op) => {
                const host = hostName(op.host_id);
                const target = taskTarget(op, data.vms, hostName);
                const taskParams = { tab: "tasks", item: op.id };
                return (
                  <li key={op.id}>
                    <a
                      className="overview-row overview-task"
                      href={routeHref("activity", taskParams)}
                      onClick={(event) => {
                        if (isPlainClick(event)) {
                          event.preventDefault();
                          onNavigate("activity", taskParams);
                        }
                      }}
                    >
                      <span className="overview-row-text">
                        <strong>{taskLabel(op, data.vms)}</strong>
                        <span>{target === host ? host : `${target} · ${host}`}{op.actor ? ` · ${op.actor}` : ""}</span>
                        {op.error && <span className={op.status === "failed" || op.status === "needs_attention" ? "overview-task-error" : undefined}>{op.error}</span>}
                      </span>
                      <span className="overview-task-status">
                        <StatusBadge status={op.status === "running" ? "in_progress" : op.status} label={statusLabel(op.status)} size="xs" />
                        <time dateTime={op.updated_at} title={op.updated_at}>{relativeTime(op.updated_at)}</time>
                      </span>
                      <IconChevronRight className="overview-arrow" size={15} aria-hidden="true" />
                    </a>
                  </li>
                );
              })}
            </ul>
          )}
        </section>
      </div>

      {isAllClusters && scopedClusters.length > 1 && (
        <section className="overview-panel nex-card">
          <header className="overview-panel-heading"><h2>Clusters at a glance</h2></header>
          <ul className="overview-list overview-clusters">
            {scopedClusters.map((cluster) => {
              const hosts = scopedHosts.filter((host) => host.cluster_id === cluster.id);
              const online = freshHosts.filter((host) => host.cluster_id === cluster.id).length;
              const vms = scopedVMs.filter((vm) => vm.cluster_id === cluster.id);
              const { running, unknown } = vmStates(vms, hosts, ctx.unavailable);
              const site = data.sites.find(({ id }) => id === cluster.site_id);
              const master = hosts.find(({ id }) => id === cluster.master_host_id);
              const state = clusterState(hosts, ctx.unavailable);
              const status = state.dot === "ok" ? "online" : state.dot === "bad" ? "offline" : state.dot === "warn" ? "degraded" : "unknown";
              const apps = pageAllowed(ctx.access, "apps", clusterPlace(data, cluster.id))
                ? ctx.apps?.reports[cluster.id]?.applications?.length ?? 0
                : 0;
              return (
                <li key={cluster.id}>
                  <a
                    className="overview-row"
                    href={buildRouteHash("overview", { cluster: cluster.id })}
                    onClick={(event) => {
                      if (isPlainClick(event)) {
                        event.preventDefault();
                        onSelectCluster(cluster.id);
                      }
                    }}
                  >
                    <IconCluster size={18} aria-hidden="true" />
                    <span className="overview-row-text">
                      <strong>{cluster.name}</strong>
                      <span>{[site?.name, master?.hostname].filter(Boolean).join(" · ")}</span>
                      <span>{online}/{hosts.length} hosts · {running.length}/{vms.length} VMs{unknown > 0 ? ` · ${unknown} unknown` : ""}{apps > 0 ? ` · ${apps} apps` : ""}</span>
                    </span>
                    <StatusBadge status={status} label={state.label} size="xs" />
                    <IconChevronRight size={15} aria-hidden="true" />
                  </a>
                </li>
              );
            })}
          </ul>
        </section>
      )}
    </div>
  );
}
