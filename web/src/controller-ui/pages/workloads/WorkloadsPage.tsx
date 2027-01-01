// SPDX-License-Identifier: AGPL-3.0-only
// VMs and Docker Swarm apps share a list that renders progressively for large inventories.
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  Box,
  Button,
  Group,
  Menu,
  Modal,
  Paper,
  SegmentedControl,
  Stack,
  Tabs,
  Text,
  Title,
  Tooltip,
} from "@mantine/core";
import {
  IconApplication,
  IconCheck,
  IconChevronDown,
  IconClose,
  IconCompose,
  IconCopy,
  IconHide,
  IconHostUnknown,
  IconHosts,
  IconMenu,
  IconPlus,
  IconRefresh,
  IconRestart,
  IconSearch,
  IconShow,
  IconSnapshot,
  IconTag,
  IconVm,
  IconWarning,
} from "../../../icons";
import {
  ConfirmModal,
  EmptyOrStaleState,
  InlineAlert,
  MetricStrip,
  type ControllerPageProps,
  type MetricStripItem,
} from "../..";
import { allows, clusterPlace, pageAllowed, refusal, vmAllows } from "../../../access";
import {
  appChangeBlock,
  appsReportBlock,
  appLogo,
  appState,
  appsVisible,
  consoleRefusal,
  errorText,
  findEntry,
  moveTargets,
  powerApp,
  usageHosts,
  useAppsUsage,
  type AppStatus,
  type AppsReport,
  type HostUsage,
} from "../../../apps-model";
import type { Member, MembersReport } from "../../../cluster-types";
import { guestLogoID, guestLogoSrc } from "../../../guest-os";
import { relativeTime } from "../../../labels";
import { agreedTagColour, tagColourFor } from "../../../tag-colours";
import type { VM } from "../../../managed";
import { hostActionStates, vmActionBlocks, type PowerAction } from "../../../object-actions";
import { useClusterReadings } from "../../../readings";
import type { Cluster, Host, Operation } from "../../../types";
import { pendingMigrationBlocksPower } from "../../../vm-migrate-model";
import { bulkPowerBlocker, submitBulkPower } from "../../../vm-operations";
import { powerActions, vmAddressReason } from "../../../vm-state";
import { TagChip } from "../../TagChip";
import { changeTagColour, TagColourPicker } from "../../TagColourPicker";
import { AppsPage } from "../apps/AppsPage";
import { AppInspectorDrawer } from "../apps/AppInspectorDrawer";
import {
  AppInstallModal,
  AppUpdateModal,
  type InstallModalMode,
} from "../apps/AppInstallModal";
import { ClearKeptAppModal, type ClearKeptAppTarget } from "../apps/ClearKeptAppModal";
import { EvacuationModal, type EvacuationModalMode } from "../hosts/EvacuationModal";
import { VMInspectorDrawer } from "../vms/VMInspectorDrawer";
import {
  CreateVMModal,
  CrossSiteMoveModal,
  DeleteVMModal,
  MigrateVMModal,
  settleBlocker,
  SnapshotSettleModal,
} from "../vms/VMModals";
import { buildScaleFixture } from "./scale-fixture";
import {
  AddTagModal,
  HostMaintenanceModal,
  LeftOutNote,
  QuickAppMoveModal,
  QuickBackupModal,
  QuickSnapshotModal,
  type ActionAppTarget,
} from "./WorkloadsActionModals";
import {
  LARGE_CLUSTER_THRESHOLD,
  MOVING_RESTARTING_WINDOW_MS,
  UNPLACED_GROUP_KEY,
  UNTAGGED_GROUP_KEY,
  UNTAGGED_GROUP_LABEL,
  appContainerTotals,
  appPrimaryAddress,
  appStatusInfo,
  compareGroups,
  effectiveHideEmpty,
  formatCpuPercent,
  formatMemoryAmount,
  freshCurrentUsage,
  groupActionTargets,
  hostStatusInfo,
  isAppHostUnknown,
  isAppNeverStarted,
  loadWorkloadsPrefs,
  naturalCompare,
  newestAppEventMs,
  resolveAppPlacementHostIDs,
  resolveGroupOpen,
  saveWorkloadsPrefs,
  hostnameParts,
  splitHighlight,
  tagStatusTone,
  visibleTagChips,
  vmPrimaryAddress,
  vmStatusInfo,
  type GroupMode,
  type SortKey,
  type StatusTone,
  type WorkloadStatusInfo,
  type WorkloadsPrefs,
} from "./workloads-model";

import "./workloads.css";

declare const __NEX_DEV__: boolean;

type WorkloadsSection = "list" | "catalogue" | "runtime";
type KindFilter = "all" | "vm" | "app";
type StateFilter = "all" | "running" | "stopped" | "unknown";

type BulkVMTargetItem = {
  vm: VM;
  skip: string;
  accepted?: boolean;
};

type BulkVMPowerState = {
  account: string;
  selection: string[];
  key: string;
  action: PowerAction;
  targets: BulkVMTargetItem[];
  apps: AppRowEntry[];
  appAction: "start" | "stop" | "restart";
  leftOut: string[];
};

type AppRowEntry = {
  cluster: Cluster;
  report: AppsReport;
  app: AppStatus;
  key: string;
};

type WorkloadRow =
  | {
      kind: "vm";
      rowKey: string;
      selectionId: string;
      name: string;
      vm: VM;
      hostId: string;
      hostName: string;
      status: WorkloadStatusInfo;
      cpuPct: number | null;
      memUsedBytes: number | null;
      memReservedBytes: number | null;
      address: string;
      logoURL: string;
      detailsText: string;
      noBackupPolicy: false;
      tags: string[];
      hostStale: boolean;
    }
  | {
      kind: "app";
      rowKey: string;
      selectionId: string;
      name: string;
      entry: AppRowEntry;
      hostId: string;
      hostName: string;
      status: WorkloadStatusInfo;
      cpuPct: number | null;
      memUsedBytes: number | null;
      memReservedBytes: number | null;
      address: string;
      logoURL: string;
      detailsText: string;
      noBackupPolicy: boolean;
      tags: string[];
      hostStale: boolean;
    };

type HostListGroup = {
  kind: "host";
  id: string;
  prefKey: string;
  host?: Host;
  cluster?: Cluster;
  name: string;
  role: string;
  tone: "green" | "red";
  staleText: string;
  cpuPct: number | null;
  memPct: number | null;
  memUsedBytes: number | null;
  memTotalBytes: number | null;
  memFreeBytes: number | null;
  items: WorkloadRow[];
  totalUnfilteredCount: number;
};

type TagListGroup = {
  kind: "tag";
  id: string;
  prefKey: string;
  name: string;
  isUntagged: boolean;
  tone: StatusTone;
  hostCount: number;
  vmCount: number;
  appCount: number;
  runningCount: number;
  stoppedCount: number;
  memUsedBytes: number | null;
  items: WorkloadRow[];
};

const vmPowerAction = (kind: "start" | "stop" | "restart"): PowerAction["action"] =>
  kind === "start" ? "start" : kind === "stop" ? "shutdown" : "reboot";

const rowClusterID = (row: WorkloadRow) => (row.kind === "vm" ? row.vm.cluster_id : row.entry.cluster.id);

const START_POWER_ACTION = powerActions.find((a) => a.action === "start")!;
const STOP_POWER_ACTION = powerActions.find((a) => a.action === "shutdown")!;
const REBOOT_POWER_ACTION = powerActions.find((a) => a.action === "reboot")!;
const GROUP_BATCH_SIZE = 40;
const FLAT_BATCH_SIZE = 120;

const GROUP_MODE_LABELS: Record<GroupMode, string> = {
  host: "Host",
  tag: "Tag",
  none: "None",
};

const SORT_LABELS: Record<SortKey, string> = {
  name: "Name",
  workloads: "Most workloads",
  cpu: "CPU",
  "ram-pressure": "RAM pressure",
  "free-ram": "Free RAM",
};

function appLiveHostIDs(app: AppStatus): string[] {
  const ids = new Set<string>();
  for (const copy of app.copies ?? []) {
    if (copy.host_id) ids.add(copy.host_id);
  }
  for (const h of app.hosts ?? []) {
    if (h) ids.add(h);
  }
  return [...ids];
}

function HighlightedText({ text, query }: { text: string; query: string }) {
  if (!query.trim()) return <>{text}</>;
  const parts = splitHighlight(text, query);
  return (
    <>
      {parts.map((part, idx) =>
        part.match ? (
          <mark key={idx} className="wl-mark">
            {part.text}
          </mark>
        ) : (
          <span key={idx}>{part.text}</span>
        ),
      )}
    </>
  );
}

/** A host's name with its domain quieter; search highlighting runs across both parts. */
function HostName({ name, query }: { name: string; query: string }) {
  const [host, domain] = hostnameParts(name);
  const parts = splitHighlight(name, query);
  const slice = (from: number, to: number) => {
    let at = 0;
    return parts.flatMap<ReactNode>((part, idx) => {
      const offset = at;
      at += part.text.length;
      const piece = part.text.slice(Math.max(from - offset, 0), Math.max(to - offset, 0));
      if (!piece) return [];
      return part.match ? [<mark key={idx} className="wl-mark">{piece}</mark>] : [piece];
    });
  };
  return (
    <>
      <span className="wl-group-host">{slice(0, host.length)}</span>
      {domain && <span className="wl-group-domain">{slice(host.length, name.length)}</span>}
    </>
  );
}

function AddressIcon({ src, fallback }: { src: string; fallback: ReactNode }) {
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    setFailed(false);
  }, [src]);
  if (!src || failed) {
    return (
      <span className="wl-address-icon" aria-hidden="true">
        {fallback}
      </span>
    );
  }
  return (
    <img
      className="wl-address-logo"
      src={src}
      alt=""
      aria-hidden="true"
      width={16}
      height={16}
      loading="lazy"
      onError={() => setFailed(true)}
    />
  );
}

function TriStateCheckbox({
  checked,
  indeterminate,
  disabled,
  ariaLabel,
  onChange,
}: {
  checked: boolean;
  indeterminate?: boolean;
  disabled?: boolean;
  ariaLabel: string;
  onChange: () => void;
}) {
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (ref.current) {
      ref.current.indeterminate = Boolean(indeterminate);
    }
  }, [indeterminate]);
  return (
    <input
      ref={ref}
      type="checkbox"
      className="wl-checkbox"
      checked={checked}
      disabled={disabled}
      aria-label={ariaLabel}
      onChange={onChange}
    />
  );
}

export function WorkloadsPage(props: ControllerPageProps) {
  const {
    ctx,
    clusterID,
    searchQuery,
    onSearchChange,
    route,
    routeParams,
    onNavigate,
    onNotify,
    onOpenConsole,
    drawerTarget,
    onOpenDrawer,
  } = props;
  const { data, access, reload, busy, unavailable, loading } = ctx;
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  const account = ctx.session.username;
  const isAllClusters = !clusterID || clusterID === "*";
  const selectedCluster = useMemo(
    () => (isAllClusters ? undefined : data.clusters.find((c) => c.id === clusterID)),
    [data.clusters, isAllClusters, clusterID],
  );
  const scopePlace = selectedCluster ? clusterPlace(data, selectedCluster.id) : undefined;
  const canApps = pageAllowed(access, "apps", scopePlace ?? {});

  const urlTab = routeParams.get("tab");
  const initialSection: WorkloadsSection =
    canApps && (urlTab === "catalogue" || urlTab === "runtime") ? urlTab : "list";
  const [section, setSection] = useState<WorkloadsSection>(initialSection);
  const [kindFilter, setKindFilter] = useState<KindFilter>(
    route === "apps" && canApps && !urlTab ? "app" : "all",
  );
  const [stateFilter, setStateFilter] = useState<StateFilter>("all");
  const [listFilter, setListFilter] = useState("");
  const [refreshing, setRefreshing] = useState(false);

  // Per-user persisted list preferences (group mode, sort, hide-empty, remembered open/closed groups)
  const [prefs, setPrefs] = useState<WorkloadsPrefs>(() => loadWorkloadsPrefs(account));
  const prefsAccountRef = useRef(account);
  useEffect(() => {
    if (prefsAccountRef.current !== account) {
      prefsAccountRef.current = account;
      setPrefs(loadWorkloadsPrefs(account));
    }
  }, [account]);

  const updatePrefs = useCallback(
    (updater: (prev: WorkloadsPrefs) => WorkloadsPrefs) => {
      setPrefs((prev) => {
        const next = updater(prev);
        saveWorkloadsPrefs(account, next);
        return next;
      });
    },
    [account],
  );

  // Dev-only 120-host scale fixture (dead-code-eliminated from production builds)
  const devScaleFixture = useMemo(() => {
    if (typeof __NEX_DEV__ !== "undefined" && __NEX_DEV__ && routeParams.get("fixture") === "scale") {
      return buildScaleFixture();
    }
    return null;
  }, [routeParams]);

  // Selection (canonical IDs: "vm:<id>" or "app:<clusterID>:<appID>")
  const [selectedIds, setSelectedIds] = useState<string[]>([]);

  // Modals & action state
  const [createVMOpen, setCreateVMOpen] = useState(() => routeParams.get("create") === "1");
  const [createVMClusterID, setCreateVMClusterID] = useState<string>(clusterID);
  const [createVMHostID, setCreateVMHostID] = useState<string>("");
  const [migrateVMTarget, setMigrateVMTarget] = useState<{ vm: VM; hostID?: string } | null>(null);
  const [crossSiteVM, setCrossSiteVM] = useState<VM | null>(null);
  const [deleteVM, setDeleteVM] = useState<VM | null>(null);
  const [settleVMId, setSettleVMId] = useState<string | null>(null);
  const [rowBusyKey, setRowBusyKey] = useState<string>("");
  const [actionError, setActionError] = useState("");
  const [bulkVMState, setBulkVMState] = useState<BulkVMPowerState | null>(null);
  const [bulkWorking, setBulkWorking] = useState(false);
  const [bulkErrors, setBulkErrors] = useState<Record<string, string>>({});
  const [bulkProgress, setBulkProgress] = useState<{
    selection: string[];
    key: string;
    accepted: string[];
  }>();
  const bulkLock = useRef(false);

  // Additional action modals wired from menus & bulk selection line
  const [snapshotVMs, setSnapshotVMs] = useState<VM[] | null>(null);
  const [backupSelection, setBackupSelection] = useState<{
    vms: VM[];
    apps: ActionAppTarget[];
    leftOut?: string[];
  } | null>(null);
  const [addTagSelection, setAddTagSelection] = useState<{
    vms: VM[];
    apps: ActionAppTarget[];
  } | null>(null);
  const [moveAppTarget, setMoveAppTarget] = useState<
    (ActionAppTarget & { hostID: string }) | null
  >(null);
  const [evacTarget, setEvacTarget] = useState<{
    clusterID: string;
    clusterName: string;
    member: Member;
    report: MembersReport;
    mode: EvacuationModalMode;
  } | null>(null);
  const [maintTarget, setMaintTarget] = useState<{
    clusterID: string;
    member: Member;
    generation: number;
  } | null>(null);

  // App modals & catalogue target cluster/host
  const [catalogueClusterID, setCatalogueClusterID] = useState<string>("");
  const [catalogueHostID, setCatalogueHostID] = useState<string>("");
  const [installModalMode, setInstallModalMode] = useState<InstallModalMode | null>(null);
  const [clearKeptTarget, setClearKeptTarget] = useState<ClearKeptAppTarget | null>(null);
  const [updateModalTarget, setUpdateModalTarget] = useState<{
    clusterID: string;
    app: AppStatus;
  } | null>(null);
  const [bulkAppWorking, setBulkAppWorking] = useState(false);

  // Progressive rendering count & pending host scroll jump
  const [visibleLimit, setVisibleLimit] = useState(GROUP_BATCH_SIZE);
  const [pendingScrollHostID, setPendingScrollHostID] = useState<string | null>(null);
  const sentinelRef = useRef<HTMLDivElement>(null);
  const listContainerRef = useRef<HTMLDivElement>(null);
  const [membersRefreshTick, setMembersRefreshTick] = useState(0);

  // Reset selection & bulk modal when cluster scope or signed-in account changes
  useEffect(() => {
    setSelectedIds([]);
    setBulkVMState(null);
    setBulkProgress(undefined);
    setBulkErrors({});
  }, [clusterID, account]);

  useEffect(() => {
    if (routeParams.get("create") === "1") {
      setCreateVMClusterID(clusterID);
      setCreateVMHostID("");
      setCreateVMOpen(true);
    }
  }, [routeParams, clusterID]);

  useEffect(() => {
    if (!canApps) {
      setSection("list");
      return;
    }
    if (urlTab === "catalogue" || urlTab === "runtime") {
      setSection(urlTab);
    } else {
      setSection("list");
    }
  }, [canApps, urlTab]);

  useEffect(() => {
    if (!canApps && kindFilter === "app") {
      setKindFilter("all");
    }
  }, [canApps, kindFilter]);

  useEffect(() => {
    if (route === "apps" && canApps && !urlTab && drawerTarget?.kind !== "vm") {
      setKindFilter("app");
    }
  }, [route, canApps, urlTab, drawerTarget?.kind]);

  // The scale fixture requires an explicit opt-in in development builds.
  const effectiveClusters = useMemo(
    () => (devScaleFixture ? [devScaleFixture.cluster] : data.clusters),
    [devScaleFixture, data.clusters],
  );
  const effectiveHosts = useMemo(
    () => (devScaleFixture ? devScaleFixture.hosts : data.hosts),
    [devScaleFixture, data.hosts],
  );
  const effectiveVms = useMemo(
    () => (devScaleFixture ? devScaleFixture.vms : data.vms),
    [devScaleFixture, data.vms],
  );
  const effectiveOperations: Operation[] = devScaleFixture
    ? devScaleFixture.operations
    : data.operations;

  const scopedClusters = useMemo(
    () =>
      devScaleFixture
        ? [devScaleFixture.cluster]
        : isAllClusters
          ? effectiveClusters
          : selectedCluster
            ? [selectedCluster]
            : [],
    [devScaleFixture, effectiveClusters, isAllClusters, selectedCluster],
  );
  const scopedHosts = useMemo(
    () =>
      devScaleFixture || isAllClusters
        ? effectiveHosts
        : effectiveHosts.filter((h) => h.cluster_id === clusterID),
    [devScaleFixture, effectiveHosts, isAllClusters, clusterID],
  );
  const scopedVms = useMemo(
    () =>
      devScaleFixture || isAllClusters
        ? effectiveVms
        : effectiveVms.filter((v) => v.cluster_id === clusterID),
    [devScaleFixture, effectiveVms, isAllClusters, clusterID],
  );

  const hostById = useMemo(
    () => new Map(effectiveHosts.map((h) => [h.id, h])),
    [effectiveHosts],
  );
  const clusterById = useMemo(
    () => new Map(effectiveClusters.map((c) => [c.id, c])),
    [effectiveClusters],
  );
  const siteById = useMemo(() => new Map(data.sites.map((s) => [s.id, s])), [data.sites]);

  const readingsClusterID = devScaleFixture
    ? ""
    : !isAllClusters
      ? clusterID
      : data.clusters.length === 1
        ? data.clusters[0].id
        : "";
  const canReadConfig = Boolean(
    readingsClusterID && allows(access, "config.read", clusterPlace(data, readingsClusterID)),
  );
  const readings = useClusterReadings(
    ctx.api,
    readingsClusterID,
    { protection: true, ha: canReadConfig, members: canReadConfig },
    `${ctx.sseVersion ?? data.vms.length}:${membersRefreshTick}`,
    canReadConfig,
    unavailable || Boolean(devScaleFixture),
  );

  const protectionSummary = devScaleFixture ? devScaleFixture.protection : readings.protection;
  const membersReport = devScaleFixture ? undefined : readings.members;

  const haEnabled = Boolean(!unavailable && readings.ha?.authoritative && readings.ha.ha?.enabled);
  const haVmSet = useMemo(
    () => new Set((readings.ha?.status ?? []).filter((s) => Boolean(s.policy_id)).map((s) => s.vm_id)),
    [readings.ha],
  );

  const staleHosts = useMemo(
    () => scopedHosts.filter((h) => h.revoked || h.connection !== "fresh"),
    [scopedHosts],
  );

  // Scoped Apps (only when canApps)
  const appClusters = useMemo(
    () =>
      devScaleFixture
        ? [devScaleFixture.cluster]
        : canApps
          ? scopedClusters.filter((c) => allows(access, "app.read", clusterPlace(data, c.id)))
          : [],
    [devScaleFixture, canApps, scopedClusters, access, data],
  );
  const manageableAppClusters = useMemo(
    () =>
      devScaleFixture
        ? [devScaleFixture.cluster]
        : appClusters.filter((c) => allows(access, "app.manage", clusterPlace(data, c.id))),
    [devScaleFixture, appClusters, access, data],
  );

  const installedApps = useMemo<AppRowEntry[]>(() => {
    if (!canApps) return [];
    if (devScaleFixture) {
      return devScaleFixture.appsReport.applications.map((app) => ({
        cluster: devScaleFixture.cluster,
        report: devScaleFixture.appsReport,
        app,
        key: `${devScaleFixture.cluster.id}:${app.application.id}`,
      }));
    }
    if (!ctx.apps) return [];
    const out: AppRowEntry[] = [];
    for (const c of appClusters) {
      const report = ctx.apps.reports[c.id];
      if (!report) continue;
      for (const app of report.applications ?? []) {
        out.push({
          cluster: c,
          report,
          app,
          key: `${c.id}:${app.application.id}`,
        });
      }
    }
    return out;
  }, [canApps, devScaleFixture, ctx.apps, appClusters]);

  const keptAppRows = useMemo(() => {
    if (!canApps || !ctx.apps || devScaleFixture) return [];
    const out: {
      cluster: Cluster;
      report: AppsReport;
      application: NonNullable<AppsReport["kept"]>[number]["application"];
      removed_at: string;
    }[] = [];
    for (const c of appClusters) {
      const report = ctx.apps.reports[c.id];
      if (!report?.kept?.length) continue;
      for (const item of report.kept) {
        out.push({ cluster: c, report, ...item });
      }
    }
    return out;
  }, [canApps, ctx.apps, devScaleFixture, appClusters]);

  const waitingForAppReports = useMemo(
    () =>
      !devScaleFixture &&
      canApps &&
      appClusters.length > 0 &&
      appClusters.some((c) => !ctx.apps?.reports[c.id] && !ctx.apps?.errors[c.id]),
    [devScaleFixture, canApps, appClusters, ctx.apps],
  );
  const anySwarmEnabled = useMemo(
    () =>
      devScaleFixture
        ? true
        : canApps && appClusters.some((c) => appsVisible(ctx.apps?.reports[c.id])),
    [devScaleFixture, canApps, appClusters, ctx.apps],
  );

  const appReportErrors = useMemo(() => {
    if (!canApps || !ctx.apps || devScaleFixture) return [];
    return appClusters
      .map((c) => ({ cluster: c, error: ctx.apps?.errors[c.id] || "" }))
      .filter((entry) => Boolean(entry.error));
  }, [canApps, ctx.apps, devScaleFixture, appClusters]);

  const enabledSwarmHostIDs = useMemo(() => {
    if (devScaleFixture || !canApps || section !== "list" || unavailable || !ctx.apps) return [];
    const ids: string[] = [];
    for (const c of appClusters) {
      const r = ctx.apps.reports[c.id];
      if (!r) continue;
      for (const h of r.hosts) {
        if (h.enabled || h.node === "ready") ids.push(h.host_id);
      }
    }
    return ids;
  }, [devScaleFixture, canApps, section, unavailable, ctx.apps, appClusters]);

  const { ask: usageAsk, problems: usageProblems } = useMemo(
    () => usageHosts(enabledSwarmHostIDs, data.hosts),
    [enabledSwarmHostIDs, data.hosts],
  );
  const polledAppsUsage = useAppsUsage(
    ctx.api,
    !devScaleFixture && canApps && section === "list" && installedApps.length > 0 && !unavailable
      ? usageAsk
      : [],
    15000,
  );
  const appsUsage: Record<string, HostUsage> = useMemo(
    () => (devScaleFixture ? devScaleFixture.appsUsage : { ...usageProblems, ...polledAppsUsage }),
    [devScaleFixture, usageProblems, polledAppsUsage],
  );

  // Keep the clock running past the two-minute recovery window so an app that
  // hasn't recovered turns red even without another event.
  const [clockNow, setClockNow] = useState(() => Date.now());
  const hasRecentAppEvent = useMemo(() => {
    const now = Date.now();
    return installedApps.some((row) => {
      const evMs = newestAppEventMs(row.app);
      return Number.isFinite(evMs) && now - evMs < MOVING_RESTARTING_WINDOW_MS + 15_000;
    });
  }, [installedApps, clockNow]);

  useEffect(() => {
    if (!hasRecentAppEvent) return;
    const timer = window.setInterval(() => setClockNow(Date.now()), 15_000);
    return () => window.clearInterval(timer);
  }, [hasRecentAppEvent]);

  const now = useMemo(() => Date.now(), [data, installedApps, appsUsage, clockNow]);

  const pendingSnapshotSettlements = useMemo(
    () => scopedVms.filter((v) => v.pending_migration?.snapshot_settlement === "needed"),
    [scopedVms],
  );

  const isVmKnown = useCallback(
    (vm: VM): boolean => {
      if (unavailable && !devScaleFixture) return false;
      const host = hostById.get(vm.host_id);
      return Boolean(host && !host.revoked && host.connection === "fresh" && vm.freshness === "fresh");
    },
    [unavailable, devScaleFixture, hostById],
  );

  const isAppHostStale = useCallback(
    (entry: AppRowEntry, hostID?: string): boolean => {
      if (appsReportBlock(entry.report, unavailable && !devScaleFixture)) return true;
      const placements = appLiveHostIDs(entry.app);
      if (hostID) {
        if (!placements.includes(hostID)) return false;
        const host = hostById.get(hostID);
        return !host || host.revoked || host.connection !== "fresh";
      }
      if (placements.length === 0) return false;
      return placements.some((id) => {
        const h = hostById.get(id);
        return !h || h.revoked || h.connection !== "fresh";
      });
    },
    [unavailable, devScaleFixture, hostById],
  );

  const kpiStats = useMemo(() => {
    let runningVMs = 0;
    let unknownVMs = 0;
    let protectedVMs = 0;
    for (const vm of scopedVms) {
      const known = isVmKnown(vm);
      const st = known ? (vm.state || "unknown").toLowerCase() : "unknown";
      if (st === "running") runningVMs += 1;
      if (st === "unknown") unknownVMs += 1;
      const vmReading = protectionSummary?.vms?.[vm.id];
      const hasBackup = vmReading?.result === "succeeded";
      const hasHA = haEnabled && haVmSet.has(vm.id);
      if (hasHA || hasBackup) protectedVMs += 1;
    }

    let runningApps = 0;
    let unknownApps = 0;
    let appUpdates = 0;
    let protectedApps = 0;
    for (const row of installedApps) {
      const stale = isAppHostStale(row);
      const st = appState(row.app, stale);
      if (!stale && st.tone === "ok") runningApps += 1;
      if (stale || st.dot === "unknown") unknownApps += 1;
      if (row.app.update_digest) appUpdates += 1;
      const appReading = protectionSummary?.apps?.[row.app.application.id];
      if (appReading?.result === "succeeded") protectedApps += 1;
    }

    return {
      totalVMs: scopedVms.length,
      runningVMs,
      unknownVMs,
      totalApps: installedApps.length,
      runningApps,
      unknownApps,
      appUpdates,
      totalWorkloads: scopedVms.length + installedApps.length,
      unknownTotal: unknownVMs + unknownApps,
      protectedTotal: protectedVMs + protectedApps,
    };
  }, [scopedVms, installedApps, protectionSummary, haEnabled, haVmSet, isVmKnown, isAppHostStale]);

  // Global search applies only when the local filter is empty.
  const effectiveFilter = (listFilter.trim() || searchQuery.trim());
  const effectiveFilterLower = effectiveFilter.toLowerCase();
  const isFilteringText = effectiveFilterLower.length > 0;

  // Live refreshes must preserve the number of visible rows.
  useEffect(() => {
    setVisibleLimit(prefs.groupMode === "none" ? FLAT_BATCH_SIZE : GROUP_BATCH_SIZE);
  }, [prefs.groupMode, prefs.sortBy, effectiveFilterLower, kindFilter, stateFilter, clusterID]);

  const buildVMRow = useCallback(
    (vm: VM): WorkloadRow => {
      const host = hostById.get(vm.host_id);
      const hostName = host?.hostname || vm.host_id || "Unplaced";
      const known = isVmKnown(vm);
      const status = vmStatusInfo(vm, host, effectiveOperations, unavailable && !devScaleFixture, now);
      const cpuPct =
        known && status.filterBucket === "running" && vm.usage?.cpu_percent != null
          ? vm.usage.cpu_percent
          : null;
      const memUsedBytes =
        known && status.filterBucket === "running"
          ? (vm.usage?.memory_host_bytes ?? vm.usage?.memory_assigned_bytes ?? null)
          : null;
      const memReservedBytes =
        vm.spec?.memory?.size_mib && vm.spec.memory.size_mib > 0
          ? vm.spec.memory.size_mib * 1024 * 1024
          : null;
      const address = vmPrimaryAddress(vm, known);
      const hasHA = haEnabled && haVmSet.has(vm.id);
      const detailParts: string[] = [];
      if (vm.spec?.cpu?.count) detailParts.push(`${vm.spec.cpu.count} vCPU`);
      if (hasHA) detailParts.push("HA");
      if (vm.protected) detailParts.push("Controller VM");
      const tags = (vm.spec?.tags ?? []).filter(Boolean);

      return {
        kind: "vm",
        rowKey: `vm:${vm.id}`,
        selectionId: `vm:${vm.id}`,
        name: vm.name,
        vm,
        hostId: vm.host_id || "",
        hostName,
        status,
        cpuPct,
        memUsedBytes,
        memReservedBytes,
        address,
        logoURL: guestLogoSrc(guestLogoID(vm)) ?? "",
        detailsText: detailParts.join(" · "),
        noBackupPolicy: false,
        tags,
        hostStale: !known,
      };
    },
    [hostById, isVmKnown, effectiveOperations, unavailable, devScaleFixture, now, haEnabled, haVmSet],
  );

  // An app can have a separate row for each host placement.
  const buildAppRow = useCallback(
    (entry: AppRowEntry, hostID: string): WorkloadRow => {
      const host = hostID ? hostById.get(hostID) : undefined;
      const hostUnknown = !hostID && isAppHostUnknown(entry.app, entry.report);
      const hostName =
        host?.hostname ||
        hostID ||
        (hostUnknown ? "Host unknown" : "Unplaced");
      const hostStale = isAppHostStale(entry, hostID || undefined);
      const status = appStatusInfo(entry.app, entry.report, host, hostStale, now);
      const totals =
        !hostStale && status.filterBucket !== "stopped"
          ? appContainerTotals(entry.app, appsUsage)
          : null;
      const desired = entry.app.wanted || entry.app.application.settings.copies || 1;
      const runningCopies = entry.app.running ?? 0;
      const copyWord = desired === 1 ? "copy" : "copies";
      const detailsText = hostUnknown ? "" : `${runningCopies}/${desired} ${copyWord}`;
      const hasProtectionForCluster = protectionSummary?.cluster_id === entry.cluster.id;
      const noBackupPolicy = Boolean(
        hasProtectionForCluster && !protectionSummary?.apps?.[entry.app.application.id],
      );
      const address = appPrimaryAddress(entry.app, hostID || undefined);
      const logoURL = devScaleFixture
        ? ""
        : appLogo(entry.app.application, ctx.apps?.catalogues[entry.cluster.id], entry.cluster.id);
      const tags = (entry.app.application.settings.tags ?? []).filter(Boolean);

      return {
        kind: "app",
        rowKey: `app:${entry.cluster.id}:${entry.app.application.id}@${hostID || "unplaced"}`,
        selectionId: `app:${entry.cluster.id}:${entry.app.application.id}`,
        name: entry.app.application.settings.name,
        entry,
        hostId: hostID,
        hostName,
        status,
        cpuPct: totals?.cpu ?? null,
        memUsedBytes: totals?.memory ?? null,
        memReservedBytes: totals?.reservedMemory ?? null,
        address,
        logoURL,
        detailsText,
        noBackupPolicy,
        tags,
        hostStale,
      };
    },
    [hostById, isAppHostStale, now, appsUsage, protectionSummary, devScaleFixture, ctx.apps],
  );

  const passesKindAndState = useCallback(
    (row: WorkloadRow): boolean => {
      if (kindFilter !== "all" && row.kind !== kindFilter) return false;
      if (stateFilter !== "all" && row.status.filterBucket !== stateFilter) return false;
      return true;
    },
    [kindFilter, stateFilter],
  );

  const rowMatchesText = useCallback(
    (row: WorkloadRow, hostName: string): boolean => {
      if (!effectiveFilterLower) return true;
      return (
        row.name.toLowerCase().includes(effectiveFilterLower) ||
        row.address.toLowerCase().includes(effectiveFilterLower) ||
        hostName.toLowerCase().includes(effectiveFilterLower) ||
        row.tags.some((t) => t.toLowerCase().includes(effectiveFilterLower))
      );
    },
    [effectiveFilterLower],
  );

  // All three views share the same host and workload inventory.
  const {
    visibleHostGroups,
    unplacedItems,
    hostUnknownItems,
    hiddenEmptyHostCount,
    totalActiveHostCount,
    tagGroups,
    flatRows,
    shownUniqueWorkloads,
    shownDistinctHosts,
  } = useMemo(() => {
    const activeHosts = scopedHosts.filter((h) => !h.revoked);
    const hostMap = new Map<string, HostListGroup>();
    const rawHostGroups: HostListGroup[] = [];

    for (const h of activeHosts) {
      const cluster = clusterById.get(h.cluster_id);
      const isMaster = cluster?.master_host_id === h.id;
      const hStatus = hostStatusInfo(h, unavailable && !devScaleFixture, now);
      const fresh = hStatus.tone === "green";
      const usage = fresh ? freshCurrentUsage(h.inventory?.current_usage, now) : undefined;
      const totalMem = h.inventory?.memory_bytes && h.inventory.memory_bytes > 0 ? h.inventory.memory_bytes : null;
      const usedMem = usage?.memory_used_bytes != null ? usage.memory_used_bytes : null;
      const freeMem =
        totalMem !== null && usedMem !== null ? Math.max(0, totalMem - usedMem) : null;
      const memPct =
        totalMem !== null && usedMem !== null
          ? Math.max(0, Math.min(100, (usedMem / totalMem) * 100))
          : null;
      const cpuPct = usage?.cpu_percent != null ? usage.cpu_percent : null;

      const group: HostListGroup = {
        kind: "host",
        id: h.id,
        prefKey: h.id,
        host: h,
        cluster,
        name: h.hostname || h.id,
        role: isMaster ? "Master" : "Member",
        tone: hStatus.tone,
        staleText: hStatus.staleText,
        cpuPct,
        memPct,
        memUsedBytes: usedMem,
        memTotalBytes: totalMem,
        memFreeBytes: freeMem,
        items: [],
        totalUnfilteredCount: 0,
      };
      hostMap.set(h.id, group);
      rawHostGroups.push(group);
    }

    const activeHostIdSet = new Set(hostMap.keys());
    const unplacedRows: WorkloadRow[] = [];
    const hostUnknownRows: WorkloadRow[] = [];
    const allFilteredRowsForTagsAndFlat: WorkloadRow[] = [];

    for (const vm of scopedVms) {
      const row = buildVMRow(vm);
      const target = hostMap.get(vm.host_id);
      if (target) {
        target.totalUnfilteredCount += 1;
        if (!passesKindAndState(row)) continue;
        const hostNameMatch =
          isFilteringText && target.name.toLowerCase().includes(effectiveFilterLower);
        if (hostNameMatch || rowMatchesText(row, target.name)) {
          target.items.push(row);
          allFilteredRowsForTagsAndFlat.push(row);
        }
      } else {
        if (!passesKindAndState(row)) continue;
        if (rowMatchesText(row, "Unplaced")) {
          unplacedRows.push(row);
          allFilteredRowsForTagsAndFlat.push(row);
        }
      }
    }

    for (const entry of installedApps) {
      const placements = resolveAppPlacementHostIDs(entry.app, activeHostIdSet);
      if (placements.length === 0) {
        const row = buildAppRow(entry, "");
        if (passesKindAndState(row) && rowMatchesText(row, row.hostName)) {
          (isAppHostUnknown(entry.app, entry.report) ? hostUnknownRows : unplacedRows).push(row);
          allFilteredRowsForTagsAndFlat.push(row);
        }
      } else {
        let addedToFlat = false;
        for (const hid of placements) {
          const target = hostMap.get(hid)!;
          const row = buildAppRow(entry, hid);
          target.totalUnfilteredCount += 1;
          if (!passesKindAndState(row)) continue;
          const hostNameMatch =
            isFilteringText && target.name.toLowerCase().includes(effectiveFilterLower);
          if (hostNameMatch || rowMatchesText(row, target.name)) {
            target.items.push(row);
            if (!addedToFlat) {
              allFilteredRowsForTagsAndFlat.push(row);
              addedToFlat = true;
            }
          }
        }
      }
    }

    for (const g of rawHostGroups) {
      g.items.sort((a, b) => naturalCompare(a.name, b.name));
    }
    unplacedRows.sort((a, b) => naturalCompare(a.name, b.name));
    hostUnknownRows.sort((a, b) => naturalCompare(a.name, b.name));

    const sortedAllHosts = rawHostGroups.slice().sort((a, b) =>
      compareGroups(
        {
          id: a.id,
          name: a.name,
          workloadCount: a.items.length,
          cpuPct: a.cpuPct,
          memPct: a.memPct,
          memUsedBytes: a.memUsedBytes,
          memFreeBytes: a.memFreeBytes,
        },
        {
          id: b.id,
          name: b.name,
          workloadCount: b.items.length,
          cpuPct: b.cpuPct,
          memPct: b.memPct,
          memUsedBytes: b.memUsedBytes,
          memFreeBytes: b.memFreeBytes,
        },
        prefs.sortBy,
      ),
    );

    const hideEmptyActive = effectiveHideEmpty(prefs.hideEmpty, activeHosts.length);
    const hasKindOrStateFilter = kindFilter !== "all" || stateFilter !== "all";
    let hiddenEmpty = 0;
    const visHosts: HostListGroup[] = [];
    for (const g of sortedAllHosts) {
      if (isFilteringText) {
        if (g.items.length > 0) visHosts.push(g);
      } else if (hideEmptyActive && g.items.length === 0) {
        hiddenEmpty += 1;
      } else if (hasKindOrStateFilter && g.items.length === 0 && g.totalUnfilteredCount > 0) {
        // Kind and state filters alone leave empty host groups visible.
        visHosts.push(g);
      } else {
        visHosts.push(g);
      }
    }

    // A workload appears under each of its tags. Untagged sorts last.
    const tagMap = new Map<string, { name: string; isUntagged: boolean; items: WorkloadRow[] }>();
    for (const row of allFilteredRowsForTagsAndFlat) {
      const rowTags = row.tags.length > 0 ? row.tags : [UNTAGGED_GROUP_KEY];
      for (const t of rowTags) {
        const isUntagged = t === UNTAGGED_GROUP_KEY;
        const key = isUntagged ? UNTAGGED_GROUP_KEY : t;
        let bucket = tagMap.get(key);
        if (!bucket) {
          bucket = { name: isUntagged ? UNTAGGED_GROUP_LABEL : t, isUntagged, items: [] };
          tagMap.set(key, bucket);
        }
        bucket.items.push(row);
      }
    }

    const builtTags: TagListGroup[] = [...tagMap.entries()].map(([key, bucket]) => {
      bucket.items.sort((a, b) => naturalCompare(a.name, b.name));
      const hostsInTag = new Set(bucket.items.map((r) => r.hostId).filter(Boolean));
      let memSum = 0;
      let memKnown = false;
      let vmCount = 0;
      let appCount = 0;
      let runningCount = 0;
      let stoppedCount = 0;
      for (const r of bucket.items) {
        if (r.kind === "vm") vmCount += 1;
        else appCount += 1;
        if (r.status.filterBucket === "running") runningCount += 1;
        else if (r.status.filterBucket === "stopped") stoppedCount += 1;
        if (r.memUsedBytes !== null) {
          memSum += r.memUsedBytes;
          memKnown = true;
        }
      }
      return {
        kind: "tag",
        id: key,
        prefKey: `tag:${key}`,
        name: bucket.name,
        isUntagged: bucket.isUntagged,
        tone: tagStatusTone(bucket.items.map((r) => r.status.tone)),
        hostCount: hostsInTag.size,
        vmCount,
        appCount,
        runningCount,
        stoppedCount,
        memUsedBytes: memKnown ? memSum : null,
        items: bucket.items,
      };
    });

    builtTags.sort((a, b) => {
      const cpuSum = (items: WorkloadRow[]) => {
        const vals = items.map((r) => r.cpuPct).filter((v): v is number => v !== null);
        return vals.length ? vals.reduce((x, y) => x + y, 0) : null;
      };
      return compareGroups(
        {
          id: a.id,
          name: a.name,
          isUntagged: a.isUntagged,
          workloadCount: a.items.length,
          cpuPct: cpuSum(a.items),
          memPct: null,
          memUsedBytes: a.memUsedBytes,
          memFreeBytes: null,
        },
        {
          id: b.id,
          name: b.name,
          isUntagged: b.isUntagged,
          workloadCount: b.items.length,
          cpuPct: cpuSum(b.items),
          memPct: null,
          memUsedBytes: b.memUsedBytes,
          memFreeBytes: null,
        },
        prefs.sortBy,
      );
    });

    // Flat ungrouped list sorted naturally by workload name
    const flat = allFilteredRowsForTagsAndFlat
      .slice()
      .sort((a, b) => naturalCompare(a.name, b.name));

    const uniqueShown = new Set(allFilteredRowsForTagsAndFlat.map((r) => r.selectionId));
    const distinctHostsWithShown = new Set(
      allFilteredRowsForTagsAndFlat.map((r) => r.hostId).filter((id) => Boolean(id) && hostMap.has(id)),
    );

    return {
      visibleHostGroups: visHosts,
      unplacedItems: unplacedRows,
      hostUnknownItems: hostUnknownRows,
      hiddenEmptyHostCount: hiddenEmpty,
      totalActiveHostCount: activeHosts.length,
      tagGroups: builtTags,
      flatRows: flat,
      shownUniqueWorkloads: uniqueShown.size,
      shownDistinctHosts: distinctHostsWithShown.size,
    };
  }, [
    scopedHosts,
    scopedVms,
    installedApps,
    clusterById,
    unavailable,
    devScaleFixture,
    now,
    buildVMRow,
    buildAppRow,
    passesKindAndState,
    isFilteringText,
    effectiveFilterLower,
    rowMatchesText,
    prefs.sortBy,
    prefs.hideEmpty,
    kindFilter,
    stateFilter,
  ]);

  const hideEmptyChecked = effectiveHideEmpty(prefs.hideEmpty, totalActiveHostCount);
  const currentGroups = prefs.groupMode === "host" ? visibleHostGroups : prefs.groupMode === "tag" ? tagGroups : [];
  const totalGroupCount =
    prefs.groupMode === "host"
      ? totalActiveHostCount
      : prefs.groupMode === "tag"
        ? tagGroups.length
        : 0;

  // IntersectionObserver for progressive rendering on large lists (40 groups / 120 flat rows at a time)
  const hasMoreToRender =
    prefs.groupMode === "none"
      ? visibleLimit < flatRows.length
      : visibleLimit < currentGroups.length;

  useEffect(() => {
    if (!hasMoreToRender) return;
    const node = sentinelRef.current;
    if (!node || typeof IntersectionObserver === "undefined") return;
    const step = prefs.groupMode === "none" ? FLAT_BATCH_SIZE : GROUP_BATCH_SIZE;
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          setVisibleLimit((prev) => prev + step);
        }
      },
      { rootMargin: "400px" },
    );
    observer.observe(node);
    return () => observer.disconnect();
  }, [hasMoreToRender, prefs.groupMode, visibleLimit]);

  // Handle host jump from Tag / No-grouping views
  useEffect(() => {
    if (!pendingScrollHostID || prefs.groupMode !== "host") return;
    const idx = visibleHostGroups.findIndex((g) => g.id === pendingScrollHostID);
    if (idx === -1) {
      setPendingScrollHostID(null);
      return;
    }
    if (idx >= visibleLimit) {
      setVisibleLimit(idx + GROUP_BATCH_SIZE);
      return;
    }
    const el = listContainerRef.current?.querySelector<HTMLElement>(
      `[data-group-host-id="${CSS.escape(pendingScrollHostID)}"]`,
    );
    if (el) {
      el.scrollIntoView({ behavior: "smooth", block: "start" });
      setPendingScrollHostID(null);
    }
  }, [pendingScrollHostID, prefs.groupMode, visibleHostGroups, visibleLimit]);

  const jumpToHost = (hostID: string) => {
    if (!hostID) return;
    updatePrefs((prev) => ({
      ...prev,
      groupMode: "host",
      openGroups: { ...prev.openGroups, [hostID]: true },
    }));
    setPendingScrollHostID(hostID);
  };

  // Visibility & open state helpers
  const isGroupOpen = useCallback(
    (prefKey: string) =>
      resolveGroupOpen(prefKey, prefs.openGroups, totalGroupCount, isFilteringText),
    [prefs.openGroups, totalGroupCount, isFilteringText],
  );

  const toggleGroupOpen = (prefKey: string) => {
    const currentlyOpen = isGroupOpen(prefKey);
    updatePrefs((prev) => ({
      ...prev,
      openGroups: { ...prev.openGroups, [prefKey]: !currentlyOpen },
    }));
  };

  // A mix of open and closed groups offers Collapse all.
  const anyGroupOpen =
    prefs.groupMode !== "none" && currentGroups.some((g) => isGroupOpen(g.prefKey));

  const handleToggleCollapseAll = () => {
    if (prefs.groupMode === "none" || currentGroups.length === 0) return;
    const nextOpen = !anyGroupOpen;
    updatePrefs((prev) => {
      const nextMap = { ...prev.openGroups };
      for (const g of currentGroups) {
        nextMap[g.prefKey] = nextOpen;
      }
      return { ...prev, openGroups: nextMap };
    });
  };

  const unplacedHidden = !isFilteringText && prefs.openGroups[UNPLACED_GROUP_KEY] === false;
  const toggleUnplacedHidden = () => {
    updatePrefs((prev) => ({
      ...prev,
      openGroups: { ...prev.openGroups, [UNPLACED_GROUP_KEY]: unplacedHidden },
    }));
  };

  // Selection helpers (canonical workload IDs so ticking once selects every tag copy)
  const visibleSelectionIds = useMemo(() => {
    const ids = new Set<string>();
    if (prefs.groupMode === "host" && unplacedHidden) {
      for (const g of visibleHostGroups) {
        for (const r of g.items) ids.add(r.selectionId);
      }
      for (const r of hostUnknownItems) ids.add(r.selectionId);
      return ids;
    }
    for (const r of flatRows) ids.add(r.selectionId);
    return ids;
  }, [flatRows, hostUnknownItems, prefs.groupMode, unplacedHidden, visibleHostGroups]);

  const activeSelectedIds = useMemo(
    () => selectedIds.filter((id) => visibleSelectionIds.has(id)),
    [selectedIds, visibleSelectionIds],
  );

  const selectedIdSet = useMemo(() => new Set(activeSelectedIds), [activeSelectedIds]);

  const allVisibleSelected =
    visibleSelectionIds.size > 0 && activeSelectedIds.length === visibleSelectionIds.size;
  const someVisibleSelected =
    activeSelectedIds.length > 0 && activeSelectedIds.length < visibleSelectionIds.size;

  const toggleSelectAll = () => {
    if (allVisibleSelected) {
      setSelectedIds([]);
    } else {
      setSelectedIds([...visibleSelectionIds]);
    }
  };

  const toggleItemSelected = (selectionId: string) => {
    setSelectedIds((prev) =>
      prev.includes(selectionId) ? prev.filter((id) => id !== selectionId) : [...prev, selectionId],
    );
  };

  const toggleGroupSelected = (items: WorkloadRow[]) => {
    const groupIds = [...new Set(items.map((i) => i.selectionId))];
    if (groupIds.length === 0) return;
    const allSelected = groupIds.every((id) => selectedIdSet.has(id));
    setSelectedIds((prev) => {
      const next = new Set(prev);
      for (const id of groupIds) {
        if (allSelected) next.delete(id);
        else next.add(id);
      }
      return [...next];
    });
  };

  const selectedVMs = useMemo(() => {
    const idSet = new Set(
      activeSelectedIds.filter((id) => id.startsWith("vm:")).map((id) => id.slice(3)),
    );
    return scopedVms.filter((vm) => idSet.has(vm.id));
  }, [activeSelectedIds, scopedVms]);

  const selectedApps = useMemo(() => {
    const idSet = new Set(
      activeSelectedIds.filter((id) => id.startsWith("app:")).map((id) => id.slice(4)),
    );
    return installedApps.filter((row) => idSet.has(row.key));
  }, [activeSelectedIds, installedApps]);

  const handleCopyIP = async (ip: string) => {
    if (!ip) return;
    try {
      await navigator.clipboard.writeText(ip);
      onNotify(`Copied ${ip}`, { tone: "info" });
    } catch {
      onNotify(`Could not copy ${ip}`, { tone: "error" });
    }
  };

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      await reload();
      if (canApps && ctx.apps) {
        await Promise.allSettled(appClusters.map((c) => ctx.apps!.refresh(c.id)));
      }
      setMembersRefreshTick((t) => t + 1);
      onNotify("Refreshed workloads inventory", { tone: "info" });
    } catch {
      onNotify("Could not refresh workloads inventory", { tone: "error" });
    } finally {
      setRefreshing(false);
    }
  };

  // Single-row power actions
  const handleRowVMPower = async (vm: VM, action: PowerAction["action"]) => {
    const key = `vm:${vm.id}`;
    setRowBusyKey(key);
    setActionError("");
    try {
      await apiRef.current(`vms/${encodeURIComponent(vm.id)}/power`, "POST", {
        request_id: crypto.randomUUID(),
        action,
      });
      onNotify(`Requested ${action} on ${vm.name}`, { tone: "success" });
      await reload();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setRowBusyKey("");
    }
  };

  const handleRowAppPower = async (entry: AppRowEntry, action: "start" | "stop" | "restart") => {
    if (!ctx.apps) return;
    const key = `app:${entry.key}`;
    setRowBusyKey(key);
    setActionError("");
    try {
      await powerApp(apiRef.current, ctx.apps, entry.cluster.id, entry.app, action, (text, opID) =>
        onNotify(text, { tone: "info", operationID: opID }),
      );
    } catch (err) {
      setActionError(errorText(err));
    } finally {
      setRowBusyKey("");
    }
  };

  // Bulk power actions (supports VMs, Apps, and mixed selections)
  const bulkAccepted =
    bulkProgress &&
    bulkProgress.selection === bulkVMState?.selection &&
    bulkProgress.key === bulkVMState?.key
      ? bulkProgress.accepted
      : [];
  const bulkTargets: BulkVMTargetItem[] =
    bulkVMState?.targets.map((t) => {
      const accepted = bulkAccepted.includes(t.vm.id);
      const skip =
        bulkVMState.account !== account
          ? "The signed-in account changed."
          : t.skip || bulkPowerBlocker(t.vm, bulkVMState.action.action, data, unavailable, access);
      return { ...t, accepted, skip };
    }) ?? [];
  const bulkEligible = bulkTargets.filter((t) => !t.skip && !t.accepted);
  const bulkSkipped = bulkTargets.filter((t) => Boolean(t.skip) && !t.accepted);
  const bulkConfirmTargetName =
    bulkEligible.length === 1 ? bulkEligible[0].vm.name : `${bulkEligible.length} VMs`;

  const executeBulkAppPower = async (
    appsToRun: AppRowEntry[],
    action: "start" | "stop" | "restart",
  ) => {
    if (bulkAppWorking || appsToRun.length === 0 || !ctx.apps) return;
    setBulkAppWorking(true);
    setActionError("");
    const failures: string[] = [];
    let ok = 0;
    try {
      for (const row of appsToRun) {
        const canOperate = allows(access, "app.operate", clusterPlace(data, row.cluster.id));
        if (!canOperate) {
          failures.push(
            `${row.app.application.settings.name}: ${refusal("start, stop, or restart applications")}`,
          );
          continue;
        }
        const block = appChangeBlock(row.app, row.report, unavailable);
        if (block) {
          failures.push(`${row.app.application.settings.name}: ${block}`);
          continue;
        }
        try {
          await powerApp(apiRef.current, ctx.apps, row.cluster.id, row.app, action, () => {});
          ok += 1;
        } catch (err) {
          failures.push(`${row.app.application.settings.name}: ${errorText(err)}`);
        }
      }
      if (ok > 0) {
        onNotify(
          `Requested ${action} on ${ok} ${ok === 1 ? "application" : "applications"}`,
          { tone: "success" },
        );
      }
      if (failures.length > 0) {
        setActionError(failures.join(" · "));
      } else {
        const actedIds = new Set(appsToRun.map((r) => `app:${r.key}`));
        setSelectedIds((prev) => prev.filter((id) => !actedIds.has(id)));
      }
    } finally {
      setBulkAppWorking(false);
    }
  };

  // A tag group action passes its own targets; the selection bar uses the current selection.
  const triggerBulkPower = (
    kind: "start" | "stop" | "restart",
    group?: { vms: VM[]; apps: AppRowEntry[]; selection: string[]; leftOut: string[] },
  ) => {
    const vms = group?.vms ?? selectedVMs;
    const apps = group?.apps ?? selectedApps;
    if (!group && vms.length === 0 && apps.length > 0) {
      void executeBulkAppPower(apps, kind);
      return;
    }
    const action = powerActions.find((a) => a.action === vmPowerAction(kind));
    if (!action || vms.length + apps.length === 0) return;
    setBulkErrors({});
    setBulkVMState({
      account,
      selection: group?.selection ?? selectedIds,
      key: JSON.stringify([
        account,
        action.action,
        vms.map((v) => [v.cluster_id, v.id]).sort(),
        apps.map((a) => a.key).sort(),
      ]),
      action,
      targets: vms.map((vm) => ({
        vm,
        skip: bulkPowerBlocker(vm, action.action, data, unavailable, access),
      })),
      apps,
      appAction: kind,
      leftOut: group?.leftOut ?? [],
    });
  };

  // Tag group actions act on the group's filtered members the operator can change, replacing the
  // selection with them, and open the same confirmation as the selection bar.
  const runGroupAction = (group: TagListGroup, kind: "start" | "stop" | "restart" | "backup") => {
    const canAppChange = (row: Extract<WorkloadRow, { kind: "app" }>, permission: string) =>
      allows(access, permission, clusterPlace(data, row.entry.cluster.id)) &&
      !appChangeBlock(row.entry.app, row.entry.report, unavailable);
    const { targets, leftOut } = groupActionTargets(group.items, (row) => {
      if (kind === "backup") {
        return row.kind === "vm" ? !vmActionBlocks(row.vm, ctx).backup : canAppChange(row, "backup.run");
      }
      return row.kind === "vm"
        ? !bulkPowerBlocker(row.vm, vmPowerAction(kind), data, unavailable, access)
        : canAppChange(row, "app.operate");
    });
    if (targets.length === 0) {
      const verb = { start: "started", stop: "stopped", restart: "restarted", backup: "backed up" }[kind];
      onNotify(`None of the workloads tagged ${group.name} can be ${verb} right now.`, { tone: "warning" });
      return;
    }
    const selection = targets.map((row) => row.selectionId);
    const vms = targets.flatMap((row) => (row.kind === "vm" ? [row.vm] : []));
    const apps = targets.flatMap((row) => (row.kind === "app" ? [row.entry] : []));
    const leftOutNames = leftOut.map((row) => row.name);
    setSelectedIds(selection);
    if (kind === "backup") setBackupSelection({ vms, apps, leftOut: leftOutNames });
    else triggerBulkPower(kind, { vms, apps, selection, leftOut: leftOutNames });
  };

  const executeBulkVMPower = async () => {
    if (!bulkVMState || bulkLock.current) return;
    bulkLock.current = true;
    setBulkWorking(true);
    setBulkErrors({});
    try {
      let vmErrors: Record<string, string> = {};
      if (bulkEligible.length > 0) {
        const result = await submitBulkPower(
          account,
          bulkVMState.action.action,
          bulkEligible.map((t) => t.vm),
          (vm, request_id) =>
            apiRef.current(`vms/${encodeURIComponent(vm.id)}/power`, "POST", {
              request_id,
              action: bulkVMState.action.action,
            }),
        );
        setBulkProgress({
          selection: bulkVMState.selection,
          key: bulkVMState.key,
          accepted: [...bulkAccepted, ...result.accepted],
        });
        vmErrors = result.errors;
        setBulkErrors(result.errors);
        await reload().catch(() => {});
        if (result.accepted.length > 0) {
          onNotify(
            `${bulkVMState.action.label} queued for ${result.accepted.length} ${result.accepted.length === 1 ? "VM" : "VMs"}.`,
            { tone: Object.keys(result.errors).length ? "warning" : "info" },
          );
        }
      }
      if (bulkVMState.apps.length > 0) {
        await executeBulkAppPower(bulkVMState.apps, bulkVMState.appAction);
      }
      if (Object.keys(vmErrors).length === 0) {
        setBulkProgress(undefined);
        setBulkVMState(null);
        setSelectedIds((prev) => prev.filter((id) => !id.startsWith("vm:")));
      }
    } finally {
      bulkLock.current = false;
      setBulkWorking(false);
    }
  };

  // Capability checks for selection-bar links (hide anything unsupported by backend or RBAC)
  const canBulkStartStopRestart =
    selectedVMs.some((vm) =>
      vmAllows(access, "vm.power", clusterPlace(data, vm.cluster_id), vm.protected),
    ) ||
    selectedApps.some((a) => allows(access, "app.operate", clusterPlace(data, a.cluster.id)));

  const bulkSingleMigrateVM =
    selectedVMs.length === 1 &&
    selectedApps.length === 0 &&
    vmAllows(
      access,
      "vm.migrate",
      clusterPlace(data, selectedVMs[0].cluster_id),
      selectedVMs[0].protected,
    )
      ? selectedVMs[0]
      : null;

  const bulkSingleMigrateApp =
    selectedApps.length === 1 &&
    selectedVMs.length === 0 &&
    allows(access, "app.manage", clusterPlace(data, selectedApps[0].cluster.id)) &&
    moveTargets(selectedApps[0].report, selectedApps[0].app).length > 0
      ? selectedApps[0]
      : null;

  const canBulkSnapshot =
    selectedVMs.length > 0 &&
    selectedVMs.some((vm) =>
      vmAllows(access, "snapshot.create", clusterPlace(data, vm.cluster_id), vm.protected),
    );

  const canBulkBackup =
    selectedVMs.some((vm) =>
      vmAllows(access, "backup.run", clusterPlace(data, vm.cluster_id), vm.protected),
    ) ||
    selectedApps.some((a) => allows(access, "backup.run", clusterPlace(data, a.cluster.id)));

  const canBulkAddTag =
    selectedVMs.some((vm) =>
      vmAllows(access, "vm.edit", clusterPlace(data, vm.cluster_id), vm.protected),
    ) ||
    selectedApps.some((a) => allows(access, "app.manage", clusterPlace(data, a.cluster.id)));

  const switchSection = (next: WorkloadsSection) => {
    setSection(next);
    if (next === "list") {
      onNavigate("workloads");
    } else {
      onNavigate("workloads", { tab: next });
    }
  };

  const openCreateVMForHost = (targetClusterID: string, targetHostID = "") => {
    setCreateVMClusterID(targetClusterID);
    setCreateVMHostID(targetHostID);
    setCreateVMOpen(true);
  };

  const openInstallAppForHost = (targetClusterID: string, targetHostID = "") => {
    setCatalogueClusterID(targetClusterID);
    setCatalogueHostID(targetHostID);
    switchSection("catalogue");
  };

  const canCreateAnyVM = isAllClusters
    ? data.clusters.some((c) => allows(access, "vm.create", clusterPlace(data, c.id)))
    : selectedCluster
      ? allows(access, "vm.create", clusterPlace(data, selectedCluster.id))
      : false;
  const createVMDisabledReason = unavailable
    ? "Controller inventory is unavailable."
    : !canCreateAnyVM
      ? refusal("create virtual machines")
      : "";

  const inspectedVM = useMemo(
    () =>
      drawerTarget?.kind === "vm"
        ? data.vms.find(
            (v) =>
              v.id === drawerTarget.id &&
              (!drawerTarget.clusterID || v.cluster_id === drawerTarget.clusterID),
          ) ?? null
        : null,
    [drawerTarget, data.vms],
  );
  const settleVM = useMemo(
    () => (settleVMId ? data.vms.find((v) => v.id === settleVMId) ?? null : null),
    [settleVMId, data.vms],
  );

  const drawerAppOpen = canApps && drawerTarget?.kind === "app";
  const drawerAppClusterID =
    drawerTarget?.clusterID ||
    installedApps.find((r) => r.app.application.id === drawerTarget?.id)?.cluster.id ||
    appClusters[0]?.id ||
    "";

  const scopeTitle = devScaleFixture
    ? `${devScaleFixture.cluster.name} (dev fixture)`
    : selectedCluster
      ? `${siteById.get(selectedCluster.site_id)?.name ? `${siteById.get(selectedCluster.site_id)!.name} · ` : ""}${selectedCluster.name}`
      : data.clusters.length === 1
        ? data.clusters[0].name
        : `All clusters (${data.clusters.length})`;

  const metricItems: MetricStripItem[] = [
    {
      label: "Running VMs",
      value: kpiStats.runningVMs,
      denominator: `/ ${kpiStats.totalVMs}`,
      delta:
        kpiStats.totalVMs > 0
          ? `${Math.round((kpiStats.runningVMs / kpiStats.totalVMs) * 100)}%`
          : "0 total",
      deltaTone: kpiStats.runningVMs > 0 ? "positive" : "neutral",
      meterPct:
        kpiStats.totalVMs > 0 ? Math.round((kpiStats.runningVMs / kpiStats.totalVMs) * 100) : null,
      accent: kpiStats.runningVMs > 0 ? "info" : "muted",
      caption: "Running VMs reported by hosts",
      active: section === "list" && kindFilter === "vm" && stateFilter === "running",
      onClick: () => {
        if (section !== "list") switchSection("list");
        if (kindFilter === "vm" && stateFilter === "running") {
          setKindFilter("all");
          setStateFilter("all");
        } else {
          setKindFilter("vm");
          setStateFilter("running");
        }
      },
    },
    ...(canApps
      ? [
          {
            label: "Running apps",
            value: kpiStats.runningApps,
            denominator: `/ ${kpiStats.totalApps}`,
            delta:
              kpiStats.appUpdates > 0
                ? `${kpiStats.appUpdates} update${kpiStats.appUpdates === 1 ? "" : "s"}`
                : kpiStats.totalApps > 0
                  ? "Current"
                  : "None",
            deltaTone: kpiStats.runningApps > 0 ? "positive" : "neutral",
            meterPct:
              kpiStats.totalApps > 0
                ? Math.round((kpiStats.runningApps / kpiStats.totalApps) * 100)
                : null,
            accent: kpiStats.runningApps > 0 ? "ok" : "muted",
            caption: "Application services across hosts",
            active: section === "list" && kindFilter === "app",
            onClick: () => {
              if (section !== "list") switchSection("list");
              setKindFilter(kindFilter === "app" ? "all" : "app");
            },
          } satisfies MetricStripItem,
        ]
      : []),
    {
      label: "Unknown / stale",
      value: kpiStats.unknownTotal,
      delta: kpiStats.unknownTotal > 0 ? "Not reported" : "All fresh",
      deltaTone: kpiStats.unknownTotal > 0 ? "negative" : "positive",
      meterPct:
        kpiStats.totalWorkloads > 0
          ? Math.round(
              ((kpiStats.totalWorkloads - kpiStats.unknownTotal) / kpiStats.totalWorkloads) * 100,
            )
          : null,
      accent: kpiStats.unknownTotal > 0 ? "warn" : "ok",
      caption: "Never assumed stopped when host is silent",
      active: section === "list" && stateFilter === "unknown",
      onClick: () => {
        if (section !== "list") switchSection("list");
        setStateFilter(stateFilter === "unknown" ? "all" : "unknown");
      },
    },
    {
      label: "HA or backed up",
      value: kpiStats.protectedTotal,
      denominator: `/ ${kpiStats.totalWorkloads}`,
      delta:
        kpiStats.totalWorkloads > 0
          ? `${Math.round((kpiStats.protectedTotal / kpiStats.totalWorkloads) * 100)}%`
          : "0%",
      deltaTone: kpiStats.protectedTotal > 0 ? "positive" : "neutral",
      meterPct:
        kpiStats.totalWorkloads > 0
          ? Math.round((kpiStats.protectedTotal / kpiStats.totalWorkloads) * 100)
          : null,
      accent: kpiStats.protectedTotal > 0 ? "info" : "muted",
      caption: "Has an HA policy or a recent good backup",
    },
  ];

  // Helper to render one workload row (shared across Host view, Tag view, Flat view, and Unplaced section)
  const renderWorkloadRow = (
    row: WorkloadRow,
    options: {
      grouped: boolean;
      isLastInGroup: boolean;
      showHostColumn: boolean;
      keyPrefix: string;
      unplaced?: boolean;
    },
  ) => {
    const isSelected = selectedIdSet.has(row.selectionId);
    const { grouped, isLastInGroup, showHostColumn, keyPrefix, unplaced = false } = options;
    const chips = visibleTagChips(row.tags);
    const neverStartedApp =
      !row.hostId &&
      row.kind === "app" &&
      !isAppHostUnknown(row.entry.app, row.entry.report) &&
      isAppNeverStarted(row.entry.app);
    const displayStatusText = neverStartedApp ? "Never started" : row.status.text;
    const canQuickStartUnplacedApp =
      unplaced &&
      row.kind === "app" &&
      row.entry.app.application.desired !== "running" &&
      allows(access, "app.operate", clusterPlace(data, row.entry.cluster.id)) &&
      !appChangeBlock(row.entry.app, row.entry.report, unavailable);

    const openDetails = () => {
      if (row.kind === "vm") {
        onOpenDrawer({
          kind: "vm",
          id: row.vm.id,
          clusterID: row.vm.cluster_id,
          tab: "summary",
        });
      } else {
        onOpenDrawer({
          kind: "app",
          id: row.entry.app.application.id,
          clusterID: row.entry.cluster.id,
          tab: "overview",
        });
      }
    };

    let menuContent: ReactNode;
    if (row.kind === "vm") {
      const vm = row.vm;
      const blocks = vmActionBlocks(vm, ctx);
      const powerBlockedByMove = pendingMigrationBlocksPower(vm.pending_migration);
      const isStopped = row.status.filterBucket === "stopped";
      const canStart =
        !row.hostStale &&
        !row.status.migrating &&
        !powerBlockedByMove &&
        START_POWER_ACTION.when(vm.state) &&
        !blocks.power(START_POWER_ACTION) &&
        !vm.protected;
      const canStop =
        !row.hostStale &&
        !row.status.migrating &&
        !powerBlockedByMove &&
        STOP_POWER_ACTION.when(vm.state) &&
        !blocks.power(STOP_POWER_ACTION) &&
        !vm.protected;
      const canRestart =
        !row.hostStale &&
        !row.status.migrating &&
        !powerBlockedByMove &&
        REBOOT_POWER_ACTION.when(vm.state) &&
        !blocks.power(REBOOT_POWER_ACTION) &&
        !vm.protected;
      const canConsole = !blocks.console;
      const canMigrate = !busy && !blocks.move;
      const migrateHostChoices = canMigrate
        ? effectiveHosts
            .filter(
              (h) =>
                !h.revoked &&
                h.cluster_id === vm.cluster_id &&
                h.id !== vm.host_id,
            )
            .sort(
              (a, b) =>
                Number(b.connection === "fresh") - Number(a.connection === "fresh") ||
                naturalCompare(a.hostname || a.id, b.hostname || b.id),
            )
            .slice(0, 3)
        : [];
      const canSnapshot = vmAllows(
        access,
        "snapshot.create",
        clusterPlace(data, vm.cluster_id),
        vm.protected,
      );
      const hasBottomSection = Boolean(row.address) || canSnapshot;

      menuContent = (
        <>
          <Menu.Item onClick={openDetails}>Open details</Menu.Item>
          <Menu.Item
            disabled={!canConsole}
            onClick={() => onOpenConsole("vm", vm.id, vm.cluster_id)}
          >
            Console
          </Menu.Item>
          <Menu.Divider />
          {isStopped ? (
            <Menu.Item
              disabled={!canStart || rowBusyKey !== ""}
              onClick={() => void handleRowVMPower(vm, "start")}
            >
              Start
            </Menu.Item>
          ) : (
            <Menu.Item
              disabled={!canStop || rowBusyKey !== ""}
              onClick={() => void handleRowVMPower(vm, "shutdown")}
            >
              Stop
            </Menu.Item>
          )}
          {!isStopped && (
            <Menu.Item
              disabled={!canRestart || rowBusyKey !== ""}
              onClick={() => void handleRowVMPower(vm, "reboot")}
            >
              Restart
            </Menu.Item>
          )}
          {migrateHostChoices.map((h) => (
            <Menu.Item
              key={h.id}
              onClick={() => setMigrateVMTarget({ vm, hostID: h.id })}
            >
              Migrate to {h.hostname || h.id}
            </Menu.Item>
          ))}
          {canMigrate && migrateHostChoices.length === 0 && Boolean(vm.pending_migration) && (
            <Menu.Item onClick={() => setMigrateVMTarget({ vm })}>
              Migrate…
            </Menu.Item>
          )}
          {hasBottomSection && <Menu.Divider />}
          {row.address && (
            <Menu.Item onClick={() => void handleCopyIP(row.address)}>
              Copy {row.address}
            </Menu.Item>
          )}
          {canSnapshot && (
            <Menu.Item
              disabled={busy || Boolean(blocks.snapshot)}
              onClick={() => setSnapshotVMs([vm])}
            >
              Snapshot
            </Menu.Item>
          )}
        </>
      );
    } else {
      const { cluster, report, app } = row.entry;
      const place = clusterPlace(data, cluster.id);
      const canOperate = allows(access, "app.operate", place);
      const canManage = allows(access, "app.manage", place);
      const changeBlock = appChangeBlock(app, report, unavailable);
      const isStopped = row.status.filterBucket === "stopped";
      const runningCopyHost = app.copies?.[0]?.host_id
        ? hostById.get(app.copies[0].host_id)
        : undefined;
      const canConsole =
        allows(access, "app.console", place) &&
        !row.hostStale &&
        (app.copies?.length ?? 0) > 0 &&
        !consoleRefusal(runningCopyHost);
      const appMoveHosts =
        canManage && !changeBlock
          ? moveTargets(report, app)
              .map((id) => ({ id, name: hostById.get(id)?.hostname || id }))
              .sort((a, b) => naturalCompare(a.name, b.name))
              .slice(0, 3)
          : [];

      menuContent = (
        <>
          <Menu.Item onClick={openDetails}>Open details</Menu.Item>
          <Menu.Item
            disabled={!canConsole}
            onClick={() => onOpenConsole("app", app.application.id, cluster.id)}
          >
            Console
          </Menu.Item>
          <Menu.Divider />
          {isStopped ? (
            <Menu.Item
              disabled={!canOperate || Boolean(changeBlock) || rowBusyKey !== ""}
              onClick={() => void handleRowAppPower(row.entry, "start")}
            >
              Start
            </Menu.Item>
          ) : (
            <Menu.Item
              disabled={!canOperate || Boolean(changeBlock) || rowBusyKey !== ""}
              onClick={() => void handleRowAppPower(row.entry, "stop")}
            >
              Stop
            </Menu.Item>
          )}
          {!isStopped && (
            <Menu.Item
              disabled={!canOperate || Boolean(changeBlock) || rowBusyKey !== ""}
              onClick={() => void handleRowAppPower(row.entry, "restart")}
            >
              Restart
            </Menu.Item>
          )}
          {appMoveHosts.map((h) => (
            <Menu.Item
              key={h.id}
              onClick={() => setMoveAppTarget({ ...row.entry, hostID: h.id })}
            >
              Migrate to {h.name}
            </Menu.Item>
          ))}
          {row.address && (
            <>
              <Menu.Divider />
              <Menu.Item onClick={() => void handleCopyIP(row.address)}>
                Copy {row.address}
              </Menu.Item>
            </>
          )}
        </>
      );
    }

    return (
      <div
        key={`${keyPrefix}:${row.rowKey}`}
        className={`wl-grid wl-workload-row${isLastInGroup ? " wl-row-last" : ""}${unplaced ? " wl-unplaced-row" : ""}`}
        data-selected={isSelected ? "true" : undefined}
        data-kind={row.kind}
      >
        <div>
          <TriStateCheckbox
            checked={isSelected}
            ariaLabel={`Select ${row.kind === "vm" ? "VM" : "application"} ${row.name}`}
            onChange={() => toggleItemSelected(row.selectionId)}
          />
        </div>

        <div>
          <span
            className="wl-status-dot"
            data-tone={row.status.tone}
            title={displayStatusText || "Running"}
            aria-label={displayStatusText || "Running"}
          />
        </div>

        <div className={`wl-name-cell${grouped ? " wl-grouped" : ""}`}>
          <button type="button" className="wl-workload-name" onClick={openDetails}>
            <HighlightedText text={row.name} query={effectiveFilter} />
          </button>
          <span className="wl-kind-tag">{row.kind === "vm" ? "VM" : "App"}</span>
          {row.status.tone !== "green" && displayStatusText && (
            <span className="wl-status-text" data-tone={row.status.tone}>
              {displayStatusText}
            </span>
          )}
          {row.tags.length > 0 && (
            <span className="wl-row-tags">
              {chips.shown.map((tag) => (
                <TagChip
                  key={tag}
                  tag={tag}
                  clusterColour={tagColourFor(effectiveClusters, rowClusterID(row), tag)}
                  onClick={() => {
                    setListFilter(tag);
                    if (searchQuery) onSearchChange("");
                  }}
                />
              ))}
              {chips.more.length > 0 && (
                <span className="wl-tag-more" title={chips.more.join(", ")} aria-label={`Also tagged ${chips.more.join(", ")}`}>
                  +{chips.more.length}
                </span>
              )}
            </span>
          )}
        </div>

        <div className="wl-col-address wl-address-cell">
          <AddressIcon
            src={row.logoURL}
            fallback={row.kind === "app" ? <IconApplication size={16} /> : <IconVm size={16} />}
          />
          {row.address ? (
            <>
              <span className="wl-ip-text">
                <HighlightedText text={row.address} query={effectiveFilter} />
              </span>
              <button
                type="button"
                className="wl-copy-btn"
                aria-label={`Copy ${row.address}`}
                title={`Copy ${row.address}`}
                onClick={() => void handleCopyIP(row.address)}
              >
                <IconCopy size={14} aria-hidden="true" />
              </button>
            </>
          ) : (
            <span className="wl-no-address">
              {row.kind === "vm"
                ? vmAddressReason(row.vm, !row.hostStale)
                : neverStartedApp ? "Not placed yet" : "No address"}
            </span>
          )}
        </div>

        <div className="wl-col-cpu wl-cpu-cell">
          <span className={row.cpuPct === null ? "wl-metric-muted" : undefined}>
            {formatCpuPercent(row.cpuPct)}
          </span>
        </div>

        <div className="wl-col-mem wl-mem-cell">
          {row.memUsedBytes !== null && row.memReservedBytes !== null ? (
            <>
              <span>{formatMemoryAmount(row.memUsedBytes)}</span>
              <span className="wl-metric-muted">
                {" / "}
                {formatMemoryAmount(row.memReservedBytes)}
              </span>
            </>
          ) : row.memUsedBytes !== null ? (
            <span>{formatMemoryAmount(row.memUsedBytes)}</span>
          ) : row.memReservedBytes !== null ? (
            <span className="wl-metric-muted">
              — / {formatMemoryAmount(row.memReservedBytes)}
            </span>
          ) : (
            <span className="wl-metric-muted">—</span>
          )}
        </div>

        <div className="wl-col-details wl-details-cell">
          {showHostColumn ? (
            row.hostId ? (
              <button
                type="button"
                className="wl-host-jump-btn"
                onClick={() => jumpToHost(row.hostId)}
              >
                <IconHosts size={14} aria-hidden="true" />
                <HighlightedText text={row.hostName} query={effectiveFilter} />
              </button>
            ) : (
              <span>{row.hostName}</span>
            )
          ) : canQuickStartUnplacedApp && row.kind === "app" ? (
            <div className="wl-details-inline">
              <span className="wl-details-inline-text">
                <span>{row.detailsText || "—"}</span>
                {row.noBackupPolicy && (
                  <span className="wl-no-backup"> · no backup</span>
                )}
              </span>
              <button
                type="button"
                className="wl-inline-link"
                disabled={busy || bulkAppWorking || rowBusyKey === `app:${row.entry.key}`}
                onClick={() => void handleRowAppPower(row.entry, "start")}
              >
                Start
              </button>
            </div>
          ) : (
            <>
              <span>{row.detailsText || "—"}</span>
              {row.noBackupPolicy && (
                <span className="wl-no-backup"> · no backup</span>
              )}
            </>
          )}
        </div>

        <div className="wl-menu-cell">
          <Menu
            position="bottom-end"
            withinPortal
            shadow="md"
            width={200}
          >
            <Menu.Target>
              <button
                type="button"
                className="wl-menu-btn"
                aria-label={`Actions for ${row.name}`}
              >
                <IconMenu size={15} aria-hidden="true" />
              </button>
            </Menu.Target>
            <Menu.Dropdown>{menuContent}</Menu.Dropdown>
          </Menu>
        </div>
      </div>
    );
  };

  // Selection-bar action links (only render items supported by backend & current RBAC/selection)
  const selectionActions: { key: string; label: string; disabled?: boolean; onClick: () => void }[] = [];
  if (activeSelectedIds.length > 0) {
    if (canBulkStartStopRestart) {
      selectionActions.push(
        {
          key: "start",
          label: "Start",
          disabled: busy || unavailable || bulkAppWorking,
          onClick: () => triggerBulkPower("start"),
        },
        {
          key: "stop",
          label: "Stop",
          disabled: busy || unavailable || bulkAppWorking,
          onClick: () => triggerBulkPower("stop"),
        },
        {
          key: "restart",
          label: "Restart",
          disabled: busy || unavailable || bulkAppWorking,
          onClick: () => triggerBulkPower("restart"),
        },
      );
    }
    if (bulkSingleMigrateVM) {
      selectionActions.push({
        key: "migrate",
        label: "Migrate to…",
        disabled: busy || Boolean(vmActionBlocks(bulkSingleMigrateVM, ctx).move),
        onClick: () => setMigrateVMTarget({ vm: bulkSingleMigrateVM }),
      });
    } else if (bulkSingleMigrateApp) {
      selectionActions.push({
        key: "migrate",
        label: "Migrate to…",
        disabled: busy || Boolean(appChangeBlock(bulkSingleMigrateApp.app, bulkSingleMigrateApp.report, unavailable)),
        onClick: () =>
          setMoveAppTarget({
            ...bulkSingleMigrateApp,
            hostID: moveTargets(bulkSingleMigrateApp.report, bulkSingleMigrateApp.app)[0] ?? "",
          }),
      });
    }
    if (canBulkSnapshot) {
      selectionActions.push({
        key: "snapshot",
        label: "Snapshot",
        disabled: busy || unavailable,
        onClick: () => setSnapshotVMs(selectedVMs),
      });
    }
    if (canBulkBackup) {
      selectionActions.push({
        key: "backup",
        label: "Back up now",
        disabled: busy || unavailable,
        onClick: () => setBackupSelection({ vms: selectedVMs, apps: selectedApps }),
      });
    }
    if (canBulkAddTag) {
      selectionActions.push({
        key: "tag",
        label: "Add tag",
        disabled: busy || unavailable,
        onClick: () => setAddTagSelection({ vms: selectedVMs, apps: selectedApps }),
      });
    }
    selectionActions.push({
      key: "clear",
      label: "Clear",
      onClick: () => setSelectedIds([]),
    });
  }

  const displayedHostGroups = visibleHostGroups.slice(0, visibleLimit);
  const displayedTagGroups = tagGroups.slice(0, visibleLimit);
  const groupActionsBusy = busy || unavailable || bulkAppWorking;
  // Tag group headers offer the colour picker only with one cluster in scope.
  const colourCluster =
    scopedClusters.length === 1 &&
    allows(access, "tag.colour", clusterPlace(data, scopedClusters[0].id))
      ? scopedClusters[0]
      : undefined;
  const colourMaster = hostById.get(colourCluster?.master_host_id ?? "");
  const colourBlock = unavailable
    ? "Controller inventory is unavailable."
    : colourMaster?.connection !== "fresh"
      ? "The cluster master is offline. Reconnect it to colour tags."
      : "";
  const displayedFlatRows = flatRows.slice(0, visibleLimit);
  const col7Header = prefs.groupMode === "host" ? "Details" : "Host";

  const showEmptyListState =
    !loading &&
    !unavailable &&
    !devScaleFixture &&
    ((prefs.groupMode === "host" &&
      visibleHostGroups.length === 0 &&
      hiddenEmptyHostCount === 0 &&
      unplacedItems.length === 0 &&
      hostUnknownItems.length === 0) ||
      (prefs.groupMode === "tag" && tagGroups.length === 0) ||
      (prefs.groupMode === "none" && flatRows.length === 0));

  const unplacedSelectionIds = [...new Set(unplacedItems.map((i) => i.selectionId))];
  const unplacedCheckedCount = unplacedSelectionIds.filter((id) => selectedIdSet.has(id)).length;
  const unplacedAllChecked =
    unplacedSelectionIds.length > 0 && unplacedCheckedCount === unplacedSelectionIds.length;
  const unplacedSomeChecked = unplacedCheckedCount > 0 && !unplacedAllChecked;
  const unplacedHasWarning = unplacedItems.some(
    (item) => item.status.tone === "yellow" || item.status.tone === "red",
  );
  const startableUnplacedApps: AppRowEntry[] = unplacedItems.flatMap((row) => {
    if (
      row.kind !== "app" ||
      row.entry.app.application.desired === "running" ||
      !allows(access, "app.operate", clusterPlace(data, row.entry.cluster.id)) ||
      appChangeBlock(row.entry.app, row.entry.report, unavailable)
    ) {
      return [];
    }
    return [row.entry];
  });
  const unplacedPillText = (() => {
    if (unplacedHidden) return `${unplacedItems.length} hidden`;
    let neverStarted = 0;
    let pending = 0;
    let stopped = 0;
    for (const item of unplacedItems) {
      if (item.kind === "app" && isAppNeverStarted(item.entry.app)) {
        neverStarted += 1;
      } else if (item.status.tone === "yellow" || item.status.tone === "red") {
        pending += 1;
      } else {
        stopped += 1;
      }
    }
    const parts: string[] = [];
    if (neverStarted > 0) parts.push(`${neverStarted} never started`);
    if (pending > 0) parts.push(`${pending} pending`);
    if (stopped > 0) parts.push(`${stopped} stopped`);
    return parts.join(" · ") || `${unplacedItems.length}`;
  })();

  return (
    <Stack gap="md">
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <Box>
          <Title order={2} fz={22} lh={1.2}>
            Workloads
          </Title>
          <Text size="xs" c="dimmed" mt={4}>
            {scopeTitle} · {totalActiveHostCount}{" "}
            {totalActiveHostCount === 1 ? "host" : "hosts"} ·{" "}
            {canApps
              ? "Virtual machines and applications grouped by host"
              : "Virtual machines grouped by host"}
          </Text>
        </Box>

        <Group gap="xs" wrap="wrap">
          <Button
            size="xs"
            variant="default"
            leftSection={<IconRefresh size={14} aria-hidden="true" />}
            loading={refreshing}
            onClick={() => void handleRefresh()}
          >
            Refresh
          </Button>
          {canApps && manageableAppClusters.length > 0 && (
            <>
              <Tooltip
                label={
                  unavailable
                    ? "Controller inventory is unavailable."
                    : !anySwarmEnabled
                      ? "Enable applications on a host under Updates & Runtime first."
                      : "Deploy a custom Docker Compose stack"
                }
                disabled={!unavailable && anySwarmEnabled}
              >
                <Box style={{ display: "inline-flex" }}>
                  <Button
                    size="xs"
                    variant="default"
                    disabled={unavailable || !anySwarmEnabled}
                    leftSection={<IconCompose size={14} aria-hidden="true" />}
                    onClick={() =>
                      setInstallModalMode({
                        kind: "custom",
                        clusterID:
                          (selectedCluster &&
                          manageableAppClusters.some((c) => c.id === selectedCluster.id)
                            ? selectedCluster.id
                            : manageableAppClusters.find((c) => appsVisible(ctx.apps?.reports[c.id]))
                                ?.id) ?? manageableAppClusters[0].id,
                      })
                    }
                  >
                    Custom app
                  </Button>
                </Box>
              </Tooltip>
              <Button
                size="xs"
                variant="light"
                color="nexBlue"
                leftSection={<IconPlus size={14} aria-hidden="true" />}
                onClick={() => {
                  setCatalogueHostID("");
                  switchSection("catalogue");
                }}
              >
                Install app
              </Button>
            </>
          )}
          <Tooltip
            label={createVMDisabledReason || "Create a virtual machine on a cluster host"}
            disabled={!createVMDisabledReason}
          >
            <Box style={{ display: "inline-flex" }}>
              <Button
                size="xs"
                color="nexBlue"
                leftSection={<IconPlus size={14} aria-hidden="true" />}
                disabled={Boolean(createVMDisabledReason)}
                onClick={() => openCreateVMForHost(clusterID)}
              >
                Create VM
              </Button>
            </Box>
          </Tooltip>
        </Group>
      </Group>

      <MetricStrip items={metricItems} />

      {staleHosts.length > 0 && (
        <EmptyOrStaleState
          variant="stale"
          compact
          title={`${staleHosts.length} ${staleHosts.length === 1 ? "host is" : "hosts are"} not reporting`}
          description={`Workloads on ${staleHosts
            .slice(0, 3)
            .map((h) => h.hostname || h.id)
            .join(", ")}${staleHosts.length > 3 ? ` (+${staleHosts.length - 3} more)` : ""} are shown as Unknown until they report again.`}
        />
      )}

      {appReportErrors.map(({ cluster, error }) => (
        <EmptyOrStaleState
          key={cluster.id}
          variant="error"
          compact
          title={`Could not read applications report for ${cluster.name}`}
          description={error}
          actionLabel="Retry"
          onAction={() => void ctx.apps?.refresh(cluster.id)}
        />
      ))}

      {canApps &&
        section === "list" &&
        !waitingForAppReports &&
        appClusters.length > 0 &&
        !anySwarmEnabled &&
        appReportErrors.length === 0 && (
          <EmptyOrStaleState
            variant="stale"
            compact
            title="Applications are not enabled on any host yet"
            description="Enable at least one Nex Core host for applications under Updates & Runtime to deploy them from the Catalogue or custom Compose files."
            actionLabel="Configure app hosts"
            onAction={() => switchSection("runtime")}
          />
        )}

      {pendingSnapshotSettlements.length > 0 && (
        <InlineAlert tone="warn">
          <Stack gap="xs">
            <Group gap="xs">
              <IconWarning size={16} aria-hidden="true" />
              <Text size="xs" fw={600}>
                {pendingSnapshotSettlements.length}{" "}
                {pendingSnapshotSettlements.length === 1 ? "VM has" : "VMs have"} an interrupted
                snapshot operation waiting to settle.
              </Text>
            </Group>
            <Group gap="xs" wrap="wrap">
              {pendingSnapshotSettlements.map((target) => {
                const targetPlace = clusterPlace(data, target.cluster_id);
                const permWhy = vmAllows(access, "snapshot.revert", targetPlace, target.protected)
                  ? ""
                  : refusal("settle interrupted snapshot deletes");
                const why = permWhy || settleBlocker(target, data, unavailable);
                return (
                  <Tooltip key={target.id} label={why || "Settle interrupted snapshot"} disabled={!why}>
                    <Box style={{ display: "inline-flex" }}>
                      <Button
                        size="compact-xs"
                        color="nexBlue"
                        leftSection={<IconSnapshot size={14} aria-hidden="true" />}
                        disabled={busy || Boolean(why)}
                        onClick={() => setSettleVMId(target.id)}
                      >
                        Settle {target.name}
                      </Button>
                    </Box>
                  </Tooltip>
                );
              })}
            </Group>
          </Stack>
        </InlineAlert>
      )}

      {actionError && (
        <InlineAlert tone="error" withCloseButton onClose={() => setActionError("")}>
          <Text size="xs">{actionError}</Text>
        </InlineAlert>
      )}

      <Group justify="space-between" align="center" wrap="wrap" gap="sm">
        {canApps ? (
          <Tabs
            value={section}
            onChange={(val) => {
              if (val) switchSection(val as WorkloadsSection);
            }}
            variant="pills"
            radius="md"
          >
            <Tabs.List>
              <Tabs.Tab value="list" fz="xs" fw={600}>
                By host ({kpiStats.totalWorkloads})
              </Tabs.Tab>
              <Tabs.Tab value="catalogue" fz="xs" fw={600}>
                App catalogue
              </Tabs.Tab>
              <Tabs.Tab value="runtime" fz="xs" fw={600}>
                Updates &amp; Runtime{kpiStats.appUpdates > 0 ? ` (${kpiStats.appUpdates})` : ""}
              </Tabs.Tab>
            </Tabs.List>
          </Tabs>
        ) : (
          <Text size="xs" fw={600} c="dimmed">
            By host ({kpiStats.totalVMs} VMs)
          </Text>
        )}

        {section === "list" && (
          <Group gap="xs" wrap="wrap">
            {canApps && (
              <SegmentedControl
                size="xs"
                aria-label="Filter by workload kind"
                value={kindFilter}
                onChange={(val) => setKindFilter(val as KindFilter)}
                data={[
                  { label: "All", value: "all" },
                  { label: "VMs", value: "vm" },
                  { label: "Apps", value: "app" },
                ]}
              />
            )}
            <SegmentedControl
              size="xs"
              aria-label="Filter by workload state"
              value={stateFilter}
              onChange={(val) => setStateFilter(val as StateFilter)}
              data={[
                { label: "All states", value: "all" },
                { label: "Running", value: "running" },
                { label: "Stopped", value: "stopped" },
                { label: "Unknown", value: "unknown" },
              ]}
            />
            {prefs.groupMode !== "none" && currentGroups.length > 0 && (
              <Button size="compact-xs" variant="default" onClick={handleToggleCollapseAll}>
                {anyGroupOpen ? "Collapse all" : "Expand all"}
              </Button>
            )}
            {(kindFilter !== "all" || stateFilter !== "all" || effectiveFilter !== "") && (
              <Button
                size="compact-xs"
                variant="subtle"
                color="gray"
                leftSection={<IconClose size={12} aria-hidden="true" />}
                onClick={() => {
                  setKindFilter("all");
                  setStateFilter("all");
                  setListFilter("");
                  if (searchQuery) onSearchChange("");
                }}
              >
                Clear filters
              </Button>
            )}
          </Group>
        )}
      </Group>

      {section !== "list" && canApps ? (
        <AppsPage
          {...props}
          activeTab={section}
          initialCatalogueClusterID={catalogueClusterID || undefined}
          initialCatalogueHostID={catalogueHostID || undefined}
          onSwitchTab={switchSection}
        />
      ) : (
        <>
          {/* Dense list toolbar (directly under existing tabs and filter controls) */}
          <div className="wl-toolbar-wrap">
            <div className="wl-toolbar">
              <label className="wl-select-all">
                <TriStateCheckbox
                  checked={allVisibleSelected}
                  indeterminate={someVisibleSelected}
                  disabled={visibleSelectionIds.size === 0}
                  ariaLabel="Select all shown workloads"
                  onChange={toggleSelectAll}
                />
                {activeSelectedIds.length > 0 && (
                  <span className="wl-select-all-count">{activeSelectedIds.length}×</span>
                )}
                <IconVm size={14} aria-hidden="true" />
                <span>(of {shownUniqueWorkloads})</span>
              </label>

              <div className="wl-filter-box">
                <span className="wl-filter-icon" aria-hidden="true">
                  <IconSearch size={14} />
                </span>
                <input
                  type="text"
                  className="wl-filter-input"
                  value={listFilter}
                  onChange={(e) => setListFilter(e.currentTarget.value)}
                  placeholder="Filter workloads, IPs, hosts, tags…"
                  aria-label="Filter workloads, IPs, hosts, tags"
                />
                {listFilter && (
                  <button
                    type="button"
                    className="wl-filter-clear"
                    aria-label="Clear filter"
                    onClick={() => setListFilter("")}
                  >
                    <IconClose size={13} aria-hidden="true" />
                  </button>
                )}
              </div>

              <Menu position="bottom-end" withinPortal shadow="md" width={200}>
                <Menu.Target>
                  <button type="button" className="wl-text-control">
                    <span>Group: {GROUP_MODE_LABELS[prefs.groupMode]}</span>
                    <IconChevronDown size={13} aria-hidden="true" />
                  </button>
                </Menu.Target>
                <Menu.Dropdown>
                  {(
                    [
                      ["host", "Group by host"],
                      ["tag", "Group by tag"],
                      ["none", "No grouping (flat list)"],
                    ] as const
                  ).map(([mode, label]) => (
                    <Menu.Item
                      key={mode}
                      rightSection={
                        prefs.groupMode === mode ? <IconCheck size={14} aria-hidden="true" /> : null
                      }
                      onClick={() => updatePrefs((prev) => ({ ...prev, groupMode: mode }))}
                    >
                      {label}
                    </Menu.Item>
                  ))}
                </Menu.Dropdown>
              </Menu>

              {prefs.groupMode !== "none" && (
                <Menu position="bottom-end" withinPortal shadow="md" width={190}>
                  <Menu.Target>
                    <button type="button" className="wl-text-control">
                      <span>
                        {prefs.groupMode === "tag" ? "Sort tags" : "Sort hosts"}:{" "}
                        {SORT_LABELS[prefs.sortBy]}
                      </span>
                      <IconChevronDown size={13} aria-hidden="true" />
                    </button>
                  </Menu.Target>
                  <Menu.Dropdown>
                    {(
                      [
                        ["name", prefs.groupMode === "tag" ? "Tag name" : "Host name"],
                        ["workloads", "Most workloads"],
                        ["cpu", "CPU"],
                        ["ram-pressure", "RAM pressure"],
                        ["free-ram", "Free RAM"],
                      ] as const
                    ).map(([key, label]) => (
                      <Menu.Item
                        key={key}
                        rightSection={
                          prefs.sortBy === key ? <IconCheck size={14} aria-hidden="true" /> : null
                        }
                        onClick={() => updatePrefs((prev) => ({ ...prev, sortBy: key }))}
                      >
                        {label}
                      </Menu.Item>
                    ))}
                  </Menu.Dropdown>
                </Menu>
              )}

              {prefs.groupMode === "host" && (
                <label className="wl-hide-empty-label">
                  <input
                    type="checkbox"
                    className="wl-checkbox"
                    checked={hideEmptyChecked}
                    onChange={(e) => {
                      const checked = e.currentTarget.checked;
                      updatePrefs((prev) => ({
                        ...prev,
                        hideEmpty: checked ? "on" : "off",
                      }));
                    }}
                  />
                  <span>Hide empty hosts</span>
                </label>
              )}
            </div>

            {activeSelectedIds.length > 0 && (
              <div
                className="wl-selection-line"
                role="region"
                aria-label="Bulk workload actions"
              >
                <span className="wl-selection-count">{activeSelectedIds.length} selected:</span>
                {selectionActions.map((act, idx) => (
                  <span key={act.key} style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                    {idx > 0 && (
                      <span className="wl-selection-sep" aria-hidden="true">
                        ·
                      </span>
                    )}
                    <button
                      type="button"
                      className="wl-inline-link"
                      disabled={act.disabled}
                      onClick={act.onClick}
                    >
                      {act.label}
                    </button>
                  </span>
                ))}
              </div>
            )}
          </div>

          {/* Main dense list or loading / unavailable / empty states */}
          {loading && scopedVms.length === 0 && installedApps.length === 0 && !devScaleFixture ? (
            <EmptyOrStaleState
              variant="loading"
              title="Loading cluster workloads…"
              description="Reading virtual machines and applications from connected Nex Core hosts."
            />
          ) : unavailable && scopedVms.length === 0 && installedApps.length === 0 && !devScaleFixture ? (
            <EmptyOrStaleState
              variant="error"
              title="Controller inventory unavailable"
              description="Workloads could not be loaded. Running VMs and applications on Nex Core hosts continue unaffected."
              actionLabel="Retry"
              onAction={() => void handleRefresh()}
              busy={refreshing}
            />
          ) : showEmptyListState ? (
            <EmptyOrStaleState
              variant="empty"
              title={
                kpiStats.totalWorkloads === 0
                  ? "No workloads in this scope"
                  : "No workloads match your filters"
              }
              description={
                kpiStats.totalWorkloads === 0
                  ? canApps
                    ? "Create a virtual machine or install an application from the catalogue."
                    : "Create a virtual machine on a cluster host."
                  : "Try clearing your filter text or switching the workload filters."
              }
              actionLabel={
                kpiStats.totalWorkloads === 0
                  ? !createVMDisabledReason
                    ? "Create VM"
                    : undefined
                  : "Reset filters"
              }
              onAction={
                kpiStats.totalWorkloads === 0
                  ? !createVMDisabledReason
                    ? () => openCreateVMForHost(clusterID)
                    : undefined
                  : () => {
                      setKindFilter("all");
                      setStateFilter("all");
                      setListFilter("");
                      if (searchQuery) onSearchChange("");
                    }
              }
            />
          ) : (
            <>
              <div className="wl-list" ref={listContainerRef} role="region" aria-label="Workloads list">
                {/* Sticky 8-column header */}
                <div className="wl-grid wl-col-header" aria-hidden="true">
                  <div />
                  <div />
                  <div>Name</div>
                  <div className="wl-col-address">Address</div>
                  <div className="wl-col-cpu">CPU</div>
                  <div className="wl-col-mem">Memory</div>
                  <div className="wl-col-details">{col7Header}</div>
                  <div />
                </div>

                {/* Active filter summary note */}
                {isFilteringText && (
                  <div className="wl-note-row">
                    <span>
                      {shownUniqueWorkloads} matching{" "}
                      {shownUniqueWorkloads === 1 ? "workload" : "workloads"} on{" "}
                      {shownDistinctHosts} {shownDistinctHosts === 1 ? "host" : "hosts"}
                      {unplacedItems.length > 0 ? ` · ${unplacedItems.length} unplaced` : ""}
                      {hostUnknownItems.length > 0 ? ` · ${hostUnknownItems.length} host unknown` : ""} ·
                    </span>
                    <button
                      type="button"
                      className="wl-inline-link"
                      onClick={() => {
                        setListFilter("");
                        if (searchQuery) onSearchChange("");
                      }}
                    >
                      clear filter
                    </button>
                  </div>
                )}

                {/* Hidden empty hosts note */}
                {!isFilteringText && prefs.groupMode === "host" && hiddenEmptyHostCount > 0 && (
                  <div className="wl-note-row">
                    <span>
                      {hiddenEmptyHostCount} empty{" "}
                      {hiddenEmptyHostCount === 1 ? "host" : "hosts"} hidden ·
                    </span>
                    <button
                      type="button"
                      className="wl-inline-link"
                      onClick={() =>
                        updatePrefs((prev) => ({
                          ...prev,
                          hideEmpty: "off",
                        }))
                      }
                    >
                      show them
                    </button>
                  </div>
                )}

                {/* Apps whose placement Core can't determine */}
                {prefs.groupMode === "host" && hostUnknownItems.length > 0 && (
                  <div className="wl-unplaced-section">
                    <div className="wl-unplaced-band" data-warn="true">
                      <div />
                      <div className="wl-unplaced-icon" aria-hidden="true">
                        <IconHostUnknown size={14} />
                      </div>
                      <div className="wl-unplaced-label">
                        <span>
                          Host unknown
                          <span className="wl-unplaced-subtitle"> · Waiting for Nex Core to report where they run</span>
                        </span>
                        <span className="wl-unplaced-pill" data-warn="true">
                          {hostUnknownItems.length}
                        </span>
                      </div>
                    </div>
                    {hostUnknownItems.map((row, idx) =>
                      renderWorkloadRow(row, {
                        grouped: false,
                        isLastInGroup: idx === hostUnknownItems.length - 1,
                        showHostColumn: false,
                        keyPrefix: "host-unknown",
                      }),
                    )}
                    {(unplacedItems.length > 0 || displayedHostGroups.length > 0) && (
                      <div className="wl-unplaced-gap" aria-hidden="true" />
                    )}
                  </div>
                )}

                {/* Unplaced workloads */}
                {prefs.groupMode === "host" && unplacedItems.length > 0 && (
                  <div className="wl-unplaced-section" data-unplaced-section="true">
                    <div
                      className="wl-unplaced-band"
                      data-warn={unplacedHasWarning ? "true" : undefined}
                      data-hidden={unplacedHidden ? "true" : undefined}
                    >
                      <div>
                        <TriStateCheckbox
                          checked={unplacedAllChecked}
                          indeterminate={unplacedSomeChecked}
                          disabled={unplacedHidden || unplacedSelectionIds.length === 0}
                          ariaLabel="Select all unplaced workloads"
                          onChange={() => toggleGroupSelected(unplacedItems)}
                        />
                      </div>
                      <div className="wl-unplaced-icon" aria-hidden="true">
                        <IconHostUnknown size={14} />
                      </div>
                      <div className="wl-unplaced-label">
                        <span>
                          Unplaced
                          <span className="wl-unplaced-subtitle"> · Not assigned to a host</span>
                        </span>
                        <span
                          className="wl-unplaced-pill"
                          data-warn={unplacedHasWarning ? "true" : undefined}
                        >
                          {unplacedPillText}
                        </span>
                      </div>
                      <div className="wl-unplaced-actions">
                        {!unplacedHidden && startableUnplacedApps.length > 0 && (
                          <button
                            type="button"
                            className="wl-inline-link"
                            disabled={busy || bulkAppWorking}
                            onClick={() => void executeBulkAppPower(startableUnplacedApps, "start")}
                          >
                            Start all
                          </button>
                        )}
                        <button
                          type="button"
                          className="wl-eye-btn"
                          disabled={isFilteringText}
                          aria-expanded={!unplacedHidden}
                          aria-label={
                            unplacedHidden
                              ? `Show ${unplacedItems.length} unplaced ${unplacedItems.length === 1 ? "workload" : "workloads"}`
                              : `Hide ${unplacedItems.length} unplaced ${unplacedItems.length === 1 ? "workload" : "workloads"}`
                          }
                          title={
                            isFilteringText
                              ? "Clear filter to hide unplaced workloads"
                              : unplacedHidden
                                ? "Show unplaced workloads"
                                : "Hide unplaced workloads"
                          }
                          onClick={toggleUnplacedHidden}
                        >
                          {unplacedHidden ? (
                            <IconShow size={14} aria-hidden="true" />
                          ) : (
                            <IconHide size={14} aria-hidden="true" />
                          )}
                          <span>{unplacedHidden ? "Show" : "Hide"}</span>
                        </button>
                      </div>
                    </div>

                    {!unplacedHidden &&
                      unplacedItems.map((row, idx) =>
                        renderWorkloadRow(row, {
                          grouped: false,
                          isLastInGroup: idx === unplacedItems.length - 1,
                          showHostColumn: false,
                          keyPrefix: UNPLACED_GROUP_KEY,
                          unplaced: true,
                        }),
                      )}

                    {displayedHostGroups.length > 0 && (
                      <div className="wl-unplaced-gap" aria-hidden="true" />
                    )}
                  </div>
                )}

                {prefs.groupMode === "host" &&
                  displayedHostGroups.map((group, groupIdx) => {
                    const isOpen = isGroupOpen(group.prefKey);
                    const vmCount = group.items.filter((i) => i.kind === "vm").length;
                    const appCount = group.items.filter((i) => i.kind === "app").length;
                    const groupSelectionIds = [...new Set(group.items.map((i) => i.selectionId))];
                    const checkedCount = groupSelectionIds.filter((id) =>
                      selectedIdSet.has(id),
                    ).length;
                    const allChecked =
                      groupSelectionIds.length > 0 && checkedCount === groupSelectionIds.length;
                    const someChecked = checkedCount > 0 && !allChecked;
                    const highRam = group.memPct !== null && group.memPct > 85;
                    const isLastDisplayedGroup =
                      groupIdx === displayedHostGroups.length - 1 && !hasMoreToRender;

                    const canCreateVMOnGroup =
                      Boolean(group.cluster) &&
                      !unavailable &&
                      allows(access, "vm.create", clusterPlace(data, group.cluster!.id));
                    const canInstallAppOnGroup =
                      canApps &&
                      Boolean(group.cluster) &&
                      !unavailable &&
                      allows(access, "app.manage", clusterPlace(data, group.cluster!.id));

                    const groupReport =
                      group.host && membersReport?.cluster_id === group.host.cluster_id
                        ? membersReport
                        : null;
                    const hostActions =
                      group.host && groupReport
                        ? hostActionStates(group.host, groupReport, ctx)
                        : null;
                    const canShowEvacuate = Boolean(
                      group.host &&
                        group.cluster &&
                        groupReport?.authoritative &&
                        hostActions?.member &&
                        !hostActions.maintenance &&
                        (groupReport.members?.length ?? 0) > 1,
                    );
                    const canShowMaintenance = Boolean(
                      group.host &&
                        group.cluster &&
                        groupReport?.authoritative &&
                        hostActions?.member &&
                        !hostActions.maintenance,
                    );

                    return (
                      <div
                        key={group.id}
                        className="wl-group"
                        data-group-host-id={group.id}
                      >
                        <div
                          className="wl-grid wl-group-row"
                          data-open={isOpen ? "true" : undefined}
                        >
                          <div>
                            <TriStateCheckbox
                              checked={allChecked}
                              indeterminate={someChecked}
                              disabled={groupSelectionIds.length === 0}
                              ariaLabel={`Select all workloads on ${group.name}`}
                              onChange={() => toggleGroupSelected(group.items)}
                            />
                          </div>

                          <div>
                            <span
                              className="wl-status-dot"
                              data-tone={group.tone}
                              title={group.staleText || "Fresh"}
                              aria-label={group.staleText || "Fresh"}
                            />
                          </div>

                          <div
                            className="wl-group-main"
                            data-has-children={group.items.length > 0 ? "true" : undefined}
                          >
                            <button
                              type="button"
                              className="wl-toggle-btn"
                              aria-label={`${isOpen ? "Collapse" : "Expand"} ${group.name}`}
                              aria-expanded={isOpen}
                              onClick={() => toggleGroupOpen(group.prefKey)}
                            >
                              <span className="wl-toggle-box" aria-hidden="true">
                                {isOpen ? "−" : "+"}
                              </span>
                            </button>
                            <span className="wl-group-icon" aria-hidden="true">
                              <IconHosts size={15} />
                            </span>
                            <button
                              type="button"
                              className="wl-group-name-btn"
                              title={group.name}
                              onClick={() => toggleGroupOpen(group.prefKey)}
                            >
                              <HostName name={group.name} query={effectiveFilter} />
                            </button>
                            <span className="wl-group-meta">
                              {group.role}
                              {` · ${vmCount} ${vmCount === 1 ? "VM" : "VMs"}`}
                              {canApps
                                ? ` · ${appCount} ${appCount === 1 ? "app" : "apps"}`
                                : ""}
                              {group.tone === "red" && group.staleText && (
                                <>
                                  {" · "}
                                  <span className="wl-group-stale">{group.staleText}</span>
                                </>
                              )}
                            </span>
                          </div>

                          <div className="wl-col-cpu wl-metric-cell">
                            <span
                              className={`wl-metric-text${group.cpuPct === null ? " wl-metric-muted" : ""}`}
                            >
                              {formatCpuPercent(group.cpuPct)}
                            </span>
                            {group.cpuPct !== null && (
                              <span className="wl-bar" aria-hidden="true">
                                <span
                                  className="wl-bar-fill"
                                  style={{
                                    width: `${Math.max(0, Math.min(100, group.cpuPct))}%`,
                                  }}
                                />
                              </span>
                            )}
                          </div>

                          <div className="wl-col-mem wl-metric-cell">
                            <span className="wl-metric-text">
                              {group.memUsedBytes !== null && group.memTotalBytes !== null ? (
                                <>
                                  <span>{formatMemoryAmount(group.memUsedBytes)}</span>
                                  <span className="wl-metric-muted">
                                    {" / "}
                                    {formatMemoryAmount(group.memTotalBytes)}
                                  </span>
                                </>
                              ) : group.memTotalBytes !== null ? (
                                <span className="wl-metric-muted">
                                  {formatMemoryAmount(group.memTotalBytes)}
                                </span>
                              ) : (
                                <span className="wl-metric-muted">—</span>
                              )}
                            </span>
                            {group.memPct !== null && (
                              <span className="wl-bar" aria-hidden="true">
                                <span
                                  className="wl-bar-fill"
                                  data-kind={highRam ? "mem-high" : "mem"}
                                  style={{ width: `${group.memPct}%` }}
                                />
                              </span>
                            )}
                          </div>

                          <div className="wl-col-details wl-group-details">
                            {group.memFreeBytes !== null ? (
                              <span
                                className="wl-free-ram"
                                data-high={highRam ? "true" : undefined}
                              >
                                {formatMemoryAmount(group.memFreeBytes)} free
                              </span>
                            ) : (
                              <span className="wl-metric-muted">—</span>
                            )}
                            <span className="wl-group-quick-links">
                              {canCreateVMOnGroup && (
                                <button
                                  type="button"
                                  className="wl-inline-link"
                                  onClick={() =>
                                    openCreateVMForHost(group.cluster!.id, group.host?.id ?? "")
                                  }
                                >
                                  + VM
                                </button>
                              )}
                              {canInstallAppOnGroup && (
                                <button
                                  type="button"
                                  className="wl-inline-link"
                                  onClick={() =>
                                    openInstallAppForHost(group.cluster!.id, group.host?.id ?? "")
                                  }
                                >
                                  + App
                                </button>
                              )}
                            </span>
                          </div>

                          <div className="wl-menu-cell">
                            {group.host && (
                              <Menu
                                position="bottom-end"
                                withinPortal
                                shadow="md"
                                width={200}
                              >
                                <Menu.Target>
                                  <button
                                    type="button"
                                    className="wl-menu-btn"
                                    aria-label={`Actions for host ${group.name}`}
                                  >
                                    <IconMenu size={15} aria-hidden="true" />
                                  </button>
                                </Menu.Target>
                                <Menu.Dropdown>
                                  <Menu.Item
                                    onClick={() =>
                                      onNavigate("hosts", {
                                        drawer: group.host!.id,
                                        drawerKind: "host",
                                        cluster: group.host!.cluster_id,
                                      })
                                    }
                                  >
                                    Open host
                                  </Menu.Item>
                                  {canCreateVMOnGroup && (
                                    <Menu.Item
                                      onClick={() =>
                                        openCreateVMForHost(group.cluster!.id, group.host!.id)
                                      }
                                    >
                                      Create VM here
                                    </Menu.Item>
                                  )}
                                  {canInstallAppOnGroup && (
                                    <Menu.Item
                                      onClick={() =>
                                        openInstallAppForHost(group.cluster!.id, group.host!.id)
                                      }
                                    >
                                      Install app here
                                    </Menu.Item>
                                  )}
                                  {(canShowEvacuate || canShowMaintenance) && <Menu.Divider />}
                                  {canShowEvacuate && (
                                    <Menu.Item
                                      disabled={hostActions?.evacuateDisabled}
                                      onClick={() =>
                                        setEvacTarget({
                                          clusterID: group.cluster!.id,
                                          clusterName: group.cluster!.name,
                                          member: hostActions!.member!,
                                          report: groupReport!,
                                          mode: "evacuate",
                                        })
                                      }
                                    >
                                      Evacuate workloads…
                                    </Menu.Item>
                                  )}
                                  {canShowMaintenance && (
                                    <Menu.Item
                                      disabled={hostActions?.maintenanceDisabled}
                                      onClick={() =>
                                        setMaintTarget({
                                          clusterID: group.cluster!.id,
                                          member: hostActions!.member!,
                                          generation: groupReport!.generation,
                                        })
                                      }
                                    >
                                      {hostActions?.member?.maintenance
                                        ? "Exit maintenance mode"
                                        : "Maintenance mode"}
                                    </Menu.Item>
                                  )}
                                </Menu.Dropdown>
                              </Menu>
                            )}
                          </div>
                        </div>

                        {isOpen && (
                          <>
                            {group.items.length === 0 ? (
                              <div className="wl-empty-host-row">
                                <span>
                                  No workloads on {group.name}
                                  {group.memFreeBytes !== null
                                    ? ` · ${formatMemoryAmount(group.memFreeBytes)} RAM free`
                                    : ""}
                                </span>
                                {canCreateVMOnGroup && (
                                  <>
                                    <span>·</span>
                                    <button
                                      type="button"
                                      className="wl-inline-link"
                                      onClick={() =>
                                        openCreateVMForHost(group.cluster!.id, group.host?.id ?? "")
                                      }
                                    >
                                      create a VM here
                                    </button>
                                  </>
                                )}
                              </div>
                            ) : (
                              group.items.map((row, idx) =>
                                renderWorkloadRow(row, {
                                  grouped: true,
                                  isLastInGroup: idx === group.items.length - 1,
                                  showHostColumn: false,
                                  keyPrefix: group.id,
                                }),
                              )
                            )}
                            {!isLastDisplayedGroup && <div className="wl-group-gap" aria-hidden="true" />}
                          </>
                        )}
                      </div>
                    );
                  })}

                {prefs.groupMode === "tag" &&
                  displayedTagGroups.map((group, groupIdx) => {
                    const isOpen = isGroupOpen(group.prefKey);
                    const groupClusterIDs = new Set(group.items.map(rowClusterID));
                    const groupSelectionIds = [...new Set(group.items.map((i) => i.selectionId))];
                    const checkedCount = groupSelectionIds.filter((id) =>
                      selectedIdSet.has(id),
                    ).length;
                    const allChecked =
                      groupSelectionIds.length > 0 && checkedCount === groupSelectionIds.length;
                    const someChecked = checkedCount > 0 && !allChecked;
                    const isLastDisplayedGroup =
                      groupIdx === displayedTagGroups.length - 1 && !hasMoreToRender;

                    const defaultClusterForQuickAdd =
                      selectedCluster?.id ||
                      scopedClusters[0]?.id ||
                      clusterID;
                    const canQuickVM = !createVMDisabledReason;
                    const canQuickApp = canApps && manageableAppClusters.length > 0 && !unavailable;
                    const canGroupPower = group.items.some((row) =>
                      row.kind === "vm"
                        ? vmAllows(access, "vm.power", clusterPlace(data, row.vm.cluster_id), row.vm.protected)
                        : allows(access, "app.operate", clusterPlace(data, row.entry.cluster.id)),
                    );
                    const canGroupBackup = group.items.some((row) =>
                      row.kind === "vm"
                        ? vmAllows(access, "backup.run", clusterPlace(data, row.vm.cluster_id), row.vm.protected)
                        : allows(access, "backup.run", clusterPlace(data, row.entry.cluster.id)),
                    );

                    return (
                      <div key={group.id} className="wl-group" data-group-tag={group.id}>
                        <div
                          className="wl-grid wl-group-row"
                          data-open={isOpen ? "true" : undefined}
                        >
                          <div>
                            <TriStateCheckbox
                              checked={allChecked}
                              indeterminate={someChecked}
                              disabled={groupSelectionIds.length === 0}
                              ariaLabel={`Select all workloads in ${group.name}`}
                              onChange={() => toggleGroupSelected(group.items)}
                            />
                          </div>

                          <div>
                            <span
                              className="wl-status-dot"
                              data-tone={group.tone}
                              title={
                                group.tone === "red"
                                  ? "Has problem workload"
                                  : group.tone === "yellow"
                                    ? "Has busy workload"
                                    : "Healthy"
                              }
                            />
                          </div>

                          <div
                            className="wl-group-main"
                            data-has-children={group.items.length > 0 ? "true" : undefined}
                          >
                            <button
                              type="button"
                              className="wl-toggle-btn"
                              aria-label={`${isOpen ? "Collapse" : "Expand"} ${group.name}`}
                              aria-expanded={isOpen}
                              onClick={() => toggleGroupOpen(group.prefKey)}
                            >
                              <span className="wl-toggle-box" aria-hidden="true">
                                {isOpen ? "−" : "+"}
                              </span>
                            </button>
                            {group.isUntagged ? (
                              <>
                                <span className="wl-group-icon" aria-hidden="true">
                                  <IconTag size={15} />
                                </span>
                                <button
                                  type="button"
                                  className="wl-group-name-btn"
                                  onClick={() => toggleGroupOpen(group.prefKey)}
                                >
                                  <HighlightedText text={group.name} query={effectiveFilter} />
                                </button>
                              </>
                            ) : (
                              <>
                                <button
                                  type="button"
                                  className="wl-group-chip-btn"
                                  onClick={() => toggleGroupOpen(group.prefKey)}
                                >
                                  <TagChip
                                    tag={group.name}
                                    size="md"
                                    clusterColour={agreedTagColour(
                                      effectiveClusters,
                                      groupClusterIDs,
                                      group.name,
                                    )}
                                  />
                                </button>
                                {colourCluster && (
                                  <TagColourPicker
                                    tag={group.name}
                                    value={tagColourFor(effectiveClusters, colourCluster.id, group.name)}
                                    disabled={Boolean(colourBlock)}
                                    disabledReason={colourBlock}
                                    onChange={(colour) =>
                                      void changeTagColour(apiRef.current, onNotify, colourCluster.id, group.name, colour)
                                    }
                                  />
                                )}
                              </>
                            )}
                            <span className="wl-group-meta">
                              {group.items.length}{" "}
                              {group.items.length === 1 ? "workload" : "workloads"}
                              {` · ${group.vmCount} ${group.vmCount === 1 ? "VM" : "VMs"}`}
                              {canApps
                                ? ` · ${group.appCount} ${group.appCount === 1 ? "app" : "apps"}`
                                : ""}
                              {` · on ${group.hostCount} ${group.hostCount === 1 ? "host" : "hosts"}`}
                              {` · ${group.runningCount} running · ${group.stoppedCount} stopped`}
                            </span>
                          </div>

                          <div className="wl-col-cpu" />

                          <div className="wl-col-mem wl-metric-cell">
                            <span className="wl-metric-text wl-metric-muted">
                              {group.memUsedBytes !== null
                                ? `${formatMemoryAmount(group.memUsedBytes)} in use`
                                : "—"}
                            </span>
                          </div>

                          <div className="wl-col-details wl-group-details">
                            <span className="wl-group-quick-links">
                              {canQuickVM && (
                                <button
                                  type="button"
                                  className="wl-inline-link"
                                  onClick={() => openCreateVMForHost(defaultClusterForQuickAdd)}
                                >
                                  + VM
                                </button>
                              )}
                              {canQuickApp && (
                                <button
                                  type="button"
                                  className="wl-inline-link"
                                  onClick={() =>
                                    openInstallAppForHost(
                                      manageableAppClusters[0]?.id ?? defaultClusterForQuickAdd,
                                    )
                                  }
                                >
                                  + App
                                </button>
                              )}
                            </span>
                          </div>

                          <div className="wl-menu-cell">
                            {!group.isUntagged && (canGroupPower || canGroupBackup) && (
                              <Menu
                                position="bottom-end"
                                withinPortal
                                shadow="md"
                                width={200}
                              >
                                <Menu.Target>
                                  <button
                                    type="button"
                                    className="wl-menu-btn"
                                    aria-label={`Actions for tag ${group.name}`}
                                  >
                                    <IconMenu size={15} aria-hidden="true" />
                                  </button>
                                </Menu.Target>
                                <Menu.Dropdown>
                                  {canGroupPower && (
                                    <>
                                      <Menu.Item disabled={groupActionsBusy} onClick={() => runGroupAction(group, "start")}>
                                        Start all
                                      </Menu.Item>
                                      <Menu.Item disabled={groupActionsBusy} onClick={() => runGroupAction(group, "stop")}>
                                        Stop all
                                      </Menu.Item>
                                      <Menu.Item disabled={groupActionsBusy} onClick={() => runGroupAction(group, "restart")}>
                                        Restart all
                                      </Menu.Item>
                                    </>
                                  )}
                                  {canGroupBackup && (
                                    <Menu.Item
                                      disabled={busy || unavailable || groupClusterIDs.size > 1}
                                      title={groupClusterIDs.size > 1 ? "Choose one cluster to back up this tag" : undefined}
                                      onClick={() => runGroupAction(group, "backup")}
                                    >
                                      Back up all
                                    </Menu.Item>
                                  )}
                                </Menu.Dropdown>
                              </Menu>
                            )}
                          </div>
                        </div>

                        {isOpen && (
                          <>
                            {group.items.map((row, idx) =>
                              renderWorkloadRow(row, {
                                grouped: true,
                                isLastInGroup: idx === group.items.length - 1,
                                showHostColumn: true,
                                keyPrefix: `tag:${group.id}`,
                              }),
                            )}
                            {!isLastDisplayedGroup && <div className="wl-group-gap" aria-hidden="true" />}
                          </>
                        )}
                      </div>
                    );
                  })}

                {prefs.groupMode === "none" &&
                  displayedFlatRows.map((row, idx) =>
                    renderWorkloadRow(row, {
                      grouped: false,
                      isLastInGroup: idx === displayedFlatRows.length - 1,
                      showHostColumn: true,
                      keyPrefix: "flat",
                    }),
                  )}

                {hasMoreToRender && <div ref={sentinelRef} className="wl-sentinel" aria-hidden="true" />}
              </div>

              {/* Footer under list */}
              <div className="wl-footer">
                {shownUniqueWorkloads}{" "}
                {shownUniqueWorkloads === 1 ? "workload" : "workloads"} on {shownDistinctHosts} of{" "}
                {totalActiveHostCount} {totalActiveHostCount === 1 ? "host" : "hosts"}
                {unplacedItems.length > 0 && (
                  <span>
                    {" · "}
                    {unplacedItems.length} unplaced
                  </span>
                )}
                {hostUnknownItems.length > 0 && (
                  <span>
                    {" · "}
                    {hostUnknownItems.length} host unknown
                  </span>
                )}
                {totalActiveHostCount > LARGE_CLUSTER_THRESHOLD && (
                  <span>
                    {" · "}large cluster: hosts start collapsed, and each host remembers whether you
                    opened it
                  </span>
                )}
              </div>
            </>
          )}

          {/* Removed applications with kept data */}
          {canApps && keptAppRows.length > 0 && kindFilter !== "vm" && (
            <Paper withBorder radius="md" p="sm">
              <Stack gap="xs">
                <Text size="xs" fw={700}>
                  Removed applications with kept data ({keptAppRows.length})
                </Text>
                {keptAppRows.map((item) => {
                  const reportBlock = appsReportBlock(item.report, unavailable);
                  const place = clusterPlace(data, item.cluster.id);
                  const reinstallBlock = !allows(access, "app.manage", place)
                    ? refusal("install applications")
                    : reportBlock;
                  const clearBlock = !allows(access, "app.delete", place)
                    ? refusal("remove applications")
                    : reportBlock;
                  return (
                    <Group
                      key={`${item.cluster.id}:${item.application.id}`}
                      justify="space-between"
                      align="center"
                      wrap="wrap"
                      gap="xs"
                    >
                      <Box style={{ minWidth: 0 }}>
                        <Text size="xs" fw={600}>
                          {item.application.settings.name}
                        </Text>
                        <Text size="11px" c="dimmed">
                          {item.cluster.name} · Removed{" "}
                          {item.removed_at ? relativeTime(item.removed_at) : "previously"} · Kept
                          folders ready to reuse
                        </Text>
                      </Box>
                      <Group gap="xs" wrap="nowrap">
                        <Tooltip label={reinstallBlock} disabled={!reinstallBlock} withArrow>
                          <span>
                            <Button
                              size="compact-xs"
                              variant="light"
                              color="nexBlue"
                              leftSection={<IconRestart size={14} aria-hidden="true" />}
                              disabled={Boolean(reinstallBlock)}
                              onClick={() =>
                                setInstallModalMode({
                                  kind: "reinstall",
                                  clusterID: item.cluster.id,
                                  kept: item.application,
                                })
                              }
                            >
                              Install again…
                            </Button>
                          </span>
                        </Tooltip>
                        <Tooltip label={clearBlock} disabled={!clearBlock} withArrow>
                          <span>
                            <Button
                              size="compact-xs"
                              variant="subtle"
                              color="gray"
                              leftSection={<IconClose size={13} aria-hidden="true" />}
                              disabled={Boolean(clearBlock)}
                              onClick={() =>
                                setClearKeptTarget({
                                  clusterID: item.cluster.id,
                                  clusterName: item.cluster.name,
                                  application: item.application,
                                  removedAt: item.removed_at,
                                })
                              }
                            >
                              Clear…
                            </Button>
                          </span>
                        </Tooltip>
                      </Group>
                    </Group>
                  );
                })}
              </Stack>
            </Paper>
          )}
        </>
      )}

      {/* VM Inspector Drawer */}
      <VMInspectorDrawer
        key={JSON.stringify([inspectedVM?.cluster_id, inspectedVM?.id])}
        vm={inspectedVM}
        initialTab={drawerTarget?.kind === "vm" ? drawerTarget.tab : undefined}
        opened={Boolean(inspectedVM)}
        onClose={() => onOpenDrawer(null)}
        ctx={ctx}
        onOpenConsole={onOpenConsole}
        onNavigate={onNavigate}
        onNotify={onNotify}
        onRequestMigrate={(target) => setMigrateVMTarget({ vm: target })}
        onRequestCrossSite={(target) => setCrossSiteVM(target)}
        onRequestDelete={(target) => setDeleteVM(target)}
        onRequestSettle={(target) => setSettleVMId(target.id)}
      />

      {/* App Inspector Drawer */}
      {canApps && (
        <AppInspectorDrawer
          opened={drawerAppOpen}
          appID={drawerAppOpen ? drawerTarget!.id : ""}
          clusterID={drawerAppClusterID}
          initialTab={drawerTarget?.tab}
          ctx={ctx}
          onClose={() => onOpenDrawer(null)}
          onNotify={onNotify}
          onOpenConsole={onOpenConsole}
          onEditApp={(cID, status) => setInstallModalMode({ kind: "edit", clusterID: cID, status })}
          onUpdateApp={(cID, app) => setUpdateModalTarget({ clusterID: cID, app })}
        />
      )}

      {/* App Edit / Custom Modal */}
      {canApps && (
        <AppInstallModal
          opened={Boolean(installModalMode)}
          mode={installModalMode}
          ctx={ctx}
          availableClusters={manageableAppClusters}
          onClose={() => setInstallModalMode(null)}
          onNotify={onNotify}
          onInspectApp={(cID, appID) => onOpenDrawer({ kind: "app", id: appID, clusterID: cID })}
        />
      )}

      {canApps && (
        <ClearKeptAppModal
          target={clearKeptTarget}
          ctx={ctx}
          onClose={() => setClearKeptTarget(null)}
          onNotify={onNotify}
        />
      )}

      {canApps && (
        <AppUpdateModal
          opened={Boolean(updateModalTarget)}
          clusterID={updateModalTarget?.clusterID ?? ""}
          app={updateModalTarget?.app ?? null}
          entry={
            updateModalTarget
              ? findEntry(
                  ctx.apps?.catalogues[updateModalTarget.clusterID],
                  updateModalTarget.app.application.source,
                )
              : undefined
          }
          ctx={ctx}
          onClose={() => setUpdateModalTarget(null)}
          onNotify={onNotify}
        />
      )}

      {/* VM Modals */}
      <CreateVMModal
        key={`${account}:${createVMClusterID}:${createVMHostID}`}
        opened={createVMOpen}
        onClose={() => setCreateVMOpen(false)}
        ctx={ctx}
        defaultClusterID={createVMClusterID}
        defaultHostID={createVMHostID || undefined}
        onCreated={(vmID, cid) =>
          onOpenDrawer({ kind: "vm", id: vmID, clusterID: cid, tab: "summary" })
        }
      />

      <MigrateVMModal
        opened={migrateVMTarget !== null}
        onClose={() => setMigrateVMTarget(null)}
        vm={
          migrateVMTarget
            ? data.vms.find(
                (v) =>
                  v.id === migrateVMTarget.vm.id &&
                  v.cluster_id === migrateVMTarget.vm.cluster_id,
              ) ?? null
            : null
        }
        defaultTargetHostID={migrateVMTarget?.hostID}
        ctx={ctx}
        onSwitchCrossSite={(target) => setCrossSiteVM(target)}
      />

      <CrossSiteMoveModal
        opened={crossSiteVM !== null}
        onClose={() => setCrossSiteVM(null)}
        vm={crossSiteVM}
        ctx={ctx}
      />

      <DeleteVMModal
        opened={deleteVM !== null}
        onClose={() => setDeleteVM(null)}
        vm={deleteVM}
        ctx={ctx}
        onDeleted={() => {
          if (deleteVM && inspectedVM?.id === deleteVM.id) {
            onOpenDrawer(null);
          }
          if (deleteVM) {
            setSelectedIds((prev) => prev.filter((id) => id !== `vm:${deleteVM.id}`));
          }
        }}
      />

      <SnapshotSettleModal
        opened={settleVM !== null}
        onClose={() => setSettleVMId(null)}
        vm={settleVM}
        ctx={ctx}
      />

      {/* Wired action modals from dense list menus & bulk bar */}
      <QuickSnapshotModal
        opened={snapshotVMs !== null}
        vms={snapshotVMs ?? []}
        ctx={ctx}
        onClose={() => setSnapshotVMs(null)}
        onNotify={onNotify}
      />

      <QuickBackupModal
        opened={backupSelection !== null}
        vms={backupSelection?.vms ?? []}
        apps={backupSelection?.apps ?? []}
        leftOut={backupSelection?.leftOut}
        ctx={ctx}
        onClose={() => setBackupSelection(null)}
        onNotify={onNotify}
      />

      <AddTagModal
        opened={addTagSelection !== null}
        vms={addTagSelection?.vms ?? []}
        apps={addTagSelection?.apps ?? []}
        ctx={ctx}
        onClose={() => setAddTagSelection(null)}
        onNotify={onNotify}
      />

      <QuickAppMoveModal
        target={moveAppTarget}
        ctx={ctx}
        onClose={() => setMoveAppTarget(null)}
        onNotify={onNotify}
      />

      {evacTarget && (
        <EvacuationModal
          opened
          mode={evacTarget.mode}
          clusterID={evacTarget.clusterID}
          clusterName={evacTarget.clusterName}
          member={evacTarget.member}
          report={evacTarget.report}
          api={ctx.api}
          access={access}
          place={clusterPlace(data, evacTarget.clusterID)}
          submitReady={!unavailable && !busy}
          onDone={() => {
            setMembersRefreshTick((t) => t + 1);
            void reload().catch(() => {});
          }}
          onClose={() => setEvacTarget(null)}
        />
      )}

      <HostMaintenanceModal
        target={maintTarget}
        ctx={ctx}
        onClose={() => setMaintTarget(null)}
        onNotify={onNotify}
        onDone={() => {
          setMembersRefreshTick((t) => t + 1);
          void reload().catch(() => {});
        }}
      />

      {/* Bulk Destructive VM Force Stop ConfirmModal */}
      {bulkVMState && bulkVMState.action.action === "force-stop" && (
        <ConfirmModal
          key={JSON.stringify(bulkEligible.map((t) => t.vm.id))}
          opened
          onClose={() => {
            if (!bulkWorking) setBulkVMState(null);
          }}
          onConfirm={executeBulkVMPower}
          title={`Force stop ${bulkEligible.length} ${bulkEligible.length === 1 ? "VM" : "VMs"}?`}
          description={bulkVMState.action.confirm}
          targetName={bulkConfirmTargetName}
          targetNoun="selection"
          confirmLabel={`Force stop (${bulkEligible.length})`}
          confirmColor="red"
          busy={bulkWorking}
          disabled={bulkEligible.length === 0}
        >
          <BulkVMTargetSummary
            targets={bulkTargets}
            errors={bulkErrors}
            skippedCount={bulkSkipped.length}
          />
        </ConfirmModal>
      )}

      {/* Bulk Non-Destructive VM (+ optional App) Power Modal */}
      {bulkVMState && bulkVMState.action.action !== "force-stop" && (
        <Modal
          opened
          onClose={bulkWorking ? () => {} : () => setBulkVMState(null)}
          title={`${bulkVMState.action.label} ${bulkTargets.length + bulkVMState.apps.length} selected ${bulkTargets.length + bulkVMState.apps.length === 1 ? "workload" : "workloads"}?`}
          centered
          radius="md"
        >
          <Stack gap="md">
            {bulkVMState.action.confirm && bulkTargets.length > 0 && (
              <Text size="xs" c="dimmed">
                {bulkVMState.action.confirm}
              </Text>
            )}
            <BulkVMTargetSummary
              targets={bulkTargets}
              errors={bulkErrors}
              skippedCount={bulkSkipped.length}
            />
            {bulkVMState.apps.length > 0 && (
              <Text size="xs" c="dimmed">
                {bulkTargets.length > 0 ? "Also runs" : "Runs"} {bulkVMState.appAction} on {bulkVMState.apps.length}{" "}
                {bulkVMState.apps.length === 1 ? "application" : "applications"}:{" "}
                {bulkVMState.apps
                  .slice(0, 5)
                  .map((a) => a.app.application.settings.name)
                  .join(", ")}
                {bulkVMState.apps.length > 5 ? ` +${bulkVMState.apps.length - 5} more` : ""}.
              </Text>
            )}
            {bulkVMState.leftOut.length > 0 && <LeftOutNote names={bulkVMState.leftOut} />}
            <Group justify="flex-end" gap="sm">
              <Button
                variant="default"
                size="xs"
                disabled={bulkWorking}
                onClick={() => setBulkVMState(null)}
              >
                Cancel
              </Button>
              <Button
                color="nexBlue"
                size="xs"
                loading={bulkWorking}
                disabled={bulkEligible.length === 0 && bulkVMState.apps.length === 0}
                onClick={() => void executeBulkVMPower()}
              >
                {bulkVMState.action.label} ({bulkEligible.length + bulkVMState.apps.length})
              </Button>
            </Group>
          </Stack>
        </Modal>
      )}
    </Stack>
  );
}

function BulkVMTargetSummary({
  targets,
  errors,
  skippedCount,
}: {
  targets: BulkVMTargetItem[];
  errors: Record<string, string>;
  skippedCount: number;
}) {
  const errEntries = Object.entries(errors);
  return (
    <Stack gap="xs">
      {targets.length > 0 && (
        <Box style={{ maxHeight: 200, overflowY: "auto" }}>
          <Stack gap={4}>
            {targets.map((t) => (
              <Group key={t.vm.id} justify="space-between" gap="xs" wrap="nowrap">
                <Text size="xs" fw={500} truncate>
                  {t.vm.name}
                </Text>
                <Text
                  size="11px"
                  c={t.accepted ? "teal" : t.skip ? "dimmed" : "nexBlue"}
                  style={{ whiteSpace: "nowrap" }}
                >
                  {t.accepted ? "Queued" : t.skip ? `Skipped: ${t.skip}` : "Ready"}
                </Text>
              </Group>
            ))}
          </Stack>
        </Box>
      )}
      {skippedCount > 0 && (
        <Text size="xs" c="dimmed">
          {skippedCount} {skippedCount === 1 ? "VM is" : "VMs are"} skipped and will not be changed.
        </Text>
      )}
      {errEntries.length > 0 && (
        <InlineAlert tone="error">
          <Stack gap={2}>
            {errEntries.map(([id, msg]) => (
              <Text key={id} size="xs">
                {targets.find((t) => t.vm.id === id)?.vm.name || id}: {msg}
              </Text>
            ))}
          </Stack>
        </InlineAlert>
      )}
    </Stack>
  );
}
