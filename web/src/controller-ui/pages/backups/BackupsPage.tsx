// SPDX-License-Identifier: AGPL-3.0-only
// Backups page: a command bar, the cluster's Backup activity timeline, the workloads table Core
// pages and sorts, the selected workload's details, and compact views for policies, restore
// points, runs and repositories. Every number and rule shown comes from the cluster master.
import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useDebouncedValue } from "@mantine/hooks";
import {
  ActionIcon,
  Box,
  Button,
  Checkbox,
  Code,
  Group,
  Loader,
  Progress,
  Select,
  SimpleGrid,
  Stack,
  Text,
  TextInput,
  Title,
  Tooltip,
} from "@mantine/core";
import {
  IconBackUpNow,
  IconBackups,
  IconCheck,
  IconDelete,
  IconEdit,
  IconFolder,
  IconLocked,
  IconPause,
  IconPlus,
  IconRefresh,
  IconRestore,
  IconSearch,
  IconShow,
  IconStart,
  IconUnlocked,
} from "../../../icons";
import {
  ConfirmModal,
  EmptyOrStaleState,
  InlineAlert,
  ResizableDrawer,
  StatusBadge,
  type ControllerPageProps,
} from "../..";
import { allows, clusterPlace, pageAllowed, refusal } from "../../../access";
import { unfinished } from "../../../dock";
import { heldFor, sendHeld } from "../../../backup-held";
import {
  appRunNotes,
  backupOpID,
  backupOutcome,
  backupPhaseTimes,
  backupProgressByOperation,
  backupProgressLabel,
  backupReadElsewhereNote,
  backupRunKinds,
  backupSnapshotNotes,
  loadRecoveryPoints,
  pageURL,
  pointEditable,
  pointCondition,
  pointProblem,
  recoveryPointKey,
  refreshRunHistory,
  repositoryHealth,
  repositoryTarget,
  restoreTestView,
  rid,
  type BackupActivityItem,
  type BackupCatalogPage,
  type BackupListingStatus,
  progressPercent,
  type BackupProgress,
  type BackupPolicy,
  type BackupRecoveryPoint,
  type BackupRepository,
  type BackupRun,
  type BackupRunPage,
  type BackupWorkload,
  type BackupWorkloadFilter,
  type BackupWorkloadPage,
  type BackupWorkloadRef,
  type RecoveryPointFilter,
} from "../../../backup-types";
import type { Cluster } from "../../../types";
import { AppRecreateModal, type AppRecreateTarget } from "./AppRecreateModal";
import { backupKindLabel, relativeTime, runLabel } from "../../../labels";
import {
  nextRun as snapshotNextRun,
  ruleSummary as snapshotRuleSummary,
  snapshotPoliciesPath,
  type SnapshotPolicy,
} from "../../../snapshot-policy-model";
import {
  BackupNowModal,
  DeletePointsModal,
  OrphanCleanupModal,
  PointExplorerDrawer,
  RepositoryExplorerDrawer,
  RepositoryModal,
  repositoryHostAccess,
  SnapshotPolicyModal,
} from "./BackupModals";
import { GoogleDriveIcon, GoogleDriveWizard, useGoogleDriveConnect } from "./GoogleDriveConnect";
import { BackupPolicyModal } from "./PolicyModal";
import {
  errorMessage,
  failedTargets,
  formatBytes,
  formatDate,
  formatEta,
  formatRate,
  jobVMResults,
  policyNextRun,
  RestoreModal,
  retentionSummary,
  scheduleSummary,
  untilTime,
} from "./RestoreModal";
import { BackupActivity, workloadKey, type ActivityRange } from "./BackupActivity";
import {
  runNote,
  runResult,
  statusDot,
  WORKLOAD_PAGE,
  WorkloadDetails,
  WorkloadsTable,
  type DetailTab,
  type WorkloadDetail,
  type WorkloadSortState,
} from "./BackupWorkloads";
import { RestoreAdvisories } from "./RestoreParts";
import { freshRate } from "../../task-notifications-model";
import "./BackupsPage.css";

type BackupsView = "workloads" | "policies" | "points" | "runs" | "repositories";

const views: [BackupsView, string][] = [
  ["workloads", "Workloads"],
  ["policies", "Policies"],
  ["points", "Restore points"],
  ["runs", "Runs"],
  ["repositories", "Repositories"],
];

function normalizeView(raw: string | null): BackupsView {
  switch ((raw || "").toLowerCase()) {
    case "runs":
    case "history":
      return "runs";
    case "points":
    case "restore":
    case "backups":
    case "catalog":
      return "points";
    case "repositories":
    case "repos":
    case "orphans":
      return "repositories";
    case "policies":
    case "jobs":
    case "snapshots":
    case "protection":
      return "policies";
    default:
      return "workloads";
  }
}

const filterChips: [BackupWorkloadFilter, string, boolean][] = [
  ["all", "All", false],
  ["failed", "Failed", true],
  ["unprotected", "Not protected", true],
  ["never_tested", "No passed test", false],
  ["paused", "Paused", false],
];

const SECONDARY_PAGE = 20;

type ForgetRepositoryBody = {
  request_id: string;
  confirmation: string;
  recovery_points: number;
  protected_points: number;
};

type SlotWindow = { from: string; to: string; label: string };
type PointsFilter = { workload: string; repository: string; test: "" | "passed" | "failed" | "untested"; search: string };

function Pager({ offset, total, size, onPage }: { offset: number; total: number; size: number; onPage: (offset: number) => void }) {
  return (
    <div className="bk-pager">
      <span className="bk-muted">{total ? `${offset + 1}–${Math.min(total, offset + size)} of ${total}` : "0"}</span>
      <button type="button" disabled={offset === 0} onClick={() => onPage(Math.max(0, offset - size))}>Previous</button>
      <button type="button" disabled={offset + size >= total} onClick={() => onPage(offset + size)}>Next</button>
    </div>
  );
}

function Chips<T extends string>({ label, value, onChange, items }: {
  label: string; value: T; onChange: (value: T) => void; items: { value: T; label: string; count?: number; bad?: boolean }[];
}) {
  return (
    <div className="bk-chips" role="group" aria-label={label}>
      {items.map((item) => (
        <button key={item.value} type="button" className={item.bad ? "bad" : undefined} aria-pressed={value === item.value} onClick={() => onChange(item.value)}>
          {item.label}
          {item.count !== undefined && <b>{item.count}</b>}
        </button>
      ))}
    </div>
  );
}

export function BackupsPage(props: ControllerPageProps) {
  const { ctx: { data, access }, clusterID } = props;
  // Determine the active cluster cleanly when "All clusters" ("*" or "") is selected.
  const isAllClusters = !clusterID || clusterID === "*";
  const readableClusters = useMemo(
    () =>
      data.clusters.filter(
        (c) =>
          allows(access, "backup.configure", clusterPlace(data, c.id)) ||
          allows(access, "restore.new", clusterPlace(data, c.id)) ||
          allows(access, "inventory.read", clusterPlace(data, c.id)),
      ),
    [data, access],
  );
  const activeCluster = useMemo(() => {
    if (!isAllClusters) {
      return data.clusters.find((c) => c.id === clusterID) ?? null;
    }
    return (
      readableClusters.find((c) =>
        pageAllowed(access, "backups", clusterPlace(data, c.id)),
      ) ??
      readableClusters[0] ??
      data.clusters[0] ??
      null
    );
  }, [isAllClusters, clusterID, data, readableClusters, access]);

  return <ScopedBackupsPage key={JSON.stringify([clusterID, activeCluster?.id])}
    {...props} activeCluster={activeCluster} isAllClusters={isAllClusters} readableClusters={readableClusters} />;
}

function ScopedBackupsPage({
  ctx, onSelectCluster, searchQuery, routeParams, onNavigate, onNotify,
  activeCluster, isAllClusters,
}: ControllerPageProps & { activeCluster: Cluster | null; isAllClusters: boolean; readableClusters: Cluster[] }) {
  const { data, access, busy, unavailable, reload } = ctx;
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;
  const activeClusterID = activeCluster?.id ?? "";
  const place = useMemo(
    () => (activeClusterID ? clusterPlace(data, activeClusterID) : {}),
    [data, activeClusterID],
  );

  // Exact Go permission IDs from internal/controller/permissions.go.
  const canConfigure = allows(access, "backup.configure", place);
  const canRunBackup = allows(access, "backup.run", place);
  const canSubmitCreds = allows(access, "storage.credentials", place);
  const canDelete = allows(access, "backup.delete", place);
  const canRestoreNew = allows(access, "restore.new", place);
  const canBrowsePoints = canConfigure || canRestoreNew;
  const canRecreateApp = Boolean(activeCluster && canRestoreNew && allows(access, "app.read", place));
  const canSnapshotPolicy = allows(access, "snapshot.policy", place);
  const [appRecreate, setAppRecreate] = useState<AppRecreateTarget | null>(null);
  const openAppRecreate = (point: BackupRecoveryPoint) => {
    if (!point.source_app_id || !canRecreateApp || busy || unavailable) return;
    setInspectPoint(null);
    setAppRecreate({ appID: point.source_app_id, name: point.source_app_name || point.source_app_id, point });
  };
  const appReport = allows(access, "app.read", place) ? ctx.apps?.reports[activeClusterID] : undefined;
  const clusterApps = appReport?.applications;
  const catalogue = ctx.apps?.catalogues[activeClusterID];

  // View & URL routeParam synchronization.
  const paramTab = routeParams.get("tab");
  const paramVM = routeParams.get("vm") || "";
  const paramFlow = routeParams.get("flow") || "";
  const paramPoint = routeParams.get("point");
  const paramRepo = routeParams.get("repository");
  const [view, setView] = useState<BackupsView>(() => normalizeView(paramTab));
  useEffect(() => {
    if (paramTab) setView(normalizeView(paramTab));
    else if (paramFlow === "create-policy") setView("policies");
    else if (paramVM) setView("workloads");
  }, [paramTab, paramFlow, paramVM]);

  // Core-reported state (zero Controller-owned durable state).
  const [repos, setRepos] = useState<BackupRepository[] | null>(null);
  const [policies, setPolicies] = useState<BackupPolicy[] | null>(null);
  const [snapshotPolicies, setSnapshotPolicies] = useState<SnapshotPolicy[] | null>(null);
  const [rawRuns, setRuns] = useState<BackupRun[] | null>(null);
  const runs = useMemo(() => rawRuns?.map(backupOutcome) ?? null, [rawRuns]);
  const [liveProgress, setLiveProgress] = useState<Record<string, BackupProgress>>({});
  const [answeredBy, setAnsweredBy] = useState<string>();
  const [loading, setLoading] = useState(false);
  // The first read after a write may still see the old policy while Core queues the change.
  const completed = useMemo(() => {
    const hosts = new Set(data.hosts.filter(h => h.cluster_id === activeClusterID).map(h => h.id));
    return data.operations.filter(op => hosts.has(op.host_id) && !unfinished.has(op.status) &&
      (op.kind.startsWith("backup-") || op.kind.startsWith("snapshot-policy-") || backupRunKinds[op.kind]))
      .map(op => op.id + ":" + op.status).sort().join(",");
  }, [activeClusterID, data.hosts, data.operations]);
  const [revision, setRevision] = useState(0);
  const refreshKey = `${view}:${revision}:${completed}`;
  const [errors, setErrors] = useState<{ repos?: string; policies?: string; snapshots?: string; runs?: string }>({});

  // Workloads table: Core filters, sorts and pages.
  const [search, setSearch] = useState(paramVM ? "" : searchQuery);
  const [filter, setFilter] = useState<BackupWorkloadFilter>("all");
  const [kind, setKind] = useState<"all" | "vm" | "app">("all");
  const [sort, setSort] = useState<WorkloadSortState>({ sort: "attention", order: "asc" });
  const [offset, setOffset] = useState(0);
  const [slot, setSlot] = useState<SlotWindow | null>(null);
  const [focus, setFocus] = useState(paramVM ? `vm:${paramVM}` : "");
  // A later ?vm= (back or forward) selects that VM too.
  useEffect(() => {
    if (paramVM) setFocus(`vm:${paramVM}`);
  }, [paramVM]);
  const [workloads, setWorkloads] = useState<BackupWorkloadPage | null>(null);
  const [workloadsLoading, setWorkloadsLoading] = useState(false);
  const [workloadsError, setWorkloadsError] = useState("");
  const [workloadsAt, setWorkloadsAt] = useState(0);
  const [range, setRange] = useState<ActivityRange>(24);
  const [hoverKey, setHoverKey] = useState<string | null>(null);
  const [selected, setSelected] = useState<(BackupWorkloadRef & { state?: string; policyID?: string; points?: number }) | null>(null);
  const [detailTab, setDetailTab] = useState<DetailTab>("points");
  const [detail, setDetail] = useState<WorkloadDetail>({ points: null, pointsTotal: 0, runs: null, runsTotal: 0 });

  // Secondary views.
  const [policyFilter, setPolicyFilter] = useState<"all" | "attention" | "paused">("all");
  const [runFilter, setRunFilter] = useState<"all" | "active" | "succeeded" | "failed">("all");
  const [runWorkload, setRunWorkload] = useState<BackupWorkloadRef | null>(null);
  const [runOffset, setRunOffset] = useState(0);
  const [pointsFilter, setPointsFilter] = useState<PointsFilter>({ workload: "", repository: "", test: "", search: "" });
  // Typing asks Core once the operator pauses, not on every keystroke.
  const [query] = useDebouncedValue(search.trim(), 300);
  const [pointsSearch] = useDebouncedValue(pointsFilter.search.trim(), 300);
  // A new search starts from the first page, set while rendering so no request uses the old page.
  const [pagedQuery, setPagedQuery] = useState(query);
  if (pagedQuery !== query) {
    setPagedQuery(query);
    setOffset(0);
  }
  const [pointsPage, setPointsPage] = useState<BackupCatalogPage | null>(null);
  const [pointsCursors, setPointsCursors] = useState<string[]>([]);
  const [pointsError, setPointsError] = useState("");
  // The workloads the catalog named, so a deleted VM or removed app with points can be picked.
  const [pointSources, setPointSources] = useState<Record<string, string>>({});
  const [selectedPointKeys, setSelectedPointKeys] = useState<string[]>([]);
  const [repoTotals, setRepoTotals] = useState<Record<string, number>>({});
  const [listings, setListings] = useState<BackupListingStatus[]>([]);

  // Modals & Drawers state.
  const [policyModalOpen, setPolicyModalOpen] = useState(false);
  const [editingPolicy, setEditingPolicy] = useState<BackupPolicy | null>(null);
  const [policyRepository, setPolicyRepository] = useState("");
  const [deletingPolicy, setDeletingPolicy] = useState<BackupPolicy | null>(null);
  const [deletePolicyError, setDeletePolicyError] = useState("");
  const [deletingSnapshotPolicy, setDeletingSnapshotPolicy] = useState<SnapshotPolicy | null>(null);
  const [deleteSnapError, setDeleteSnapError] = useState("");
  const [snapshotModalOpen, setSnapshotModalOpen] = useState(false);
  const [editingSnapshot, setEditingSnapshot] = useState<SnapshotPolicy | null>(null);
  const [repoModalOpen, setRepoModalOpen] = useState(false);
  const [replacingRepo, setReplacingRepo] = useState<BackupRepository | null>(null);
  const [forgettingRepo, setForgettingRepo] = useState<{
    repo: BackupRepository;
    body: ForgetRepositoryBody;
  } | null>(null);
  const [forgetError, setForgetError] = useState("");
  const [backupNowOpen, setBackupNowOpen] = useState(false);
  const [restoreTarget, setRestoreTarget] = useState<{
    point: BackupRecoveryPoint;
    verifyPreset: boolean;
  } | null>(null);
  const [openedPoint, setInspectPoint] = useState<BackupRecoveryPoint | null>(null);
  const visiblePoints = view === "points" ? pointsPage?.items : detail.points;
  const inspectPoint = openedPoint && (visiblePoints?.find(point =>
    point.repository_id === openedPoint.repository_id && point.id === openedPoint.id) ?? openedPoint);
  const [exploreRepo, setExploreRepo] = useState<BackupRepository | null>(null);
  const [orphanRepo, setOrphanRepo] = useState<BackupRepository | null>(null);
  const [deletePointsTarget, setDeletePointsTarget] = useState<BackupRecoveryPoint[] | null>(null);
  const [openedRun, setInspectRun] = useState<BackupRun | null>(null);
  const inspectRun = openedRun && (runs?.find(run => run.operation_id === openedRun.operation_id)
    ?? detail.runs?.find(run => run.operation_id === openedRun.operation_id) ?? openedRun);
  const [actionBusy, setActionBusy] = useState("");

  // Honor flow=create-policy / flow=backup-now on mount.
  useEffect(() => {
    if (paramFlow === "create-policy" && canConfigure) {
      setEditingPolicy(null);
      setPolicyModalOpen(true);
    } else if (paramFlow === "backup-now" && canRunBackup) {
      setBackupNowOpen(true);
    }
  }, [paramFlow, canConfigure, canRunBackup]);

  const runsRef = useRef<BackupRun[] | null>(null);
  runsRef.current = rawRuns;
  const abortRef = useRef<AbortController | null>(null);
  const forgetRead = useRef<AbortController | null>(null);
  const mounted = useRef(false);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      forgetRead.current?.abort();
    };
  }, []);

  const get = useCallback(<T,>(path: string, signal?: AbortSignal) =>
    apiRef.current<T>(path, "GET", undefined, undefined, undefined, signal), []);

  const readCluster = useCallback(async (fullReset: boolean) => {
    if (!mounted.current) return;
    if (!activeClusterID) {
      setRepos([]);
      setPolicies([]);
      setSnapshotPolicies([]);
      setRuns([]);
      setLiveProgress({});
      return;
    }
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    if (fullReset) {
      setLoading(true);
      setAnsweredBy(undefined);
    }
    const enc = encodeURIComponent(activeClusterID);
    const current = () => !controller.signal.aborted;
    const read = <T,>(path: string, set: (v: T[] | null) => void, key: keyof typeof errors) =>
      get<T[] | null>(path, controller.signal).then(
        (val) => {
          if (!current()) return;
          set(val ?? []);
          setErrors((e) => ({ ...e, [key]: undefined }));
        },
        (err) => {
          if (!current()) return;
          set(null);
          setErrors((e) => ({ ...e, [key]: errorMessage(err) }));
        },
      );

    await Promise.all([
      read<BackupRepository>(`clusters/${enc}/backup-repositories`, setRepos, "repos"),
      read<BackupPolicy>(`clusters/${enc}/backup-policies`, setPolicies, "policies"),
      read<SnapshotPolicy>(snapshotPoliciesPath(activeClusterID), setSnapshotPolicies, "snapshots"),
      (async () => {
        const base = `clusters/${enc}/backup-runs`;
        try {
          const first = await get<BackupRunPage>(base, controller.signal);
          if (!current()) return;
          setLiveProgress(backupProgressByOperation([first]));
          setAnsweredBy(first.answered_by);
          const all = await refreshRunHistory(
            fullReset ? null : runsRef.current,
            first,
            (cursor, generation) => get<BackupRunPage>(pageURL(base, cursor, generation), controller.signal),
          );
          if (!current()) return;
          setRuns(all);
          setErrors((e) => ({ ...e, runs: undefined }));
        } catch (err) {
          if (!current()) return;
          setRuns(null);
          setLiveProgress({});
          setAnsweredBy(undefined);
          setErrors((e) => ({ ...e, runs: errorMessage(err) }));
        }
      })(),
    ]);
    if (current()) setLoading(false);
  }, [activeClusterID, get]);

  useEffect(() => {
    void readCluster(!abortRef.current);
    return () => abortRef.current?.abort();
  }, [readCluster, completed, view]);

  const loadAll = useCallback((fullReset = false) => {
    setRevision(k => k + 1);
    return readCluster(fullReset);
  }, [readCluster]);

  useEffect(() => {
    const refresh = () => {
      if (document.visibilityState === "visible") void loadAll();
    };
    const timer = window.setInterval(refresh, 15000);
    window.addEventListener?.("visibilitychange", refresh);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener?.("visibilitychange", refresh);
    };
  }, [loadAll]);

  // Fast 3 s polling of live transfer progress while any Core run is pending.
  const hasPendingRuns = Boolean(runs?.some((r) => r.status === "pending"));
  useEffect(() => {
    if (unavailable) {
      setLiveProgress({});
      return;
    }
    if (!activeClusterID || !hasPendingRuns) return;
    const controller = new AbortController();
    const poll = () => {
      if (document.visibilityState !== "visible") return;
      void get<BackupRunPage>(`clusters/${encodeURIComponent(activeClusterID)}/backup-runs`, controller.signal)
        .then((page) => {
          if (!controller.signal.aborted) setLiveProgress(backupProgressByOperation([page]));
        })
        .catch(() => {
          if (!controller.signal.aborted) setLiveProgress({});
        });
    };
    poll();
    const timer = window.setInterval(poll, 3000);
    return () => {
      controller.abort();
      window.clearInterval(timer);
    };
  }, [activeClusterID, hasPendingRuns, unavailable, get]);

  // The workloads page. A focused workload (a timeline click or a link) makes Core answer the
  // page that holds it; when the filters hide it they are cleared and it is asked for again.
  useEffect(() => {
    if (!activeClusterID) return;
    const controller = new AbortController();
    const params = new URLSearchParams({ sort: sort.sort, order: sort.order, offset: String(offset), limit: String(WORKLOAD_PAGE) });
    if (query) params.set("q", query);
    if (filter !== "all") params.set("filter", filter);
    if (kind !== "all") params.set("kind", kind);
    if (slot) {
      params.set("active_from", slot.from);
      params.set("active_to", slot.to);
    }
    if (focus) params.set("focus", focus);
    setWorkloadsLoading(true);
    get<BackupWorkloadPage>(`clusters/${encodeURIComponent(activeClusterID)}/backup-workloads?${params}`, controller.signal).then(
      (page) => {
        if (controller.signal.aborted) return;
        const found = focus ? page.items.find((w) => workloadKey(w) === focus) : undefined;
        if (focus && !found && (query || filter !== "all" || kind !== "all" || slot)) {
          setSearch("");
          setFilter("all");
          setKind("all");
          setSlot(null);
          return;
        }
        setFocus("");
        setWorkloads(page);
        setWorkloadsAt(Date.now());
        setWorkloadsError("");
        setWorkloadsLoading(false);
        if (page.offset !== offset) setOffset(page.offset);
        if (found) setSelected({ ...found, policyID: found.policy?.id, points: found.points });
      },
      (err) => {
        if (controller.signal.aborted) return;
        setWorkloadsError(errorMessage(err));
        setWorkloadsLoading(false);
      },
    );
    return () => controller.abort();
    // offset is read, not watched, when Core moves it to the focused page.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeClusterID, get, sort, query, filter, kind, slot, focus, offset, refreshKey]);

  // Keep the selected row's summary current; when it is not in the answer (none yet, filtered
  // out or deleted) select the first row, or nothing.
  useEffect(() => {
    if (!workloads) return;
    const row = (selected && workloads.items.find((w) => workloadKey(w) === workloadKey(selected))) || workloads.items[0];
    setSelected(row ? { ...row, policyID: row.policy?.id, points: row.points } : null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [workloads]);

  // The selected workload's newest restore points and runs.
  const selectedKey = selected ? workloadKey(selected) : "";
  useEffect(() => {
    if (!selected || !activeClusterID) return;
    const controller = new AbortController();
    const enc = encodeURIComponent(activeClusterID);
    const idParam = `${selected.kind === "app" ? "app_id" : "vm_id"}=${encodeURIComponent(selected.id)}`;
    setDetail((d) => (d.key === selectedKey ? d : { key: selectedKey, points: null, pointsTotal: 0, runs: null, runsTotal: 0 }));
    if (canBrowsePoints) {
      get<BackupCatalogPage>(`clusters/${enc}/backup-catalog?${idParam}`, controller.signal).then(
        (page) => !controller.signal.aborted && setDetail((d) => ({ ...d, points: page.items, pointsTotal: page.total, pointsError: undefined })),
        (err) => !controller.signal.aborted && setDetail((d) => ({ ...d, pointsError: errorMessage(err) })),
      );
    }
    get<BackupRunPage>(`clusters/${enc}/backup-runs?${idParam}&limit=5`, controller.signal).then(
      (page) => !controller.signal.aborted && setDetail((d) => ({ ...d, runs: page.items.map(backupOutcome), runsTotal: page.total, runsError: undefined })),
      (err) => !controller.signal.aborted && setDetail((d) => ({ ...d, runsError: errorMessage(err) })),
    );
    return () => controller.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedKey, activeClusterID, canBrowsePoints, get, refreshKey]);

  // The cluster-wide restore points view, one Core page at a time.
  const pointsCursor = pointsCursors[pointsCursors.length - 1] ?? "";
  useEffect(() => {
    if (view !== "points" || !canBrowsePoints || !activeClusterID) return;
    const controller = new AbortController();
    const filterQuery: RecoveryPointFilter = {};
    const [wkind, wid] = pointsFilter.workload.split(":");
    if (wid) filterQuery[wkind === "app" ? "app_id" : "vm_id"] = wid;
    if (pointsFilter.repository) filterQuery.repository_id = pointsFilter.repository;
    if (canConfigure && pointsFilter.test) filterQuery.restore_test = pointsFilter.test;
    if (pointsSearch) filterQuery.search = pointsSearch;
    const qs = new URLSearchParams(filterQuery).toString();
    const base = `clusters/${encodeURIComponent(activeClusterID)}/backup-catalog${qs ? `?${qs}` : ""}`;
    const generation = pointsPage?.generation ?? "";
    const path = pointsCursor && generation ? pageURL(base, pointsCursor, generation) : base;
    get<BackupCatalogPage>(path, controller.signal).then(
      (page) => {
        if (controller.signal.aborted) return;
        setPointsPage(page);
        setPointsError("");
        setPointSources((cur) => {
          const next = { ...cur };
          for (const p of page.items) {
            if (p.source_kind === "app" && p.source_app_id) next[`app:${p.source_app_id}`] = `${p.source_app_name || p.source_app_id} (app)`;
            else if (p.source_vm_id) next[`vm:${p.source_vm_id}`] = p.source_vm_name || `VM ${p.source_vm_id.slice(0, 8)}`;
          }
          return next;
        });
      },
      (err) => {
        if (controller.signal.aborted) return;
        // A changed catalog restarts from its first page.
        if (pointsCursor) setPointsCursors([]);
        setPointsError(errorMessage(err));
      },
    );
    return () => controller.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view, canBrowsePoints, canConfigure, activeClusterID, pointsFilter.workload, pointsFilter.repository, pointsFilter.test, pointsSearch, pointsCursor, refreshKey, get]);
  const changePointsFilter = (next: Partial<PointsFilter>) => {
    setPointsFilter((f) => ({ ...f, ...next }));
    setPointsCursors([]);
    setSelectedPointKeys([]);
  };

  // Each repository's own count of restore points, and when it was last listed.
  const repoIDs = (repos ?? []).map((r) => r.id).join();
  useEffect(() => {
    if (view !== "repositories" || !canConfigure || !activeClusterID || !repoIDs) return;
    const controller = new AbortController();
    for (const id of repoIDs.split(",")) {
      get<BackupCatalogPage>(`clusters/${encodeURIComponent(activeClusterID)}/backup-catalog?repository_id=${encodeURIComponent(id)}`, controller.signal).then(
        (page) => {
          if (controller.signal.aborted) return;
          setRepoTotals((t) => ({ ...t, [id]: page.total }));
          setListings(page.listings ?? []);
        },
        () => {},
      );
    }
    return () => controller.abort();
  }, [view, canConfigure, activeClusterID, repoIDs, get, refreshKey]);

  // A link to one point (from a VM's backups) opens it in the Backup Explorer.
  const openPoint = useCallback(async (repositoryID: string, pointID: string, vmID?: string) => {
    if (!activeClusterID) return;
    try {
      const found = (await loadRecoveryPoints(apiRef.current, activeClusterID, { repository_id: repositoryID, search: pointID, ...(vmID ? { vm_id: vmID } : {}) }))
        .find((p) => p.id === pointID && p.repository_id === repositoryID);
      if (found) setInspectPoint(found);
      else onNotify("That restore point is no longer in the catalog.", { tone: "error" });
    } catch (e) {
      onNotify(errorMessage(e), { tone: "error" });
    }
  }, [activeClusterID, onNotify]);
  const lastPointLink = useRef("");
  useEffect(() => {
    if (!paramPoint || !paramRepo || !canBrowsePoints) return;
    const key = JSON.stringify([paramVM, paramRepo, paramPoint]);
    if (lastPointLink.current === key) return;
    lastPointLink.current = key;
    void openPoint(paramRepo, paramPoint, paramVM || undefined);
  }, [paramVM, paramRepo, paramPoint, canBrowsePoints, openPoint]);

  const clusterHosts = useMemo(
    () => data.hosts.filter((h) => h.cluster_id === activeClusterID && !h.revoked),
    [data.hosts, activeClusterID],
  );
  const masterHost = useMemo(
    () => data.hosts.find((h) => h.id === activeCluster?.master_host_id),
    [data.hosts, activeCluster?.master_host_id],
  );
  const masterOffline = Boolean(
    activeCluster && (!masterHost || masterHost.revoked || masterHost.connection !== "fresh"),
  );
  const readElsewhereNote = backupReadElsewhereNote(answeredBy, activeCluster?.master_host_id);

  const repoName = useCallback(
    (id: string) => repos?.find((r) => r.id === id)?.name || id,
    [repos],
  );
  const targetName = useCallback(
    (vmID?: string, appID?: string) => {
      if (appID) {
        const app = clusterApps?.find((a) => a.application.id === appID);
        return app?.application.settings.name || `App ${appID.slice(0, 8)}`;
      }
      if (vmID) {
        return data.vms.find((v) => v.id === vmID)?.name || `VM ${vmID.slice(0, 8)}`;
      }
      return "Cluster job";
    },
    [data.vms, clusterApps],
  );

  const failingPoliciesCount = useMemo(
    () => (policies ?? []).filter((p) => failedTargets(p, runs).length > 0).length,
    [policies, runs],
  );
  const pendingRuns = useMemo(() => (runs ?? []).filter((r) => r.status === "pending"), [runs]);

  const filteredPolicies = useMemo(() => {
    return (policies ?? []).filter((p) => {
      if (policyFilter === "attention" && failedTargets(p, runs).length === 0) return false;
      if (policyFilter === "paused" && !p.paused) return false;
      return true;
    });
  }, [policies, policyFilter, runs]);

  const filteredRuns = useMemo(() => {
    const sorted = [...(runs ?? [])].sort((a, b) => (b.updated_at || "").localeCompare(a.updated_at || ""));
    return sorted.filter((r) => {
      if (runFilter === "active" && r.status !== "pending") return false;
      if (runFilter === "succeeded" && r.status !== "succeeded") return false;
      if (runFilter === "failed" && r.status !== "failed" && r.status !== "needs_attention" && r.status !== "missed") return false;
      if (runWorkload && (runWorkload.kind === "app" ? r.app_id !== runWorkload.id : r.vm_id !== runWorkload.id && r.new_vm_id !== runWorkload.id)) return false;
      return true;
    });
  }, [runs, runFilter, runWorkload]);

  const workloadOptions = useMemo(() => {
    const labels: Record<string, string> = { ...pointSources };
    for (const v of data.vms) if (v.cluster_id === activeClusterID) labels[`vm:${v.id}`] = v.name;
    for (const a of clusterApps ?? []) labels[`app:${a.application.id}`] = `${a.application.settings.name} (app)`;
    return Object.entries(labels).map(([value, label]) => ({ value, label }));
  }, [pointSources, data.vms, activeClusterID, clusterApps]);

  const selectedPolicy = selected?.policyID ? policies?.find((p) => p.id === selected.policyID) ?? null : null;
  const newestRestorable = detail.key === selectedKey ? detail.points?.find((p) => !pointProblem(p)) : undefined;

  const selectWorkload = (w: BackupWorkload) => setSelected({ ...w, policyID: w.policy?.id, points: w.points });
  const selectFromActivity = (workload: BackupWorkloadRef, item: BackupActivityItem) => {
    changeView("workloads");
    setDetailTab(item.event === "failed" ? "runs" : item.event === "scheduled" ? "policy" : "points");
    const key = workloadKey(workload);
    if (workloads?.items.some((w) => workloadKey(w) === key)) {
      const row = workloads.items.find((w) => workloadKey(w) === key)!;
      selectWorkload(row);
    } else {
      setSelected(workload);
      setFocus(key);
    }
  };
  const resetPage = () => setOffset(0);

  // Changes sent to Core

  const handleRunPolicyNow = async (policy: BackupPolicy) => {
    if (!activeClusterID || !canConfigure) return;
    const held = heldFor(activeClusterID);
    const key = `run-${policy.id}-`;
    setActionBusy(key);
    try {
      const outcome = await sendHeld(
        held,
        key,
        "brun",
        (request_id) => ({ request_id }),
        (body) =>
          apiRef.current<{ operation?: { id?: string } }>(
            `clusters/${encodeURIComponent(activeClusterID)}/backup-policies/${encodeURIComponent(policy.id)}/run-now`,
            "POST",
            body,
          ),
      );
      if ("error" in outcome) {
        onNotify(errorMessage(outcome.error), { tone: "error" });
        return;
      }
      onNotify(`${policy.name}: run requested`, {
        tone: "info",
        operationID: backupOpID(outcome.reply) || undefined,
      });
      await loadAll(false);
    } finally {
      setActionBusy("");
    }
  };

  const handleTogglePolicyPause = async (policy: BackupPolicy) => {
    if (!activeClusterID || !canConfigure) return;
    const held = heldFor(activeClusterID);
    const key = `pause-${policy.id}`;
    setActionBusy(key);
    try {
      const outcome = await sendHeld(
        held,
        key,
        "bpause",
        (request_id) => ({ request_id, paused: !policy.paused }),
        (body) =>
          apiRef.current<{ operation?: { id?: string } }>(
            `clusters/${encodeURIComponent(activeClusterID)}/backup-policies/${encodeURIComponent(policy.id)}/pause`,
            "POST",
            body,
          ),
      );
      if ("error" in outcome) {
        onNotify(errorMessage(outcome.error), { tone: "error" });
        return;
      }
      onNotify(`${policy.name}: ${policy.paused ? "resume" : "pause"} requested`, {
        tone: "success",
        operationID: backupOpID(outcome.reply) || undefined,
      });
      await loadAll(false);
    } finally {
      setActionBusy("");
    }
  };

  const handleDeletePolicy = async () => {
    if (!activeClusterID || !deletingPolicy || !canDelete || busy || unavailable) return;
    setDeletePolicyError("");
    try {
      const reply = await apiRef.current<{ operation?: { id?: string } }>(
        `clusters/${encodeURIComponent(activeClusterID)}/backup-policies/${encodeURIComponent(deletingPolicy.id)}/delete`,
        "POST",
        { request_id: rid("bpdel"), confirmation: deletingPolicy.name },
      );
      onNotify(`${deletingPolicy.name}: backup policy delete requested`, {
        tone: "success",
        operationID: backupOpID(reply) || undefined,
      });
      setDeletingPolicy(null);
      await loadAll(false);
    } catch (e) {
      setDeletePolicyError(errorMessage(e));
    }
  };

  const handleToggleSnapshotPause = async (policy: SnapshotPolicy) => {
    if (!activeClusterID || !canSnapshotPolicy) return;
    const held = heldFor(activeClusterID);
    const key = `snapshot-policy-pause-${policy.id}`;
    setActionBusy(key);
    try {
      const outcome = await sendHeld(
        held,
        key,
        "spause",
        (request_id) => ({ request_id, paused: !policy.paused }),
        (body) =>
          apiRef.current<{ operation?: { id?: string } }>(
            snapshotPoliciesPath(activeClusterID, policy.id, "pause"),
            "POST",
            body,
          ),
      );
      if ("error" in outcome) {
        onNotify(errorMessage(outcome.error), { tone: "error" });
        return;
      }
      onNotify(`${policy.name}: snapshot policy ${policy.paused ? "resume" : "pause"} requested`, {
        tone: "success",
        operationID: backupOpID(outcome.reply) || undefined,
      });
      await loadAll(false);
    } finally {
      setActionBusy("");
    }
  };

  const handleDeleteSnapshotPolicy = async () => {
    if (!activeClusterID || !deletingSnapshotPolicy || !canSnapshotPolicy || busy || unavailable) return;
    setDeleteSnapError("");
    try {
      const reply = await apiRef.current<{ operation?: { id?: string } }>(
        snapshotPoliciesPath(activeClusterID, deletingSnapshotPolicy.id, "delete"),
        "POST",
        { request_id: rid("spdel"), confirmation: deletingSnapshotPolicy.name },
      );
      onNotify(`${deletingSnapshotPolicy.name}: snapshot policy delete requested`, {
        tone: "success",
        operationID: backupOpID(reply) || undefined,
      });
      setDeletingSnapshotPolicy(null);
      await loadAll(false);
    } catch (e) {
      setDeleteSnapError(errorMessage(e));
    }
  };

  const handleToggleProtectPoint = async (point: BackupRecoveryPoint) => {
    if (!activeClusterID) return;
    const held = heldFor(activeClusterID);
    const key = `protect-${recoveryPointKey(point)}`;
    setActionBusy(key);
    try {
      const outcome = await sendHeld(
        held,
        key,
        "bpro",
        (request_id) => ({
          request_id,
          repository_id: point.repository_id,
          recovery_point_id: point.id,
          protected: !point.protected,
        }),
        (body) =>
          apiRef.current<{ operation?: { id?: string } }>(
            `clusters/${encodeURIComponent(activeClusterID)}/backup-protect`,
            "POST",
            body,
          ),
      );
      if ("error" in outcome) {
        onNotify(errorMessage(outcome.error), { tone: "error" });
        return;
      }
      onNotify(
        `${point.source_vm_name || point.id}: ${outcome.body.protected ? "protect" : "unprotect"} requested`,
        { tone: "success", operationID: backupOpID(outcome.reply) || undefined },
      );
      await loadAll(false);
    } finally {
      setActionBusy("");
    }
  };

  const handleTestRepo = async (repo: BackupRepository) => {
    if (!activeClusterID || !canConfigure) return;
    const key = `test-${repo.id}`;
    setActionBusy(key);
    try {
      const reply = await apiRef.current<{ operation?: { id?: string } }>(
        `clusters/${encodeURIComponent(activeClusterID)}/backup-repositories/${encodeURIComponent(repo.id)}/test`,
        "POST",
        { request_id: rid("btest") },
      );
      onNotify(`${repo.name}: repository access test requested`, {
        tone: "info",
        operationID: backupOpID(reply) || undefined,
      });
      await loadAll(false);
    } catch (e) {
      onNotify(errorMessage(e), { tone: "error" });
    } finally {
      setActionBusy("");
    }
  };

  const handleRefreshRepo = async (repo: BackupRepository) => {
    if (!activeClusterID || !canConfigure) return;
    const key = `refresh-${repo.id}`;
    setActionBusy(key);
    try {
      const reply = await apiRef.current<{ operation?: { id?: string } }>(
        `clusters/${encodeURIComponent(activeClusterID)}/backup-repositories/${encodeURIComponent(repo.id)}/refresh`,
        "POST",
        { request_id: rid("brefresh") },
      );
      onNotify(`${repo.name}: listing backups again`, {
        tone: "info",
        operationID: backupOpID(reply) || undefined,
      });
      await loadAll(false);
    } catch (e) {
      onNotify(errorMessage(e), { tone: "error" });
    } finally {
      setActionBusy("");
    }
  };

  const openForgetRepo = async (repo: BackupRepository) => {
    if (repo.cluster_id !== activeClusterID || !canDelete || busy || unavailable) return;
    setForgetError("");
    const held = heldFor(repo.cluster_id);
    const key = `forget-${repo.id}`;
    const pending = held.bodies[key] as ForgetRepositoryBody | undefined;
    if (pending) {
      setForgettingRepo({ repo, body: pending });
      return;
    }
    forgetRead.current?.abort();
    const controller = new AbortController();
    forgetRead.current = controller;
    setActionBusy(key);
    try {
      const repoPoints = await loadRecoveryPoints(apiRef.current, repo.cluster_id, {
        repository_id: repo.id,
      }, controller.signal);
      if (controller.signal.aborted) return;
      setForgettingRepo({ repo, body: {
        request_id: rid("bforget"),
        confirmation: repo.name,
        recovery_points: repoPoints.length,
        protected_points: repoPoints.filter((p) => p.protected).length,
      } });
    } catch (e) {
      if (!controller.signal.aborted) {
        onNotify(`Could not count repository backups before forgetting: ${errorMessage(e)}`, { tone: "error" });
      }
    } finally {
      if (!controller.signal.aborted) setActionBusy("");
    }
  };

  const handleForgetRepo = async () => {
    if (!forgettingRepo || !canDelete || busy || unavailable) return;
    const { repo, body } = forgettingRepo;
    setForgetError("");
    const outcome = await sendHeld(
      heldFor(repo.cluster_id), `forget-${repo.id}`, "bforget", () => body,
      (request) => apiRef.current<{ operation?: { id?: string } }>(
        `clusters/${encodeURIComponent(repo.cluster_id)}/backup-repositories/${encodeURIComponent(repo.id)}/forget`,
        "POST", request,
      ),
    );
    if ("error" in outcome) {
      setForgetError(errorMessage(outcome.error));
      if (outcome.definitive) setForgettingRepo((current) => current && ({
        ...current, body: { ...body, request_id: rid("bforget") },
      }));
      return;
    }
    onNotify(`${body.confirmation}: forget repository requested`, {
      tone: "success",
      operationID: backupOpID(outcome.reply) || undefined,
    });
    setForgettingRepo(null);
    await loadAll(false);
  };


  const changeView = (next: BackupsView) => {
    setView(next);
    onNavigate("backups", {
      ...(activeClusterID && !isAllClusters ? { cluster: activeClusterID } : {}),
      tab: next,
    });
  };

  // Here rather than in the wizard, so a sign-in goes on while the wizard is closed.
  const drive = useGoogleDriveConnect({
    api: ctx.api, cluster: activeCluster, account: ctx.session.username, repos: repos ?? [], operations: data.operations,
    allowed: canConfigure && canSubmitCreds, onNotify, onConnected: () => loadAll(false),
  });

  // Empty state when no clusters exist yet.
  if (!activeCluster) {
    return (
      <Stack gap="md">
        <Title order={3} fz={20} fw={700}>
          Backups
        </Title>
        <EmptyOrStaleState
          variant="empty"
          title="No clusters enrolled yet"
          description="Enroll a Nex Core host first. Each cluster master keeps its own backup repositories, policies, runs and restore points."
          actionLabel="Open Hosts & cluster"
          onAction={() => onNavigate("hosts")}
        />
      </Stack>
    );
  }

  const pointItems = pointsPage?.items ?? [];
  const selectablePoints = pointItems.filter(pointEditable);
  const selectedPointsList = selectablePoints.filter((p) => selectedPointKeys.includes(recoveryPointKey(p)));
  const pointsOffset = pointsCursors.length ? Number(pointsCursors[pointsCursors.length - 1]) : 0;
  const disabled = busy || unavailable;
  const counts = workloads?.counts;
  const sel = selected;
  const selApp = sel?.kind === "app";
  const restoreDisabledReason = !sel
    ? "Select a workload"
    : !(selApp ? canRecreateApp : canRestoreNew)
      ? refusal("restore backups")
      : sel.points === 0
        ? "This workload has no restore points"
        : newestRestorable
          ? ""
          : detail.key !== selectedKey || detail.points === null
            ? detail.pointsError || "Loading restore points…"
            : "The newest restore points can't be restored. Choose another under Restore points.";

  // A disabled action says why; the wrapper keeps the reason reachable while the button is disabled.
  const cmdButton = (icon: ReactNode, label: string, onClick: () => void, why: string) => (
    <Tooltip label={why} disabled={!why}>
      <span className="bk-cmd-item">
        <Button variant="subtle" color="gray" size="sm" leftSection={icon} disabled={Boolean(why)} onClick={onClick}>{label}</Button>
      </span>
    </Tooltip>
  );

  let viewBody: ReactNode;
  if (view === "workloads") {
    viewBody = (
      <>
        <div className="bk-bar">
          <TextInput size="xs" w={240} leftSection={<IconSearch size={14} />} placeholder="Search name, policy or OS" aria-label="Search workloads" maxLength={200}
            value={search} onChange={(e) => setSearch(e.currentTarget.value)} />
          <Chips label="Filter workloads" value={filter} onChange={(v) => { setFilter(v); resetPage(); }}
            items={filterChips.filter(([key]) => key === "all" || filter === key || (counts?.[key] ?? 0) > 0)
              .map(([value, label, bad]) => ({ value, label, count: counts?.[value], bad }))} />
          {slot && (
            <span className="bk-slotchip">
              {workloads?.total ?? 0} from {slot.label}
              <button type="button" aria-label="Clear time filter" onClick={() => { setSlot(null); resetPage(); }}>✕</button>
            </span>
          )}
          <span className="bk-sp" />
          <div className="bk-seg" role="group" aria-label="Workload type">
            {([["all", "All"], ["vm", "VMs"], ["app", "Apps"]] as const).map(([value, label]) => (
              <button key={value} type="button" aria-pressed={kind === value} onClick={() => { setKind(value); resetPage(); }}>{label}</button>
            ))}
          </div>
        </div>
        {workloadsError && (
          <EmptyOrStaleState variant={workloads ? "stale" : "error"} compact
            title={workloads ? `Showing the answer from ${relativeTime(new Date(workloadsAt).toISOString())}` : "Workloads unavailable"}
            description={workloadsError} actionLabel="Retry now" onAction={() => void loadAll(true)} />
        )}
        <WorkloadsTable page={workloads} loading={workloadsLoading} sort={sort} onSort={(s) => { setSort(s); resetPage(); }}
          offset={workloads?.offset ?? offset} onPage={setOffset} selectedKey={selectedKey} onSelect={selectWorkload} onHover={setHoverKey}
          canSeePoints={canConfigure} clusterID={activeClusterID} apps={clusterApps} catalogue={catalogue} />
        {sel && (
          <Box mt="md">
            <WorkloadDetails workload={sel} state={sel.state} tab={detailTab} onTab={setDetailTab}
              detail={detail.key === selectedKey ? detail : { points: null, pointsTotal: 0, runs: null, runsTotal: 0 }}
              policy={selectedPolicy} canConfigure={canConfigure} canRestoreNew={canRestoreNew} canRecreateApp={canRecreateApp} canDelete={canDelete}
              disabled={disabled} actionBusy={actionBusy}
              onShowAllPoints={() => { changePointsFilter({ workload: workloadKey(sel), repository: "", test: "", search: "" }); changeView("points"); }}
              onShowAllRuns={() => { setRunWorkload(sel); setRunFilter("all"); setRunOffset(0); changeView("runs"); }}
              onRestore={(point) => setRestoreTarget({ point, verifyPreset: false })} onRecreate={openAppRecreate} onInspect={setInspectPoint}
              onToggleProtect={(point) => void handleToggleProtectPoint(point)} onInspectRun={setInspectRun}
              onEditPolicy={(policy) => { setEditingPolicy(policy); setPolicyModalOpen(true); }}
              clusterID={activeClusterID} apps={clusterApps} catalogue={catalogue} />
          </Box>
        )}
      </>
    );
  } else if (view === "policies") {
    viewBody = (
      <Stack gap="lg">
        <section className="bk-sec">
          <div className="bk-bar">
            <h3>Backup policies</h3>
            <Chips label="Filter backup policies" value={policyFilter} onChange={setPolicyFilter} items={[
              { value: "all", label: "All", count: policies?.length ?? 0 },
              { value: "attention", label: "Attention", count: failingPoliciesCount, bad: failingPoliciesCount > 0 },
              { value: "paused", label: "Paused", count: (policies ?? []).filter((p) => p.paused).length },
            ]} />
            <span className="bk-sp" />
            {canConfigure && (
              <Button size="xs" variant="light" color="nexBlue" leftSection={<IconPlus size={13} />} disabled={disabled || masterOffline}
                onClick={() => { setEditingPolicy(null); setPolicyModalOpen(true); }}>New policy</Button>
            )}
          </div>
          {errors.policies && <EmptyOrStaleState variant="error" compact title="Backup policies unavailable" description={errors.policies} actionLabel="Retry" onAction={() => void loadAll(true)} />}
          {!errors.policies && policies === null && <EmptyOrStaleState variant="loading" compact title="Loading backup policies…" />}
          {policies && filteredPolicies.length === 0 && (
            <p className="bk-empty">{policies.length === 0 ? "No backup policies yet. Create one to back up VMs and applications on a schedule." : "No policies match."}</p>
          )}
          {policies && filteredPolicies.length > 0 && (
            <div className="bk-tablewrap">
              <table className="bk-t" aria-label="Backup policies">
                <thead><tr><th>Name</th><th>Schedule</th><th>Workloads</th><th>Repository</th><th>Retention</th><th>State</th><th>Next run</th><th>Last result</th><th className="r">Actions</th></tr></thead>
                <tbody>
                  {filteredPolicies.map((p) => {
                    const failed = failedTargets(p, runs);
                    const latestRun = [...jobVMResults(p.id, runs).values()].map((r) => r.last).sort((a, b) => b.updated_at.localeCompare(a.updated_at))[0];
                    const next = policyNextRun(p);
                    const count = (p.vm_ids?.length ?? 0) + (p.apps?.length ?? 0);
                    return (
                      <tr key={p.id}>
                        <td><b>{p.name}</b>{failed.length > 0 && <span className="bk-bad"> · {failed.length} need attention</span>}</td>
                        <td>{scheduleSummary(p.rule)} <span className="bk-muted">({p.time_zone.replace(/_/g, " ")})</span></td>
                        <td>{count} {count === 1 ? "workload" : "workloads"}</td>
                        <td><span className="gd-name">{repos?.find((r) => r.id === p.repository_id)?.kind === "gdrive" && <GoogleDriveIcon size={16} />}{repoName(p.repository_id)}</span></td>
                        <td>{retentionSummary(p.retention) || "—"}</td>
                        <td>{p.paused ? statusDot("warn", "Paused") : p.enabled ? statusDot("ok", "Enabled") : statusDot("muted", "Disabled")}</td>
                        <td title={p.next_dispatch_at}>{next !== "-" && p.next_dispatch_at ? untilTime(p.next_dispatch_at) : "—"}</td>
                        <td title={latestRun ? formatDate(latestRun.updated_at) : undefined}>
                          {latestRun ? <>{runResult(latestRun)} <span className="bk-muted">{relativeTime(latestRun.updated_at)}</span></> : <span className="bk-muted">No runs yet</span>}
                        </td>
                        <td className="bk-actions">
                          <Group gap={4} justify="flex-end" wrap="nowrap">
                            <Tooltip label={!canConfigure ? refusal("run backup policies") : masterOffline ? "Running a whole policy needs the cluster master" : "Run this policy now"}>
                              <ActionIcon size="sm" variant="subtle" color="teal" aria-label={`Run ${p.name} now`} loading={actionBusy === `run-${p.id}-`}
                                disabled={!canConfigure || Boolean(actionBusy) || disabled || masterOffline} onClick={() => void handleRunPolicyNow(p)}>
                                <IconBackUpNow size={14} aria-hidden="true" />
                              </ActionIcon>
                            </Tooltip>
                            <Tooltip label={canConfigure ? (p.paused ? "Resume policy" : "Pause policy") : refusal("pause backup policies")}>
                              <ActionIcon size="sm" variant="subtle" color="gray" aria-label={`${p.paused ? "Resume" : "Pause"} ${p.name}`}
                                disabled={!canConfigure || Boolean(actionBusy) || disabled} onClick={() => void handleTogglePolicyPause(p)}>
                                {p.paused ? <IconStart size={14} aria-hidden="true" /> : <IconPause size={14} aria-hidden="true" />}
                              </ActionIcon>
                            </Tooltip>
                            <Tooltip label={canConfigure ? "Edit policy" : refusal("edit backup policies")}>
                              <ActionIcon size="sm" variant="subtle" color="nexBlue" aria-label={`Edit ${p.name}`}
                                disabled={!canConfigure || Boolean(actionBusy) || disabled} onClick={() => { setEditingPolicy(p); setPolicyModalOpen(true); }}>
                                <IconEdit size={14} aria-hidden="true" />
                              </ActionIcon>
                            </Tooltip>
                            <Tooltip label={canDelete ? "Delete policy" : refusal("delete backup policies")}>
                              <ActionIcon size="sm" variant="subtle" color="red" aria-label={`Delete ${p.name}`}
                                disabled={!canDelete || Boolean(actionBusy) || disabled} onClick={() => { setDeletePolicyError(""); setDeletingPolicy(p); }}>
                                <IconDelete size={14} aria-hidden="true" />
                              </ActionIcon>
                            </Tooltip>
                          </Group>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="bk-sec">
          <div className="bk-bar">
            <h3>Snapshot policies</h3>
            <span className="bk-sp" />
            {canSnapshotPolicy && (
              <Button size="xs" variant="light" color="orange" leftSection={<IconPlus size={13} />} disabled={disabled || masterOffline}
                onClick={() => { setEditingSnapshot(null); setSnapshotModalOpen(true); }}>New snapshot policy</Button>
            )}
          </div>
          <InlineAlert tone="warn" mb="sm">
            <Text size="xs">
              <strong>A snapshot is not a backup.</strong> Snapshots stay on the VM&apos;s own storage and are lost with it. Use a
              backup policy to copy VMs to an independent repository.
            </Text>
          </InlineAlert>
          {errors.snapshots && <EmptyOrStaleState variant="error" compact title="Snapshot policies unavailable" description={errors.snapshots} />}
          {!errors.snapshots && snapshotPolicies === null && <EmptyOrStaleState variant="loading" compact title="Loading snapshot policies…" />}
          {snapshotPolicies && snapshotPolicies.length === 0 && <p className="bk-empty">No snapshot policies yet.</p>}
          {snapshotPolicies && snapshotPolicies.length > 0 && (
            <div className="bk-tablewrap">
              <table className="bk-t" aria-label="Snapshot policies">
                <thead><tr><th>Name</th><th>Schedule</th><th>VMs</th><th>Keep</th><th>Next run</th><th>State</th><th className="r">Actions</th></tr></thead>
                <tbody>
                  {snapshotPolicies.map((sp) => {
                    const failedRuns = (sp.runs ?? []).filter((r) => r.status === "failed");
                    const vmCount = (sp.vm_ids ?? []).length;
                    return (
                      <tr key={sp.id}>
                        <td>
                          <b>{sp.name}</b>
                          {sp.prune_error && <span className="bk-warn" title={sp.prune_error}> · prune warning</span>}
                          {failedRuns.length > 0 && <span className="bk-bad"> · {failedRuns.length} failed</span>}
                        </td>
                        <td>{snapshotRuleSummary(sp.rule)} <span className="bk-muted">({sp.time_zone.replace(/_/g, " ")})</span></td>
                        <td>{vmCount} {vmCount === 1 ? "VM" : "VMs"}</td>
                        <td>{sp.keep}</td>
                        <td>{snapshotNextRun(sp)}</td>
                        <td>{sp.paused ? statusDot("warn", "Paused") : sp.enabled ? statusDot("ok", "Enabled") : statusDot("muted", "Disabled")}</td>
                        <td className="bk-actions">
                          <Group gap={4} justify="flex-end" wrap="nowrap">
                            <Tooltip label={canSnapshotPolicy ? (sp.paused ? "Resume" : "Pause") : refusal("change snapshot policies")}>
                              <ActionIcon size="sm" variant="subtle" color="gray" aria-label={`${sp.paused ? "Resume" : "Pause"} ${sp.name}`}
                                disabled={!canSnapshotPolicy || Boolean(actionBusy) || disabled} onClick={() => void handleToggleSnapshotPause(sp)}>
                                {sp.paused ? <IconStart size={14} aria-hidden="true" /> : <IconPause size={14} aria-hidden="true" />}
                              </ActionIcon>
                            </Tooltip>
                            <Tooltip label={canSnapshotPolicy ? "Edit" : refusal("change snapshot policies")}>
                              <ActionIcon size="sm" variant="subtle" color="nexBlue" aria-label={`Edit ${sp.name}`}
                                disabled={!canSnapshotPolicy || Boolean(actionBusy) || disabled} onClick={() => { setEditingSnapshot(sp); setSnapshotModalOpen(true); }}>
                                <IconEdit size={14} aria-hidden="true" />
                              </ActionIcon>
                            </Tooltip>
                            <Tooltip label={canSnapshotPolicy ? "Delete" : refusal("delete snapshot policies")}>
                              <ActionIcon size="sm" variant="subtle" color="red" aria-label={`Delete ${sp.name}`}
                                disabled={!canSnapshotPolicy || Boolean(actionBusy) || disabled} onClick={() => { setDeleteSnapError(""); setDeletingSnapshotPolicy(sp); }}>
                                <IconDelete size={14} aria-hidden="true" />
                              </ActionIcon>
                            </Tooltip>
                          </Group>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </Stack>
    );
  } else if (view === "points") {
    viewBody = !canBrowsePoints ? (
      <EmptyOrStaleState variant="stale" title="You can't view restore points"
        description={`${refusal("browse backup recovery points")} Ask an administrator for restore access on ${activeCluster.name}.`} />
    ) : (
      <>
        <div className="bk-bar">
          <TextInput size="xs" w={220} leftSection={<IconSearch size={14} />} placeholder="Search name, repository or ID" aria-label="Search restore points" maxLength={200}
            value={pointsFilter.search} onChange={(e) => changePointsFilter({ search: e.currentTarget.value })} />
          <Select size="xs" w={190} clearable searchable placeholder="All VMs and apps" aria-label="Filter restore points by VM or application"
            value={pointsFilter.workload || null} onChange={(v) => changePointsFilter({ workload: v ?? "" })} data={workloadOptions} />
          <Select size="xs" w={170} clearable placeholder="All repositories" aria-label="Filter restore points by repository"
            value={pointsFilter.repository || null} onChange={(v) => changePointsFilter({ repository: v ?? "" })} data={(repos ?? []).map((r) => ({ value: r.id, label: r.name }))} />
          {canConfigure && <Chips label="Filter restore points by restore test" value={pointsFilter.test} onChange={(v) => changePointsFilter({ test: v })} items={[
            { value: "", label: "All" }, { value: "passed", label: "Tested" }, { value: "untested", label: "Not tested" }, { value: "failed", label: "Restore failed", bad: true },
          ]} />}
          <span className="bk-sp" />
          {selectedPointsList.length > 0 && (
            <Button size="xs" color="red" variant="light" leftSection={<IconDelete size={14} />} disabled={!canDelete || disabled}
              onClick={() => setDeletePointsTarget(selectedPointsList)}>Delete {selectedPointsList.length} selected</Button>
          )}
        </div>
        {pointsError && <EmptyOrStaleState variant="error" compact title="Restore points unavailable" description={pointsError} actionLabel="Retry" onAction={() => void loadAll(true)} />}
        {!pointsError && !pointsPage && <EmptyOrStaleState variant="loading" compact title="Loading restore points…" />}
        {pointsPage && (
          <>
            <div className="bk-tablewrap">
              <table className="bk-t" aria-label="Restore points">
                <thead>
                  <tr>
                    <th>
                      <Checkbox size="xs" aria-label="Select every restore point on this page" disabled={selectablePoints.length === 0}
                        checked={selectablePoints.length > 0 && selectedPointsList.length === selectablePoints.length}
                        indeterminate={selectedPointsList.length > 0 && selectedPointsList.length < selectablePoints.length}
                        onChange={(e) => setSelectedPointKeys(e.currentTarget.checked ? selectablePoints.map(recoveryPointKey) : [])} />
                    </th>
                    <th>Name</th><th>Captured</th><th>Type</th><th>Repository</th>{canConfigure && <><th>Restore tested</th><th className="r">Size</th></>}<th className="r">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {pointItems.length === 0 && <tr><td className="bk-empty" colSpan={8}>{pointsPage.total === 0 && !Object.values(pointsFilter).some(Boolean) ? "No restore points yet." : "No restore points match."}</td></tr>}
                  {pointItems.map((point) => {
                    const isApp = point.source_kind === "app";
                    const editable = pointEditable(point);
                    const problem = pointProblem(point);
                    const test = restoreTestView(point);
                    const label = isApp ? point.source_app_name || point.source_app_id : point.source_vm_name || targetName(point.source_vm_id);
                    const vmExists = !isApp && data.vms.some((v) => v.id === point.source_vm_id && v.cluster_id === activeClusterID);
                    const notes = [
                      !point.own && "other cluster",
                      !isApp && point.own && !vmExists && "deleted VM",
                      isApp && point.own && clusterApps && !clusterApps.some((a) => a.application.id === point.source_app_id) && "removed app",
                      point.protected && "protected",
                      pointCondition(point),
                    ].filter(Boolean).join(" · ");
                    return (
                      <tr key={recoveryPointKey(point)}>
                        <td>
                          {editable && (
                            <Checkbox size="xs" aria-label={`Select restore point ${point.id} in ${repoName(point.repository_id)}`}
                              checked={selectedPointKeys.includes(recoveryPointKey(point))}
                              onChange={(e) => {
                                const checked = e.currentTarget.checked;
                                setSelectedPointKeys((cur) => checked ? [...cur, recoveryPointKey(point)] : cur.filter((key) => key !== recoveryPointKey(point)));
                              }} />
                          )}
                        </td>
                        <td title={problem || undefined}><b>{label}</b>{isApp && <span className="bk-muted"> · app</span>}{notes && <span className={problem ? "bk-warn" : "bk-muted"}> · {notes}</span>}</td>
                        <td className="bk-mono" title={relativeTime(point.captured_at)}>{formatDate(point.captured_at)}</td>
                        <td>{point.backup_type === "incremental" ? `Incremental (${point.chain?.depth ?? 1})` : "Full"}</td>
                        <td>{repoName(point.repository_id)}</td>
                        {canConfigure && <><td title={test.detail}>{statusDot(test.status === "verified" ? "ok" : test.status === "failed" ? "bad" : test.status === "covered" ? "muted" : "warn", test.label)}</td>
                        <td className="r bk-mono">{formatBytes(point.size_bytes)}</td></>}
                        <td className="bk-actions">
                          <Group gap={4} justify="flex-end" wrap="nowrap">
                            <Tooltip label="Inspect manifest, disks and history">
                              <ActionIcon size="sm" variant="subtle" color="nexBlue" aria-label={`Inspect ${point.id}`} onClick={() => setInspectPoint(point)}>
                                <IconShow size={14} aria-hidden="true" />
                              </ActionIcon>
                            </Tooltip>
                            {isApp && point.source_app_id ? (
                              <Button size="compact-xs" variant="light" color="nexBlue" disabled={!canRecreateApp || Boolean(problem) || disabled}
                                onClick={() => openAppRecreate(point)}>Recreate…</Button>
                            ) : (
                              <>
                                <Tooltip label={!canRestoreNew ? refusal("restore backups") : problem || "Restore the VM to test the backup. Review its ID, autostart and policies first."}>
                                  <span>
                                    <Button size="compact-xs" variant="light" color="teal" disabled={!canRestoreNew || Boolean(problem) || disabled}
                                      onClick={() => setRestoreTarget({ point, verifyPreset: true })}>Test restore</Button>
                                  </span>
                                </Tooltip>
                                <Tooltip label={!canRestoreNew ? refusal("restore backups") : problem || "Restore as new, or replace the VM"}>
                                  <span>
                                    <Button size="compact-xs" variant="light" color="nexBlue" leftSection={<IconRestore size={14} />} disabled={!canRestoreNew || Boolean(problem) || disabled}
                                      onClick={() => setRestoreTarget({ point, verifyPreset: false })}>Restore…</Button>
                                  </span>
                                </Tooltip>
                              </>
                            )}
                            {editable && (
                              <Tooltip label={point.protected ? (canDelete ? "Remove deletion protection" : refusal("unprotect backups")) : canConfigure ? "Protect from deletion" : refusal("protect backups")}>
                                <ActionIcon size="sm" variant="subtle" color={point.protected ? "teal" : "gray"} aria-label={point.protected ? "Unprotect point" : "Protect point"}
                                  disabled={disabled || Boolean(actionBusy) || (point.protected ? !canDelete : !canConfigure)} onClick={() => void handleToggleProtectPoint(point)}>
                                  {point.protected ? <IconLocked size={14} aria-hidden="true" /> : <IconUnlocked size={14} aria-hidden="true" />}
                                </ActionIcon>
                              </Tooltip>
                            )}
                            {editable && (
                              <Tooltip label={canDelete ? "Delete backup point" : refusal("delete backups")}>
                                <ActionIcon size="sm" variant="subtle" color="red" aria-label={`Delete ${point.id}`} disabled={!canDelete || disabled}
                                  onClick={() => setDeletePointsTarget([point])}>
                                  <IconDelete size={14} aria-hidden="true" />
                                </ActionIcon>
                              </Tooltip>
                            )}
                          </Group>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <div className="bk-pager">
              <span className="bk-muted">{pointsPage.total ? `${pointsOffset + 1}–${pointsOffset + pointItems.length} of ${pointsPage.total}` : "0"}</span>
              <button type="button" disabled={!pointsCursors.length} onClick={() => { setPointsCursors((c) => c.slice(0, -1)); setSelectedPointKeys([]); }}>Previous</button>
              <button type="button" disabled={!pointsPage.next_cursor} onClick={() => { setPointsCursors((c) => [...c, pointsPage.next_cursor!]); setSelectedPointKeys([]); }}>Next</button>
            </div>
          </>
        )}
      </>
    );
  } else if (view === "runs") {
    const pageRuns = filteredRuns.slice(runOffset, runOffset + SECONDARY_PAGE);
    viewBody = (
      <Stack gap="md">
        {pendingRuns.length > 0 && (
          <section className="bk-panel" aria-label="Runs in progress">
            <div className="bk-panel-h"><b>In progress ({pendingRuns.length})</b></div>
            <Stack gap="sm" mt="sm">
              {pendingRuns.map((run) => {
                const sample = unavailable ? undefined : liveProgress[run.operation_id];
                const times = sample && backupPhaseTimes(sample);
                const pct = sample && progressPercent(sample);
                const rate = sample && freshRate(sample.bytes_per_second, sample.observed_at, Date.now());
                const measuredPercent = sample?.percent !== undefined && Number.isFinite(sample.percent) && sample.percent > 0;
                // A step's time left would misread beside the whole backup's bar.
                const eta = sample && !measuredPercent && sample.total_bytes && rate && rate > 0 && sample.total_bytes > sample.done_bytes
                  ? formatEta((sample.total_bytes - sample.done_bytes) / rate) : "";
                return (
                  <Box key={run.operation_id}>
                    <Group justify="space-between" mb={4} wrap="wrap" gap="xs">
                      <Text size="xs"><b>{targetName(run.new_vm_id || run.vm_id, run.app_id)}</b> <span className="bk-muted">· {runLabel(run)} → {repoName(run.repository_id)}</span></Text>
                      <Group gap="xs">
                        {pct !== undefined && <Text size="xs" fw={600}>{`${pct}%`}</Text>}
                        {rate ? <Text size="xs" c="dimmed">{formatRate(rate)}</Text> : null}
                        <Button size="compact-xs" variant="subtle" onClick={() => setInspectRun(run)}>Details</Button>
                      </Group>
                    </Group>
                    {pct === undefined
                      ? <Group gap="xs"><Loader size="xs" color="nexBlue" /><Text size="xs" c="dimmed">In progress</Text></Group>
                      : <Progress value={pct} size="sm" radius="xl" color="nexBlue" animated />}
                    <Group justify="space-between" mt={4}>
                      <Text size="11px" c="dimmed">
                        {sample ? backupProgressLabel(sample) + (sample.total_bytes ? ` · ${formatBytes(sample.done_bytes)} of ${formatBytes(sample.total_bytes)}` : sample.done_bytes > 0 ? ` · ${formatBytes(sample.done_bytes)} done` : "")
                          : `Stage: ${run.stage || "preparing"} (waiting for the host's first progress report)`}
                      </Text>
                      <Text size="11px" c="dimmed">{eta || `Updated ${relativeTime(run.updated_at)}`}</Text>
                    </Group>
                    {times && <Text size="xs">{times}</Text>}
                  </Box>
                );
              })}
            </Stack>
          </section>
        )}
        <section className="bk-sec">
          <div className="bk-bar">
            <h3>Backup and restore runs</h3>
            <Chips label="Filter runs" value={runFilter} onChange={(v) => { setRunFilter(v); setRunOffset(0); }} items={[
              { value: "all", label: "All", count: runs?.length ?? 0 },
              { value: "active", label: "Running", count: pendingRuns.length },
              { value: "succeeded", label: "Succeeded" },
              { value: "failed", label: "Failed", bad: true },
            ]} />
            {runWorkload && (
              <span className="bk-slotchip">
                {runWorkload.name}
                <button type="button" aria-label={`Show runs of every workload, not only ${runWorkload.name}`} onClick={() => { setRunWorkload(null); setRunOffset(0); }}>✕</button>
              </span>
            )}
          </div>
          {errors.runs && <EmptyOrStaleState variant="error" compact title="Run history unavailable" description={errors.runs} actionLabel="Retry" onAction={() => void loadAll(true)} />}
          {!errors.runs && runs === null && <EmptyOrStaleState variant="loading" compact title="Loading run history…" />}
          {runs && (
            <>
              <div className="bk-tablewrap">
                <table className="bk-t" aria-label="Backup and restore runs">
                  <thead><tr><th>Workload</th><th>Kind</th><th>Repository</th><th>Progress or note</th><th>Result</th><th>Updated</th><th className="r">Inspect</th></tr></thead>
                  <tbody>
                    {pageRuns.length === 0 && <tr><td className="bk-empty" colSpan={7}>No runs match.</td></tr>}
                    {pageRuns.map((run) => {
                      const sample = unavailable ? undefined : liveProgress[run.operation_id];
                      const pct = sample && progressPercent(sample);
                      return (
                        <tr key={run.operation_id}>
                          <td><b>{targetName(run.new_vm_id || run.vm_id, run.app_id)}</b>{run.policy_id && <span className="bk-muted"> · {policies?.find((p) => p.id === run.policy_id)?.name || run.policy_id.slice(0, 8)}</span>}</td>
                          <td>{runLabel(run)}</td>
                          <td>{repoName(run.repository_id)}</td>
                          <td className="bk-muted" title={runNote(run)}>{run.status === "pending" && sample ? `${backupProgressLabel(sample)} ${pct !== undefined ? `${pct}%` : "in progress"}` : runNote(run) || run.stage || "—"}</td>
                          <td>{run.status === "failed" && run.stage === "stalled" ? statusDot("bad", "Stalled") : runResult(run)}</td>
                          <td title={formatDate(run.updated_at)}>{relativeTime(run.updated_at)}</td>
                          <td className="bk-actions">
                            <ActionIcon size="sm" variant="subtle" color="nexBlue" aria-label={`Inspect run ${run.operation_id}`} onClick={() => setInspectRun(run)}>
                              <IconShow size={14} aria-hidden="true" />
                            </ActionIcon>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <Pager offset={runOffset} total={filteredRuns.length} size={SECONDARY_PAGE} onPage={setRunOffset} />
            </>
          )}
        </section>
      </Stack>
    );
  } else {
    viewBody = (
      <section className="bk-sec">
        <div className="bk-bar">
          <h3 id="gd-repositories" tabIndex={-1}>Repositories</h3>
          <span className="bk-sp" />
          {canConfigure && (
            <Button id="gd-add" size="xs" variant="light" color="nexBlue" leftSection={<IconPlus size={13} />} disabled={disabled || masterOffline}
              onClick={() => { setReplacingRepo(null); setRepoModalOpen(true); }}>Add repository</Button>
          )}
        </div>
        {drive.waiting && (
          <InlineAlert tone="info" my="xs">
            <Group gap="xs">
              <span className="gd-name"><GoogleDriveIcon size={18} />{drive.waiting}</span>
              <Button id="gd-continue" size="compact-sm" variant="light" color="nexBlue" onClick={drive.show}>Continue</Button>
              {drive.canCancel && <Button size="compact-sm" variant="subtle" color="gray" onClick={() => void drive.cancel()}>Cancel</Button>}
            </Group>
          </InlineAlert>
        )}
        {errors.repos && <EmptyOrStaleState variant="error" compact title="Backup repositories unavailable" description={errors.repos} actionLabel="Retry" onAction={() => void loadAll(true)} />}
        {!errors.repos && repos === null && <EmptyOrStaleState variant="loading" compact title="Loading backup repositories…" />}
        {repos && repos.length === 0 && <p className="bk-empty">No repositories yet. Add an NFS export, SMB3 share, S3-compatible bucket, SFTP server or Google Drive to store backups.</p>}
        {repos && repos.length > 0 && (
          <div className="bk-tablewrap">
            <table className="bk-t" aria-label="Backup repositories">
              <thead><tr><th>Name</th><th>Status</th><th>Type</th><th>Location</th><th>Access</th><th className="r">Restore points</th><th className="r">Used</th><th className="r">Actions</th></tr></thead>
              <tbody>
                {repos.map((repo) => {
                  const health = repositoryHealth(repo);
                  const total = repo.access?.total_bytes;
                  const avail = repo.access?.available_bytes;
                  const hosts = repositoryHostAccess(repo, data.hosts, activeCluster.master_host_id);
                  const ok = hosts.filter((h) => h.status === "online").length;
                  const restoresOnly = hosts.some((h) => h.label === "Restores only");
                  const listing = listings.find((l) => l.repository_id === repo.id);
                  return (
                    <Fragment key={repo.id}>
                    <tr className={repo.health?.error ? "gd-has-problem" : undefined}>
                      <td title={listing ? `Backups last listed ${relativeTime(listing.listed_at)}${listing.incomplete ? "; some could not be read, so none are pruned or deleted" : ""}` : repo.id}>
                        <b>{repo.name}</b>
                        {listing?.incomplete && <span className="bk-warn"> · some backups could not be read</span>}
                        {!listing && repoTotals[repo.id] !== undefined && <span className="bk-muted"> · not listed yet</span>}
                      </td>
                      <td>{health === "online" ? statusDot(repo.health?.error ? "warn" : "ok", "Online") : health === "offline" ? statusDot("bad", "Offline") : statusDot("muted", "Unknown")}</td>
                      <td className="bk-muted"><span className="gd-name">{repo.kind === "gdrive" && <GoogleDriveIcon size={18} />}{backupKindLabel(repo.kind)}</span></td>
                      <td className="bk-mono bk-place" title={repositoryTarget(repo)}>{repositoryTarget(repo)}</td>
                      <td title={hosts.map((h) => `${h.hostname}: ${h.detail}`).join("\n")}>{ok === hosts.length ? restoresOnly ? statusDot("warn", "Restores only") : statusDot("ok", `All ${hosts.length} hosts`) : statusDot("warn", `${ok} of ${hosts.length} hosts`)}</td>
                      <td className="r">{canConfigure ? (repoTotals[repo.id]?.toLocaleString() ?? "…") : "—"}</td>
                      <td className="r bk-mono bk-used" title={avail !== undefined ? `${formatBytes(avail)} free` : "Capacity not reported"}>{total && avail !== undefined ? `${formatBytes(total - avail)} of ${formatBytes(total)}` : "—"}</td>
                      <td className="bk-actions">
                        <Group gap={4} justify="flex-end" wrap="nowrap">
                          <Tooltip label={canConfigure ? "Test access" : refusal("test backup repositories")}>
                            <ActionIcon size="sm" variant="subtle" color="nexBlue" aria-label={`Test ${repo.name}`} loading={actionBusy === `test-${repo.id}`}
                              disabled={!canConfigure || Boolean(actionBusy) || disabled} onClick={() => void handleTestRepo(repo)}>
                              <IconCheck size={14} aria-hidden="true" />
                            </ActionIcon>
                          </Tooltip>
                          <Tooltip label={canConfigure ? "List backups again" : refusal("refresh backup repositories")}>
                            <ActionIcon size="sm" variant="subtle" color="nexBlue" aria-label={`Refresh ${repo.name}`} loading={actionBusy === `refresh-${repo.id}`}
                              disabled={!canConfigure || Boolean(actionBusy) || disabled} onClick={() => void handleRefreshRepo(repo)}>
                              <IconRefresh size={14} aria-hidden="true" />
                            </ActionIcon>
                          </Tooltip>
                          <Tooltip label={canConfigure ? "Browse files" : refusal("browse repository files")}>
                            <ActionIcon size="sm" variant="subtle" color="gray" aria-label={`Browse files in ${repo.name}`} disabled={!canConfigure || disabled} onClick={() => setExploreRepo(repo)}>
                              <IconFolder size={14} aria-hidden="true" />
                            </ActionIcon>
                          </Tooltip>
                          <Tooltip label={canDelete ? "Backups of deleted VMs and removed applications" : refusal("clean up orphaned backups")}>
                            <span><Button size="compact-xs" variant="subtle" color="gray" disabled={!canDelete || disabled} onClick={() => setOrphanRepo(repo)}>Orphans</Button></span>
                          </Tooltip>
                          {repo.kind === "gdrive" ? (
                            <Tooltip label={!canConfigure ? refusal("configure backup repositories") : !canSubmitCreds ? refusal("submit storage credentials") : `Sign in as ${repo.gdrive_source?.account_email || "the same Google account"}`}>
                              <span><Button id={`gd-again-${repo.id}`} size="compact-xs" variant={repo.health?.code === "sign_in" ? "light" : "subtle"} color={repo.health?.code === "sign_in" ? "nexBlue" : "gray"}
                                disabled={!canConfigure || !canSubmitCreds || disabled} onClick={() => drive.open(repo)}>Sign in again</Button></span>
                            </Tooltip>
                          ) : repo.kind !== "nfs" && (
                            <Button size="compact-xs" variant="subtle" color="gray" disabled={!canConfigure || disabled}
                              onClick={() => { setReplacingRepo(repo); setRepoModalOpen(true); }}>Credentials</Button>
                          )}
                          <Button size="compact-xs" variant="subtle" color="red" loading={actionBusy === `forget-${repo.id}`}
                            disabled={!canDelete || Boolean(actionBusy) || disabled} onClick={() => void openForgetRepo(repo)}>Forget</Button>
                        </Group>
                      </td>
                    </tr>
                    {repo.health?.error && (
                      <tr><td colSpan={8} className={`gd-problem ${health === "online" ? "bk-warn" : "bk-bad"}`}>{repo.health.error}</td></tr>
                    )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    );
  }

  return (
    <Stack gap="lg" className="bk-page">
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <Box>
          <Title order={3} fz={20} fw={700} lh={1.2}>Backups</Title>
          <Text size="xs" mt={3} c="dimmed">
            {activeCluster.name} · backups run on the cluster&apos;s hosts · {clusterHosts.length} host{clusterHosts.length === 1 ? "" : "s"}
          </Text>
        </Box>
        {isAllClusters && ctx.data.clusters.length > 1 && (
          <Select size="xs" w={{ base: "100%", xs: 190 }} maw="100%" aria-label="Choose cluster for backups" value={activeClusterID}
            onChange={(val) => { if (val) onSelectCluster(val); }} data={data.clusters.map((c) => ({ value: c.id, label: c.name }))} />
        )}
      </Group>

      {(masterOffline || readElsewhereNote) && (
        <EmptyOrStaleState
          variant="stale"
          compact
          title={readElsewhereNote ? "Showing backups from another host" : `Cluster master ${masterHost?.hostname || activeCluster.master_host_id} is not reporting`}
          description={readElsewhereNote || "Backup settings and status may be out of date until the cluster master reconnects. Scheduled backups keep running, and Restore as new still runs on any online host."}
          actionLabel="Retry now"
          onAction={() => void Promise.all([reload(), loadAll(true)])}
        />
      )}

      <div className="bk-cmd" role="toolbar" aria-label="Backup actions">
        {cmdButton(<IconStart size={16} />, "Back up now", () => setBackupNowOpen(true),
          !canRunBackup ? refusal("run backups") : disabled ? "Busy" : selApp && !allows(access, "app.read", place) ? refusal("back up applications") : "")}
        {cmdButton(<IconRestore size={16} />, "Restore…", () => {
          if (!newestRestorable) return;
          if (selApp) openAppRecreate(newestRestorable);
          else setRestoreTarget({ point: newestRestorable, verifyPreset: false });
        }, restoreDisabledReason || (disabled ? "Busy" : ""))}
        {cmdButton(<IconEdit size={16} />, "Edit policy", () => { setEditingPolicy(selectedPolicy); setPolicyModalOpen(true); },
          !sel ? "Select a workload" : !canConfigure ? refusal("edit backup policies") : !selectedPolicy ? (policies === null ? errors.policies || "Loading…" : "No backup policy protects this workload") : disabled ? "Busy" : "")}
        {sel && <span className="bk-cmd-target">for <b>{sel.name}</b></span>}
        <span className="bk-sep" />
        {cmdButton(<IconPlus size={16} />, "New policy", () => { setEditingPolicy(null); setPolicyModalOpen(true); },
          !canConfigure ? refusal("create backup policies") : disabled || masterOffline ? "Needs the cluster master" : "")}
        <Button variant="subtle" color="gray" size="sm" leftSection={<IconRefresh size={16} />} loading={loading} onClick={() => void loadAll(true)}>Refresh</Button>
        <span className="bk-sp" />
        {workloads && (
          <span className="bk-muted" style={{ fontSize: 12 }}>
            {workloads.cluster.workloads.toLocaleString()} workload{workloads.cluster.workloads === 1 ? "" : "s"}
            {canConfigure && ` · ${workloads.cluster.points.toLocaleString()} restore point${workloads.cluster.points === 1 ? "" : "s"}`}
          </span>
        )}
      </div>

      <BackupActivity api={ctx.api} clusterID={activeClusterID} filters={{ q: query, filter, kind }} policies={policies} range={range} onRange={setRange}
        refreshKey={refreshKey} hoverKey={hoverKey} onHover={setHoverKey} onSelect={selectFromActivity}
        onSlot={(from, to, label) => { changeView("workloads"); setSlot({ from, to, label }); setOffset(0); }}
        apps={clusterApps} catalogue={catalogue} canSeeTests={canConfigure} />

      <section aria-label="Backups views">
        <div className="bk-bar">
          <div className="bk-views" role="group" aria-label="Backups views">
            {views.map(([key, label]) => (
              <button key={key} type="button" aria-pressed={view === key} onClick={() => changeView(key)}>{label}</button>
            ))}
          </div>
        </div>
        <Box mt="xs">{viewBody}</Box>
      </section>

      {/* Run Detail Drawer */}
      <ResizableDrawer
        opened={Boolean(inspectRun)}
        onClose={() => setInspectRun(null)}
        position="right"
        size="md"
        title={
          <Group gap="xs">
            <IconBackups size={22} />
            <Text fw={700} size="sm">
              Run details
            </Text>
          </Group>
        }
      >
        {inspectRun && (
          <Stack gap="md">
            <Group justify="space-between">
              <Text fw={700} size="sm">
                {targetName(inspectRun.new_vm_id || inspectRun.vm_id, inspectRun.app_id)}
              </Text>
              <StatusBadge
                status={
                  inspectRun.status === "succeeded" && inspectRun.error
                    ? "warning"
                    : inspectRun.status
                }
              />
            </Group>
            <SimpleGrid cols={2} spacing="xs">
              <Box>
                <Text size="11px" c="dimmed">Kind</Text>
                <Text size="xs" fw={600}>{runLabel(inspectRun)}</Text>
              </Box>
              <Box>
                <Text size="11px" c="dimmed">Repository</Text>
                <Text size="xs" fw={600}>{repoName(inspectRun.repository_id)}</Text>
              </Box>
              <Box>
                <Text size="11px" c="dimmed">Operation ID</Text>
                <Code fz="xs">{inspectRun.operation_id}</Code>
              </Box>
              <Box>
                <Text size="11px" c="dimmed">Stage</Text>
                <Text size="xs">{inspectRun.stage || "-"}</Text>
              </Box>
              <Box>
                <Text size="11px" c="dimmed">Updated</Text>
                <Text size="xs">{formatDate(inspectRun.updated_at)}</Text>
              </Box>
              {inspectRun.recovery_point_id && (
                <Box>
                  <Text size="11px" c="dimmed">Recovery point</Text>
                  <Code fz="xs">{inspectRun.recovery_point_id}</Code>
                </Box>
              )}
            </SimpleGrid>

            <RestoreAdvisories items={inspectRun.advisories} />
            {inspectRun.error && inspectRun.status !== "cancelled" && (
              <InlineAlert
                tone={inspectRun.status === "succeeded" ? "warn" : inspectRun.status === "pending" ? "info" : "error"}
                title={inspectRun.status === "succeeded" ? "Warning" : inspectRun.status === "pending" ? "Waiting" : "Error"}
              >
                <Text size="xs">{inspectRun.error}</Text>
              </InlineAlert>
            )}

            {inspectRun.full_reason && (
              <Text size="xs" c="dimmed">Full backup: {inspectRun.full_reason}</Text>
            )}

            {backupSnapshotNotes(inspectRun).taken && (
              <Text size="xs" c="dimmed">{backupSnapshotNotes(inspectRun).taken}</Text>
            )}
            {backupSnapshotNotes(inspectRun).warning && (
              <InlineAlert tone="warn">
                <Text size="xs">{backupSnapshotNotes(inspectRun).warning}</Text>
              </InlineAlert>
            )}
            {appRunNotes(inspectRun).length > 0 && (
              <Text size="xs" c="dimmed">{appRunNotes(inspectRun).join(" · ")}</Text>
            )}

            <Group justify="space-between" mt="sm">
              <Button
                size="xs"
                variant="light"
                onClick={() => {
                  setInspectRun(null);
                  onNavigate("activity");
                }}
              >
                Open Activity tasks
              </Button>
              {inspectRun.recovery_point_id && canBrowsePoints && (
                <Button
                  size="xs"
                  color="nexBlue"
                  variant="light"
                  onClick={() => {
                    const run = inspectRun;
                    setInspectRun(null);
                    void openPoint(run.repository_id, run.recovery_point_id!, run.vm_id || undefined);
                  }}
                >
                  Inspect restore point
                </Button>
              )}
            </Group>
          </Stack>
        )}
      </ResizableDrawer>

      {/* Modals & Drawers */}
      {appRecreate && (
        <AppRecreateModal ctx={ctx} clusterID={activeClusterID} target={appRecreate} repos={repos ?? []}
          onClose={() => setAppRecreate(null)} onNotify={onNotify} />
      )}
      <RestoreModal
        key={JSON.stringify([restoreTarget?.point.repository_id, restoreTarget?.point.id])}
        opened={Boolean(restoreTarget)}
        onClose={() => setRestoreTarget(null)}
        api={ctx.api}
        cluster={activeCluster}
        data={data}
        access={access}
        point={restoreTarget?.point ?? null}
        repos={repos ?? []}
        busy={busy}
        unavailable={unavailable}
        verifyPreset={restoreTarget?.verifyPreset ?? false}
        onNotify={onNotify}
        onCompleted={async () => {
          await Promise.all([reload(), loadAll()]);
        }}
      />

      <BackupPolicyModal
        opened={policyModalOpen}
        onClose={() => {
          setPolicyModalOpen(false);
          setEditingPolicy(null);
          setPolicyRepository("");
        }}
        api={ctx.api}
        cluster={activeCluster}
        data={data}
        repos={repos ?? []}
        policies={policies}
        editing={editingPolicy}
        repository={policyRepository}
        appReport={appReport}
        busy={busy}
        unavailable={unavailable}
        onNotify={onNotify}
        onSaved={async () => {
          await loadAll(false);
        }}
      />

      <SnapshotPolicyModal
        opened={snapshotModalOpen}
        onClose={() => {
          setSnapshotModalOpen(false);
          setEditingSnapshot(null);
        }}
        api={ctx.api}
        cluster={activeCluster}
        data={data}
        editing={editingSnapshot}
        busy={busy}
        unavailable={unavailable}
        onNotify={onNotify}
        onSaved={async () => {
          await loadAll(false);
        }}
      />

      <RepositoryModal
        opened={repoModalOpen}
        onClose={() => {
          setRepoModalOpen(false);
          setReplacingRepo(null);
        }}
        api={ctx.api}
        cluster={activeCluster}
        data={data}
        access={access}
        repos={repos ?? []}
        replacing={replacingRepo}
        onGoogleDrive={() => {
          setRepoModalOpen(false);
          drive.open();
        }}
        busy={busy}
        unavailable={unavailable}
        onNotify={onNotify}
        onSaved={async () => {
          await loadAll(false);
        }}
      />

      <GoogleDriveWizard drive={drive} onCreatePolicy={() => {
        setPolicyRepository(drive.setup?.repository_id ?? "");
        drive.close();
        setEditingPolicy(null);
        setPolicyModalOpen(true);
      }} />

      <BackupNowModal
        opened={backupNowOpen}
        onClose={() => setBackupNowOpen(false)}
        api={ctx.api}
        cluster={activeCluster}
        data={data}
        access={access}
        repos={repos ?? []}
        policies={policies ?? []}
        initialTarget={selectedKey}
        appReport={appReport}
        busy={busy}
        unavailable={unavailable}
        onNotify={onNotify}
        onSubmitted={async () => {
          await Promise.all([reload(), loadAll()]);
        }}
      />

      <PointExplorerDrawer
        key={JSON.stringify([inspectPoint?.repository_id, inspectPoint?.id])}
        opened={Boolean(inspectPoint)}
        onClose={() => setInspectPoint(null)}
        api={ctx.api}
        cluster={activeCluster}
        data={data}
        access={access}
        point={inspectPoint}
        repos={repos ?? []}
        busy={busy || unavailable}
        onOpenRestore={(pt, verifyPreset) => {
          setInspectPoint(null);
          setRestoreTarget({ point: pt, verifyPreset: Boolean(verifyPreset) });
        }}
        onRecreateApp={openAppRecreate}
        onToggleProtect={handleToggleProtectPoint}
        onDeletePoint={(pt) => {
          setInspectPoint(null);
          setDeletePointsTarget([pt]);
        }}
      />

      <RepositoryExplorerDrawer
        opened={Boolean(exploreRepo)}
        onClose={() => setExploreRepo(null)}
        api={ctx.api}
        clusterID={activeClusterID}
        repo={exploreRepo}
      />

      <DeletePointsModal
        key={JSON.stringify(deletePointsTarget?.map((p) => [p.repository_id, p.id]))}
        opened={Boolean(deletePointsTarget?.length)}
        onClose={() => setDeletePointsTarget(null)}
        api={ctx.api}
        clusterID={activeClusterID}
        points={deletePointsTarget ?? []}
        disabled={!canDelete || busy || unavailable}
        repos={repos ?? []}
        onSettled={async () => {
          setSelectedPointKeys([]);
          await loadAll(false);
        }}
      />

      <OrphanCleanupModal
        key={orphanRepo?.id}
        disabled={!canDelete || busy || unavailable}
        canRecreateApp={canRecreateApp && !busy && !unavailable}
        onRecreateApp={(appID, name, repositoryID) => {
          setOrphanRepo(null);
          setAppRecreate({ appID, name, repositoryID });
        }}
        opened={Boolean(orphanRepo)}
        onClose={() => setOrphanRepo(null)}
        api={ctx.api}
        clusterID={activeClusterID}
        repo={orphanRepo}
        onSettled={async () => {
          await loadAll(false);
        }}
      />

      {/* Exact-target ConfirmModals for destructive actions */}
      <ConfirmModal
        key={deletingPolicy?.id}
        opened={Boolean(deletingPolicy)}
        onClose={() => setDeletingPolicy(null)}
        onConfirm={handleDeletePolicy}
        title={`Delete backup policy ${deletingPolicy?.name ?? ""}?`}
        description="Nex Core removes this backup policy's schedule and retention rule. Existing restore points already written to repositories remain intact."
        targetName={deletingPolicy?.name ?? ""}
        targetNoun="backup policy"
        confirmLabel="Delete backup policy"
        confirmColor="red"
        disabled={!canDelete || busy || unavailable}
        error={deletePolicyError}
      />

      <ConfirmModal
        key={deletingSnapshotPolicy?.id}
        opened={Boolean(deletingSnapshotPolicy)}
        onClose={() => setDeletingSnapshotPolicy(null)}
        onConfirm={handleDeleteSnapshotPolicy}
        title={`Delete snapshot policy ${deletingSnapshotPolicy?.name ?? ""}?`}
        description="Nex Core deletes this snapshot policy's schedule and keep count. Snapshots already taken stay as ordinary VM snapshots and will no longer be pruned automatically."
        targetName={deletingSnapshotPolicy?.name ?? ""}
        targetNoun="snapshot policy"
        confirmLabel="Delete snapshot policy"
        confirmColor="red"
        disabled={!canSnapshotPolicy || busy || unavailable}
        error={deleteSnapError}
      />

      <ConfirmModal
        opened={Boolean(forgettingRepo)}
        onClose={() => setForgettingRepo(null)}
        onConfirm={handleForgetRepo}
        title={`Forget repository ${forgettingRepo?.body.confirmation ?? ""}?`}
        description={
          forgettingRepo
            ? `Nex Core forgets this repository, its ${forgettingRepo.body.recovery_points} cataloged backup${forgettingRepo.body.recovery_points === 1 ? "" : "s"} (${forgettingRepo.body.protected_points} protected), and its run history, and removes mounts and saved credentials from hosts. Nothing is deleted from the remote destination itself.`
            : undefined
        }
        targetName={forgettingRepo?.body.confirmation ?? ""}
        targetNoun="repository"
        confirmLabel="Forget repository"
        confirmColor="red"
        disabled={!canDelete || busy || unavailable}
        error={forgetError}
      />
    </Stack>
  );
}
