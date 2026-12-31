// SPDX-License-Identifier: AGPL-3.0-only
// The App catalogue and Updates & Runtime tabs of the Workloads page: catalogue and install dialogs,
// application updates, image registries and the hosts that run applications.
import { useEffect, useMemo, useRef, useState } from "react";
import {
  Anchor,
  Badge,
  Box,
  Button,
  Card,
  Group,
  Modal,
  Pagination,
  Paper,
  PasswordInput,
  Select,
  Stack,
  Switch,
  Table,
  Text,
  TextInput,
  Tooltip,
} from "@mantine/core";
import {
  IconAppUpdate,
  IconCatalogue,
  IconClose,
  IconDelete,
  IconDownload,
  IconEdit,
  IconGridView,
  IconHosts,
  IconKey,
  IconListView,
  IconPlus,
  IconRebalance,
  IconRefresh,
  IconSearch,
  IconSuccess,
} from "../../../icons";
import {
  ConfirmModal,
  EmptyOrStaleState,
  InlineAlert,
  StatusBadge,
  type ControllerPageProps,
} from "../..";
import { allows, refusal } from "../../../access";
import {
  appBase,
  appChangeBlock,
  appsReportBlock,
  appLogo,
  appsBase,
  appsVisible,
  catalogueCheckedAt,
  entryLogo,
  errorText,
  findEntry,
  nodeState,
  sendApps,
  stopsWhenOff,
  usageHosts,
  useAppsUsage,
  type AppRegistry,
  type AppStatus,
  type AppsReport,
  type CatalogueEntry,
  type CatalogueSet,
} from "../../../apps-model";
import { relativeTime } from "../../../labels";
import type { Cluster } from "../../../types";
import {
  AppIconPlate,
  AppInstallModal,
  AppUpdateModal,
  formatBytes,
  type InstallModalMode,
} from "./AppInstallModal";
import { AppSetInstallModal } from "./AppSetInstallModal";
import { CatalogueEntryModal } from "./CatalogueEntryModal";
import { ClearKeptAppModal, type ClearKeptAppTarget } from "./ClearKeptAppModal";
import "./catalogue.css";

type CatalogueSort = "name" | "added" | "updated";
type CatalogueStateFilter = "all" | "not-installed" | "installed" | "update";
type CatalogueViewMode = "tiles" | "list";

const TRUST_STORAGE_KEY = "nex.apps.trusted-catalogues";
const CATALOGUE_SORT_STORAGE_KEY = "nex.apps.catalogue-sort";
const CATALOGUE_VIEW_STORAGE_KEY = "nex.apps.catalogue-view";
const CATALOGUE_PAGE_SIZE = 48;

function readCatalogueSort(): CatalogueSort {
  try {
    const raw = localStorage.getItem(CATALOGUE_SORT_STORAGE_KEY);
    if (raw === "added" || raw === "updated" || raw === "name") return raw;
  } catch {
    // Browser preference only
  }
  return "name";
}

function writeCatalogueSort(next: CatalogueSort) {
  try {
    localStorage.setItem(CATALOGUE_SORT_STORAGE_KEY, next);
  } catch {
    // Browser preference only
  }
}

function readCatalogueView(): CatalogueViewMode {
  try {
    const raw = localStorage.getItem(CATALOGUE_VIEW_STORAGE_KEY);
    if (raw === "list" || raw === "tiles") return raw;
  } catch {
    // Browser preference only
  }
  return "tiles";
}

function writeCatalogueView(next: CatalogueViewMode) {
  try {
    localStorage.setItem(CATALOGUE_VIEW_STORAGE_KEY, next);
  } catch {
    // Browser preference only
  }
}

function readTrustedCatalogues(): string[] {
  try {
    return JSON.parse(localStorage.getItem(TRUST_STORAGE_KEY) ?? "[]") as string[];
  } catch {
    return [];
  }
}

function writeTrustedCatalogue(id: string) {
  try {
    const next = [...new Set([...readTrustedCatalogues(), id])];
    localStorage.setItem(TRUST_STORAGE_KEY, JSON.stringify(next));
  } catch {
    // Browser preference only
  }
}

function formatCategoryLabel(raw: string): string {
  if (!raw) return "General";
  if (raw.length <= 2) return raw.toUpperCase();
  const clean = raw.replace(/-/g, " ");
  return clean.charAt(0).toUpperCase() + clean.slice(1);
}

function appsMemoryCap(memoryBytes?: number): number {
  return memoryBytes ? memoryBytes * 0.75 : 0;
}

function copiesOnHost(report: AppsReport, hostID: string): { name: string; copies: number }[] {
  return report.applications.flatMap((a) => {
    const count = a.copies?.length
      ? a.copies.filter((c) => c.host_id === hostID).length
      : Number(Boolean(a.hosts?.includes(hostID)));
    return count > 0 ? [{ name: a.application.settings.name, copies: count }] : [];
  });
}


export type AppsPageProps = ControllerPageProps & {
  activeTab: "catalogue" | "runtime";
  onSwitchTab: (tab: "list" | "catalogue" | "runtime") => void;
  initialCatalogueClusterID?: string;
  initialCatalogueHostID?: string;
};

export function AppsPage({
  ctx,
  clusterID,
  searchQuery,
  routeParams,
  onNotify,
  onOpenDrawer,
  activeTab,
  onSwitchTab,
  initialCatalogueClusterID,
  initialCatalogueHostID,
}: AppsPageProps) {
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;
  const appsRef = useRef(ctx.apps);
  appsRef.current = ctx.apps;

  // Catalogue tab state
  const [catalogueClusterID, setCatalogueClusterID] = useState(initialCatalogueClusterID ?? "");
  useEffect(() => {
    if (initialCatalogueClusterID) {
      setCatalogueClusterID(initialCatalogueClusterID);
    }
  }, [initialCatalogueClusterID]);
  const [catalogueCategory, setCatalogueCategory] = useState<string>("all");
  const [catalogueStateFilter, setCatalogueStateFilter] = useState<CatalogueStateFilter>("all");
  const [catalogueSearch, setCatalogueSearch] = useState("");
  const [catalogueSort, setCatalogueSort] = useState<CatalogueSort>(() => readCatalogueSort());
  const [catalogueView, setCatalogueView] = useState<CatalogueViewMode>(() => readCatalogueView());
  const [cataloguePage, setCataloguePage] = useState(1);
  const [catalogueRefreshing, setCatalogueRefreshing] = useState(false);
  const [trustAsk, setTrustAsk] = useState<
    | { kind: "entry"; clusterID: string; entry: CatalogueEntry; sourceName: string }
    | { kind: "set"; cluster: Cluster; set: CatalogueSet; sourceName: string }
    | null
  >(null);
  const [installSetTarget, setInstallSetTarget] = useState<{
    cluster: Cluster;
    set: CatalogueSet;
  } | null>(null);
  const [detailEntryTarget, setDetailEntryTarget] = useState<{
    cluster: Cluster;
    entry: CatalogueEntry;
  } | null>(null);
  const [clearKeptTarget, setClearKeptTarget] = useState<ClearKeptAppTarget | null>(null);

  // Updates & Runtime tab state
  const [checkingUpdates, setCheckingUpdates] = useState(false);
  const [hostFlipBusy, setHostFlipBusy] = useState<string>("");
  const [confirmHostOff, setConfirmHostOff] = useState<{
    cluster: Cluster;
    hostID: string;
    hostname: string;
    generation: number;
    stops: string[];
  } | null>(null);
  const [registryModal, setRegistryModal] = useState<{
    cluster: Cluster;
    current?: AppRegistry;
  } | null>(null);
  const [regServer, setRegServer] = useState("");
  const [regUser, setRegUser] = useState("");
  const [regPass, setRegPass] = useState("");
  const [regBusy, setRegBusy] = useState(false);
  const [regError, setRegError] = useState("");
  const [removeRegTarget, setRemoveRegTarget] = useState<{
    cluster: Cluster;
    server: string;
  } | null>(null);
  const [removeRegBusy, setRemoveRegBusy] = useState(false);
  const [runtimeError, setRuntimeError] = useState("");

  // Install / Edit / Reinstall & Update modals
  const [installModalMode, setInstallModalMode] = useState<InstallModalMode | null>(null);
  const [updateModalTarget, setUpdateModalTarget] = useState<{
    clusterID: string;
    app: AppStatus;
  } | null>(null);

  // Clusters in scope that the signed-in account can read applications on
  const scopedClusters = useMemo(() => {
    const all = ctx.data.clusters.filter((c) =>
      allows(ctx.access, "app.read", { cluster_id: c.id, site_id: c.site_id })
    );
    if (clusterID && clusterID !== "*") {
      return all.filter((c) => c.id === clusterID);
    }
    return [...all].sort((a, b) => a.name.localeCompare(b.name));
  }, [ctx.data.clusters, ctx.access, clusterID]);

  const effectiveCatalogueCluster = useMemo(() => {
    if (scopedClusters.some((c) => c.id === catalogueClusterID)) {
      return scopedClusters.find((c) => c.id === catalogueClusterID);
    }
    return (
      scopedClusters.find((c) => appsVisible(ctx.apps?.reports[c.id])) ??
      scopedClusters[0]
    );
  }, [scopedClusters, catalogueClusterID, ctx.apps?.reports]);

  // Load catalogue automatically when entering Catalogue tab or when scoped cluster changes
  const catClusterID = effectiveCatalogueCluster?.id ?? "";
  useEffect(() => {
    if (!catClusterID || !appsRef.current) return;
    if (activeTab === "catalogue" || !appsRef.current.catalogues[catClusterID]) {
      void appsRef.current.loadCatalogue(catClusterID);
    }
  }, [activeTab, catClusterID]);

  useEffect(() => {
    setCataloguePage(1);
  }, [catalogueCategory, catalogueStateFilter, catalogueSearch, catalogueSort, catClusterID]);

  const hostName = (id: string) =>
    ctx.data.hosts.find((h) => h.id === id)?.hostname ?? id;

  // Aggregate installed apps across scoped clusters
  const installedRows = useMemo(() => {
    const out: { cluster: Cluster; report: AppsReport; app: AppStatus }[] = [];
    for (const c of scopedClusters) {
      const report = ctx.apps?.reports[c.id];
      if (!report) continue;
      for (const app of report.applications) {
        out.push({ cluster: c, report, app });
      }
    }
    return out.sort((a, b) =>
      a.app.application.settings.name.localeCompare(b.app.application.settings.name)
    );
  }, [scopedClusters, ctx.apps?.reports]);

  // Live host usage polling across enabled Swarm hosts in scope
  const enabledSwarmHostIDs = useMemo(() => {
    const ids: string[] = [];
    for (const c of scopedClusters) {
      const r = ctx.apps?.reports[c.id];
      if (!r) continue;
      for (const h of r.hosts) {
        if (h.enabled || h.node === "ready") ids.push(h.host_id);
      }
    }
    return ids;
  }, [scopedClusters, ctx.apps?.reports]);

  const { ask: usageAsk, problems: usageProblems } = useMemo(
    () => usageHosts(enabledSwarmHostIDs, ctx.data.hosts),
    [enabledSwarmHostIDs, ctx.data.hosts]
  );
  const polledUsage = useAppsUsage(ctx.api, usageAsk, 15000);
  const combinedUsage = useMemo(
    () => ({ ...usageProblems, ...polledUsage }),
    [usageProblems, polledUsage]
  );

  const canManageAny = useMemo(
    () =>
      scopedClusters.some((c) =>
        allows(ctx.access, "app.manage", { cluster_id: c.id, site_id: c.site_id })
      ),
    [scopedClusters, ctx.access]
  );

  const manageableClusters = useMemo(
    () =>
      scopedClusters.filter((c) =>
        allows(ctx.access, "app.manage", { cluster_id: c.id, site_id: c.site_id })
      ),
    [scopedClusters, ctx.access]
  );

  const anySwarmEnabled = useMemo(
    () => scopedClusters.some((c) => appsVisible(ctx.apps?.reports[c.id])),
    [scopedClusters, ctx.apps?.reports]
  );

  // Catalogue entries & category counts
  const activeCatalogue = catClusterID ? ctx.apps?.catalogues[catClusterID] : undefined;
  const activeCatalogueReport = catClusterID ? ctx.apps?.reports[catClusterID] : undefined;
  const activeCatalogueError = catClusterID ? ctx.apps?.catalogueErrors[catClusterID] ?? "" : "";
  const linkedCategory = routeParams.get("category");
  const linkedCatalogue = routeParams.get("catalogueID");
  const linkedPackage = routeParams.get("appID");
  const openedCatalogueLink = useRef("");
  useEffect(() => {
    if (activeTab === "catalogue") {
      setCatalogueCategory(linkedCategory || "all");
      setCataloguePage(1);
    }
  }, [activeTab, linkedCategory]);
  useEffect(() => {
    if (activeTab !== "catalogue" || !linkedCatalogue || !linkedPackage || !effectiveCatalogueCluster) {
      openedCatalogueLink.current = "";
      return;
    }
    const key = JSON.stringify([catClusterID, linkedCatalogue, linkedPackage]);
    if (openedCatalogueLink.current === key) return;
    const entry = activeCatalogue?.entries.find(item => item.catalogue_id === linkedCatalogue && item.app_id === linkedPackage);
    if (entry) {
      openedCatalogueLink.current = key;
      setDetailEntryTarget({ cluster: effectiveCatalogueCluster, entry });
    }
  }, [activeTab, linkedCatalogue, linkedPackage, catClusterID, effectiveCatalogueCluster, activeCatalogue]);

  const entryInstallsOf = (e: CatalogueEntry) =>
    activeCatalogueReport?.applications.filter(
      (a) =>
        a.application.source.kind === "catalogue" &&
        a.application.source.catalogue_id === e.catalogue_id &&
        a.application.source.app_id === e.app_id
    ) ?? [];

  const catalogueCategories = useMemo(() => {
    const entries = activeCatalogue?.entries ?? [];
    const counts = new Map<string, number>();
    for (const e of entries) {
      counts.set(e.category, (counts.get(e.category) ?? 0) + 1);
    }
    return [...counts.entries()].sort((a, b) =>
      formatCategoryLabel(a[0]).localeCompare(formatCategoryLabel(b[0]))
    );
  }, [activeCatalogue]);

  const filteredCatalogue = useMemo(() => {
    const entries = activeCatalogue?.entries ?? [];
    const q = (catalogueSearch.trim() || searchQuery.trim()).toLowerCase();
    const words = q.split(/\s+/).filter(Boolean);

    const matched = entries.filter((e) => {
      if (catalogueCategory !== "all" && e.category !== catalogueCategory) return false;
      const installs = entryInstallsOf(e);
      if (catalogueStateFilter === "not-installed" && installs.length > 0) return false;
      if (catalogueStateFilter === "installed" && installs.length === 0) return false;
      if (catalogueStateFilter === "update" && !installs.some((a) => a.update_digest)) {
        return false;
      }
      if (words.length > 0) {
        const text = [
          e.name,
          e.summary,
          e.description ?? "",
          e.category,
          formatCategoryLabel(e.category),
          e.publisher ?? "",
          ...(e.tags ?? []),
        ]
          .join(" ")
          .toLowerCase();
        if (!words.every((w) => text.includes(w))) return false;
      }
      return true;
    });

    const when = (e: CatalogueEntry) =>
      Date.parse((catalogueSort === "added" ? e.added_at : e.updated_at) ?? "") || 0;
    return matched.sort(
      (a, b) =>
        (catalogueSort === "name" ? 0 : when(b) - when(a)) ||
        a.name.localeCompare(b.name, undefined, { sensitivity: "base" })
    );
  }, [
    activeCatalogue,
    activeCatalogueReport,
    catalogueCategory,
    catalogueStateFilter,
    catalogueSearch,
    searchQuery,
    catalogueSort,
  ]);

  const filteredSets = useMemo(() => {
    const sets = activeCatalogue?.sets ?? [];
    const entries = activeCatalogue?.entries ?? [];
    if (sets.length === 0) return [];
    const q = (catalogueSearch.trim() || searchQuery.trim()).toLowerCase();
    const words = q.split(/\s+/).filter(Boolean);

    return sets
      .map((s) => {
        const members = s.app_ids
          .map((id) =>
            entries.find((e) => e.catalogue_id === s.catalogue_id && e.app_id === id)
          )
          .filter((e): e is CatalogueEntry => Boolean(e));
        return { set: s, members };
      })
      .filter(({ set: s, members }) => {
        if (members.length === 0) return false;
        if (
          catalogueCategory !== "all" &&
          !members.some((m) => m.category === catalogueCategory)
        ) {
          return false;
        }
        const memberInstalls = members.map((m) => entryInstallsOf(m));
        const allInstalled = memberInstalls.every((list) => list.length > 0);
        const anyInstalled = memberInstalls.some((list) => list.length > 0);
        const anyUpdate = memberInstalls.some((list) => list.some((a) => a.update_digest));
        if (catalogueStateFilter === "not-installed" && allInstalled) return false;
        if (catalogueStateFilter === "installed" && !anyInstalled) return false;
        if (catalogueStateFilter === "update" && !anyUpdate) return false;
        if (words.length > 0) {
          const text = [
            s.name,
            s.summary ?? "",
            ...(s.folders ?? []).map((f) => f.label),
            ...members.flatMap((m) => [
              m.name,
              m.summary,
              m.category,
              formatCategoryLabel(m.category),
              ...(m.tags ?? []),
            ]),
          ]
            .join(" ")
            .toLowerCase();
          if (!words.every((w) => text.includes(w))) return false;
        }
        return true;
      });
  }, [
    activeCatalogue,
    activeCatalogueReport,
    catalogueCategory,
    catalogueStateFilter,
    catalogueSearch,
    searchQuery,
  ]);

  const totalCataloguePages = Math.max(
    1,
    Math.ceil(filteredCatalogue.length / CATALOGUE_PAGE_SIZE)
  );
  const effectiveCataloguePage = Math.min(cataloguePage, totalCataloguePages);
  const pagedCatalogue = useMemo(() => {
    const start = (effectiveCataloguePage - 1) * CATALOGUE_PAGE_SIZE;
    return filteredCatalogue.slice(start, start + CATALOGUE_PAGE_SIZE);
  }, [filteredCatalogue, effectiveCataloguePage]);

  // Handlers
  function handleStartCatalogueInstall(targetClusterID: string, entry: CatalogueEntry) {
    const cat = ctx.apps?.catalogues[targetClusterID];
    const source = cat?.sources.find((s) => s.id === entry.catalogue_id);
    if (source?.official === false && !readTrustedCatalogues().includes(entry.catalogue_id)) {
      setTrustAsk({
        kind: "entry",
        clusterID: targetClusterID,
        entry,
        sourceName: source.name || entry.catalogue_id,
      });
      return;
    }
    setInstallModalMode({
      kind: "install",
      clusterID: targetClusterID,
      entry,
      defaultHostID: initialCatalogueHostID || undefined,
    });
  }

  function handleStartSetInstall(targetCluster: Cluster, set: CatalogueSet) {
    const cat = ctx.apps?.catalogues[targetCluster.id];
    const source = cat?.sources.find((s) => s.id === set.catalogue_id);
    if (source?.official === false && !readTrustedCatalogues().includes(set.catalogue_id)) {
      setTrustAsk({
        kind: "set",
        cluster: targetCluster,
        set,
        sourceName: source.name || set.catalogue_id,
      });
      return;
    }
    setInstallSetTarget({ cluster: targetCluster, set });
  }

  async function handleRefreshCatalogue() {
    if (!effectiveCatalogueCluster || !ctx.apps) return;
    setCatalogueRefreshing(true);
    try {
      await ctx.apps.loadCatalogue(effectiveCatalogueCluster.id, true);
      onNotify("Catalogue refreshed from cluster master.", { tone: "success" });
    } finally {
      setCatalogueRefreshing(false);
    }
  }

  async function handleCheckAllUpdates() {
    if (!ctx.apps) return;
    const checkable = scopedClusters.filter(
      (c) =>
        appsVisible(ctx.apps?.reports[c.id]) &&
        allows(ctx.access, "app.manage", { cluster_id: c.id, site_id: c.site_id })
    );
    setCheckingUpdates(true);
    setRuntimeError("");
    try {
      await Promise.all(checkable.map((c) => ctx.apps!.loadCatalogue(c.id, true)));
      await ctx.apps.refresh();
      ctx.apps.soon();
      onNotify("Checked catalogues and registries for newer application versions.", {
        tone: "info",
      });
    } catch (e) {
      setRuntimeError(errorText(e));
    } finally {
      setCheckingUpdates(false);
    }
  }

  async function handleFlipSwarmHost(cluster: Cluster, hostID: string, enabled: boolean) {
    const report = ctx.apps?.reports[cluster.id];
    if (!report) return;
    setHostFlipBusy(`${cluster.id}:${hostID}`);
    setRuntimeError("");
    try {
      const op = await sendApps(
        apiRef.current,
        `${appsBase(cluster.id)}/hosts/${encodeURIComponent(hostID)}`,
        "PUT",
        { enabled, expected_generation: report.generation }
      );
      ctx.apps?.soon();
      onNotify(
        `Applications ${enabled ? "enabled" : "disabled"} requested for ${hostName(hostID)}.`,
        { tone: "info", operationID: op || undefined }
      );
      setConfirmHostOff(null);
    } catch (e) {
      setRuntimeError(errorText(e));
    } finally {
      setHostFlipBusy("");
    }
  }

  async function handleRebalanceApp(c: Cluster, app: AppStatus) {
    setRuntimeError("");
    try {
      const op = await sendApps(
        apiRef.current,
        `${appBase(c.id, app.application.id)}/rebalance`,
        "POST",
        {}
      );
      ctx.apps?.soon();
      onNotify(`Rebalance requested for ${app.application.settings.name}.`, {
        tone: "info",
        operationID: op || undefined,
      });
    } catch (e) {
      setRuntimeError(errorText(e));
    }
  }

  async function handleSaveRegistry() {
    if (!registryModal) return;
    const report = ctx.apps?.reports[registryModal.cluster.id];
    if (!report) return;
    const server = (registryModal.current?.server ?? regServer).trim().toLowerCase();
    if (!server || !regUser.trim() || (!registryModal.current && !regPass)) {
      setRegError("Enter the registry address, username, and password or token.");
      return;
    }
    setRegBusy(true);
    setRegError("");
    try {
      const op = await sendApps(
        apiRef.current,
        `${appsBase(registryModal.cluster.id)}/registries/${encodeURIComponent(server)}`,
        "PUT",
        {
          username: regUser.trim(),
          password: regPass,
          expected_generation: report.generation,
        }
      );
      ctx.apps?.soon();
      onNotify(`Registry sign-in saved for ${server}.`, {
        tone: "info",
        operationID: op || undefined,
      });
      setRegPass("");
      setRegistryModal(null);
    } catch (e) {
      setRegError(errorText(e));
    } finally {
      setRegBusy(false);
    }
  }

  async function handleRemoveRegistry() {
    if (!removeRegTarget) return;
    const report = ctx.apps?.reports[removeRegTarget.cluster.id];
    if (!report) return;
    setRemoveRegBusy(true);
    setRuntimeError("");
    try {
      const op = await sendApps(
        apiRef.current,
        `${appsBase(removeRegTarget.cluster.id)}/registries/${encodeURIComponent(removeRegTarget.server)}`,
        "DELETE",
        { expected_generation: report.generation }
      );
      ctx.apps?.soon();
      onNotify(`Registry sign-in removal requested for ${removeRegTarget.server}.`, {
        tone: "info",
        operationID: op || undefined,
      });
      setRemoveRegTarget(null);
    } catch (e) {
      setRuntimeError(errorText(e));
    } finally {
      setRemoveRegBusy(false);
    }
  }

  // Updates & uneven copies lists for Runtime tab
  const updatableApps = useMemo(
    () => installedRows.filter((r) => Boolean(r.app.update_digest)),
    [installedRows]
  );
  const unevenApps = useMemo(
    () => installedRows.filter((r) => !appsReportBlock(r.report, ctx.unavailable) && Boolean(r.app.rebalance)),
    [installedRows, ctx.unavailable]
  );

  return (
    <Stack gap="md">
      {!ctx.unavailable &&
        scopedClusters
          .filter((c) => ctx.apps?.reports[c.id]?.unobserved && !ctx.apps.reports[c.id]?.stale)
          .map((c) => (
            <InlineAlert key={c.id} tone="info">
              <strong>{c.name}</strong>: {appsReportBlock(ctx.apps?.reports[c.id], false)}
            </InlineAlert>
          ))}

      {activeTab === "catalogue" ? (
          (() => {
            const hasActiveCatFilter =
              catalogueCategory !== "all" ||
              catalogueStateFilter !== "all" ||
              catalogueSearch.trim() !== "";
            const checkedAt = catalogueCheckedAt(activeCatalogue);
            const canManageCatCluster = Boolean(
              effectiveCatalogueCluster &&
                allows(ctx.access, "app.manage", {
                  cluster_id: effectiveCatalogueCluster.id,
                  site_id: effectiveCatalogueCluster.site_id,
                })
            );
            const refreshBlockReason = !effectiveCatalogueCluster
              ? "Select a cluster."
              : ctx.unavailable
                ? "The cluster master is not reporting now."
                : !canManageCatCluster
                  ? refusal("refresh the application catalogue")
                  : "";
            const refreshDisabled = Boolean(refreshBlockReason);
            const clusterInstallBlockReason = !effectiveCatalogueCluster
              ? "Select a cluster."
              : !canManageCatCluster
                ? refusal("install applications")
                : appsReportBlock(activeCatalogueReport, ctx.unavailable)
                  ? appsReportBlock(activeCatalogueReport, ctx.unavailable)
                  : !activeCatalogueReport?.hosts.some((h) => h.enabled)
                    ? "No host in this cluster runs applications. Enable one under Updates & Runtime."
                    : "";

            const pageStart = (effectiveCataloguePage - 1) * CATALOGUE_PAGE_SIZE + 1;
            const pageEnd = Math.min(
              filteredCatalogue.length,
              effectiveCataloguePage * CATALOGUE_PAGE_SIZE
            );

            return (
              <div className="cat-shell">
                {/* Unified Command & Filter Bar */}
                <div className="cat-toolbar">
                  <div className="cat-search-wrap">
                    <IconSearch size={14} aria-hidden="true" style={{ flexShrink: 0 }} />
                    <input
                      type="search"
                      className="cat-search-input"
                      aria-label="Search catalogue"
                      placeholder={`Search ${activeCatalogue?.entries.length ?? 0} packages…`}
                      value={catalogueSearch}
                      onChange={(e) => setCatalogueSearch(e.currentTarget.value)}
                    />
                    {catalogueSearch && (
                      <button
                        type="button"
                        className="cat-search-clear"
                        aria-label="Clear catalogue search"
                        onClick={() => setCatalogueSearch("")}
                      >
                        <IconClose size={12} aria-hidden="true" />
                      </button>
                    )}
                  </div>

                  <span className="cat-toolbar-sep" aria-hidden="true" />

                  <div className="cat-toolbar-controls">
                    {scopedClusters.length > 1 && (
                      <Select
                        size="xs"
                        w={{ base: "100%", xs: 156 }}
                        maw="100%"
                        aria-label="Cluster catalogue"
                        value={catClusterID}
                        data={scopedClusters.map((c) => ({ value: c.id, label: c.name }))}
                        onChange={(v) => v && setCatalogueClusterID(v)}
                      />
                    )}
                    <Select
                      size="xs"
                      w={{ base: "100%", xs: 132 }}
                      maw="100%"
                      aria-label="Filter catalogue by install state"
                      value={catalogueStateFilter}
                      data={[
                        { value: "all", label: "All packages" },
                        { value: "not-installed", label: "Not installed" },
                        { value: "installed", label: "Installed" },
                        { value: "update", label: "Update available" },
                      ]}
                      onChange={(v) => v && setCatalogueStateFilter(v as CatalogueStateFilter)}
                    />
                    <Select
                      size="xs"
                      w={{ base: "100%", xs: 138 }}
                      maw="100%"
                      aria-label="Sort catalogue"
                      value={catalogueSort}
                      data={[
                        { value: "name", label: "Name (A–Z)" },
                        { value: "updated", label: "Recently updated" },
                        { value: "added", label: "Recently added" },
                      ]}
                      onChange={(v) => {
                        if (!v) return;
                        const next = v as CatalogueSort;
                        setCatalogueSort(next);
                        writeCatalogueSort(next);
                      }}
                    />

                    <div
                      className="cat-view-switch"
                      role="group"
                      aria-label="Catalogue layout"
                    >
                      <Tooltip label="Compact tiles" withArrow>
                        <button
                          type="button"
                          className="cat-view-btn"
                          aria-label="Tile view"
                          aria-pressed={catalogueView === "tiles"}
                          onClick={() => {
                            setCatalogueView("tiles");
                            writeCatalogueView("tiles");
                          }}
                        >
                          <IconGridView size={14} aria-hidden="true" />
                        </button>
                      </Tooltip>
                      <Tooltip label="Dense list" withArrow>
                        <button
                          type="button"
                          className="cat-view-btn"
                          aria-label="List view"
                          aria-pressed={catalogueView === "list"}
                          onClick={() => {
                            setCatalogueView("list");
                            writeCatalogueView("list");
                          }}
                        >
                          <IconListView size={14} aria-hidden="true" />
                        </button>
                      </Tooltip>
                    </div>

                    <Tooltip
                      label={
                        refreshBlockReason ||
                        (checkedAt
                          ? `Last checked ${relativeTime(checkedAt)}`
                          : "Download latest catalogue from cluster master")
                      }
                      withArrow
                    >
                      <Box component="span" style={{ display: "inline-flex" }}>
                        <Button
                          size="xs"
                          variant="light"
                          color="nexBlue"
                          loading={catalogueRefreshing}
                          disabled={refreshDisabled}
                          leftSection={<IconRefresh size={14} aria-hidden="true" />}
                          onClick={() => void handleRefreshCatalogue()}
                        >
                          Refresh catalogue
                        </Button>
                      </Box>
                    </Tooltip>
                  </div>
                </div>

                {activeCatalogueError && (
                  <EmptyOrStaleState
                    variant="error"
                    compact
                    title="Could not read application catalogue"
                    description={activeCatalogueError}
                    actionLabel="Retry"
                    onAction={() =>
                      effectiveCatalogueCluster &&
                      void ctx.apps?.loadCatalogue(effectiveCatalogueCluster.id)
                    }
                  />
                )}

                {/* Tactile Category Pill Rail */}
                {catalogueCategories.length > 0 && (
                  <div
                    className="cat-rail"
                    role="group"
                    aria-label="Filter catalogue by category"
                  >
                    <button
                      type="button"
                      className="cat-pill"
                      aria-pressed={catalogueCategory === "all"}
                      onClick={() => setCatalogueCategory("all")}
                    >
                      <span>All</span>
                      <span className="cat-pill-count">
                        {activeCatalogue?.entries.length ?? 0}
                      </span>
                    </button>
                    {catalogueCategories.map(([cat, count]) => (
                      <button
                        key={cat}
                        type="button"
                        className="cat-pill"
                        aria-pressed={catalogueCategory === cat}
                        onClick={() => setCatalogueCategory(cat)}
                      >
                        <span>{formatCategoryLabel(cat)}</span>
                        <span className="cat-pill-count">{count}</span>
                      </button>
                    ))}
                  </div>
                )}

                {!activeCatalogue && !activeCatalogueError ? (
                  <EmptyOrStaleState
                    variant="loading"
                    title="Loading application catalogue…"
                    description="Reading curated packages from the cluster master."
                  />
                ) : !activeCatalogue && activeCatalogueError ? null : filteredCatalogue.length === 0 && filteredSets.length === 0 ? (
                  <EmptyOrStaleState
                    variant="empty"
                    title="No catalogue packages match this filter"
                    description="Clear the search query or switch back to All categories."
                    actionLabel="Reset filters"
                    onAction={() => {
                      setCatalogueCategory("all");
                      setCatalogueStateFilter("all");
                      setCatalogueSearch("");
                    }}
                  />
                ) : (
                  <>
                    {/* Catalogue App Sets (Concentric Tray) */}
                    {filteredSets.length > 0 && effectiveCataloguePage === 1 && (
                      <section className="cat-sets-frame" aria-label="App sets">
                        <div className="cat-sets-head">
                          <Group gap={7} align="center">
                            <IconCatalogue
                              size={14}
                              aria-hidden="true"
                            />
                            <Text size="xs" fw={700}>
                              App sets
                            </Text>
                            <span className="cat-count-chip">{filteredSets.length}</span>
                          </Group>
                          <Text size="11.5px" c="dimmed">
                            Bundles installed together with shared cluster folders
                          </Text>
                        </div>

                        <div className="cat-sets-grid">
                          {filteredSets.map(({ set: bundle, members }) => {
                            const allInstalled = members.every(
                              (m) => entryInstallsOf(m).length > 0
                            );
                            const installedCount = members.filter(
                              (m) => entryInstallsOf(m).length > 0
                            ).length;

                            return (
                              <article
                                key={`${bundle.catalogue_id}:${bundle.id}`}
                                className="cat-set-tile"
                              >
                                <Stack gap={6}>
                                  <Group
                                    justify="space-between"
                                    align="flex-start"
                                    gap="xs"
                                    wrap="nowrap"
                                  >
                                    <Box style={{ minWidth: 0 }}>
                                      <Group gap={6} wrap="wrap" align="center">
                                        <Text size="13px" fw={650} lh={1.25}>
                                          {bundle.name}
                                        </Text>
                                        <span className="cat-count-chip">
                                          {members.length} {members.length === 1 ? "app" : "apps"}
                                        </span>
                                      </Group>
                                      {bundle.folders && bundle.folders.length > 0 && (
                                        <Text size="11px" mt={2} c="dimmed" truncate>
                                          Shares{" "}
                                          {bundle.folders
                                            .map((f) => f.label.toLowerCase())
                                            .join(" and ")}
                                        </Text>
                                      )}
                                    </Box>

                                    {allInstalled ? (
                                      <span className="cat-status-pill" data-tone="ok">
                                        <span className="cat-status-dot" aria-hidden="true" />
                                        All installed
                                      </span>
                                    ) : (
                                      <Tooltip
                                        label={clusterInstallBlockReason}
                                        disabled={!clusterInstallBlockReason}
                                        withArrow
                                      >
                                        <Box component="span" style={{ display: "inline-flex" }}>
                                          <Button
                                            size="compact-xs"
                                            variant="light"
                                            color="nexBlue"
                                            aria-label={`Install set ${bundle.name}`}
                                            disabled={Boolean(clusterInstallBlockReason)}
                                            leftSection={
                                              <IconDownload size={14} aria-hidden="true" />
                                            }
                                            onClick={() =>
                                              effectiveCatalogueCluster &&
                                              handleStartSetInstall(
                                                effectiveCatalogueCluster,
                                                bundle
                                              )
                                            }
                                          >
                                            Install set…
                                          </Button>
                                        </Box>
                                      </Tooltip>
                                    )}
                                  </Group>

                                  {bundle.summary && (
                                    <Text size="11.5px" lh={1.4} lineClamp={2} c="dimmed">
                                      {bundle.summary}
                                    </Text>
                                  )}

                                  <Group gap={5} wrap="wrap" mt={1}>
                                    {members.map((member) => {
                                      const isIn = entryInstallsOf(member).length > 0;
                                      return (
                                        <button
                                          type="button"
                                          key={member.app_id}
                                          className="cat-member-chip"
                                          onClick={() => {
                                            if (!effectiveCatalogueCluster) return;
                                            setDetailEntryTarget({
                                              cluster: effectiveCatalogueCluster,
                                              entry: member,
                                            });
                                          }}
                                        >
                                          <AppIconPlate
                                            src={entryLogo(member)}
                                            name={member.name}
                                            id={member.app_id}
                                            size={20}
                                            borderless
                                          />
                                          <span>{member.name}</span>
                                          {isIn && (
                                            <IconSuccess
                                              size={12}
                                              role="img"
                                              aria-label="Installed"
                                            />
                                          )}
                                        </button>
                                      );
                                    })}
                                    {installedCount > 0 && !allInstalled && (
                                      <Text size="11px" c="dimmed" ml={2}>
                                        {installedCount}/{members.length} installed
                                      </Text>
                                    )}
                                  </Group>
                                </Stack>
                              </article>
                            );
                          })}
                        </div>
                      </section>
                    )}

                    {/* Section Header & Result Count */}
                    {filteredCatalogue.length > 0 && (
                      <div className="cat-section-bar">
                        <Group gap={7} align="center">
                          <Text size="xs" fw={700}>
                            {catalogueCategory === "all"
                              ? "All packages"
                              : formatCategoryLabel(catalogueCategory)}
                          </Text>
                          <span className="cat-count-chip">{filteredCatalogue.length}</span>
                          {totalCataloguePages > 1 && (
                            <Text size="11px" c="dimmed">
                              Showing {pageStart}–{pageEnd}
                            </Text>
                          )}
                          {checkedAt && (
                            <Text size="11px" c="dimmed" visibleFrom="sm">
                              · Checked {relativeTime(checkedAt)}
                            </Text>
                          )}
                        </Group>
                        {hasActiveCatFilter && (
                          <Button
                            size="compact-xs"
                            variant="subtle"
                            color="gray"
                            onClick={() => {
                              setCatalogueCategory("all");
                              setCatalogueStateFilter("all");
                              setCatalogueSearch("");
                            }}
                          >
                            Reset filters
                          </Button>
                        )}
                      </div>
                    )}

                    {/* Packages: Compact Multi-Column Tile Wall or Dense List */}
                    {filteredCatalogue.length > 0 &&
                      (catalogueView === "tiles" ? (
                        <div className="cat-grid">
                          {pagedCatalogue.map((item) => {
                            const installs = entryInstallsOf(item);
                            const hasUpdate = installs.some((a) => a.update_digest);
                            const catLabel = formatCategoryLabel(item.category);
                            const versionLabel =
                              item.version && item.version.toLowerCase() !== "latest"
                                ? `v${item.version}`
                                : "";
                            const itemBlockReason =
                              clusterInstallBlockReason || item.incompatible || "";
                            const statusPill = hasUpdate
                              ? { tone: "update" as const, label: "Update" }
                              : installs.length > 0
                                ? { tone: "ok" as const, label: "Installed" }
                                : item.incompatible
                                  ? { tone: "warn" as const, label: "Incompatible" }
                                  : null;

                            return (
                              <article
                                key={`${item.catalogue_id}:${item.app_id}`}
                                className="cat-tile"
                              >
                                <button
                                  type="button"
                                  className="cat-tile-body"
                                  aria-label={`View details for ${item.name}`}
                                  onClick={() =>
                                    effectiveCatalogueCluster &&
                                    setDetailEntryTarget({
                                      cluster: effectiveCatalogueCluster,
                                      entry: item,
                                    })
                                  }
                                >
                                  <span className="cat-tile-top">
                                    <AppIconPlate
                                      src={entryLogo(item)}
                                      name={item.name}
                                      id={item.app_id}
                                      size={36}
                                      borderless
                                    />
                                    <span className="cat-tile-heading">
                                      <span className="cat-tile-title-row">
                                        <span className="cat-tile-name">{item.name}</span>
                                        {statusPill && (
                                          <span
                                            className="cat-status-pill"
                                            data-tone={statusPill.tone}
                                          >
                                            <span
                                              className="cat-status-dot"
                                              aria-hidden="true"
                                            />
                                            {statusPill.label}
                                          </span>
                                        )}
                                      </span>
                                      <span className="cat-tile-meta">
                                        <span className="cat-tile-cat">{catLabel}</span>
                                        {versionLabel && (
                                          <>
                                            <span aria-hidden="true">·</span>
                                            <span className="cat-tile-ver">
                                              {versionLabel}
                                            </span>
                                          </>
                                        )}
                                      </span>
                                    </span>
                                  </span>

                                  <span className="cat-tile-summary">{item.summary}</span>
                                  {item.incompatible && (
                                    <span className="cat-tile-warn" title={item.incompatible}>
                                      {item.incompatible}
                                    </span>
                                  )}
                                </button>

                                <div className="cat-tile-foot">
                                  <span
                                    className="cat-tile-foot-meta"
                                    title={item.license || item.publisher || undefined}
                                  >
                                    {item.license || item.publisher || ""}
                                  </span>

                                  {installs.length > 0 ? (
                                    <Button
                                      size="compact-xs"
                                      variant={hasUpdate ? "light" : "default"}
                                      color={hasUpdate ? "violet" : undefined}
                                      aria-label={`Inspect ${item.name}`}
                                      onClick={() =>
                                        effectiveCatalogueCluster &&
                                        onOpenDrawer({
                                          kind: "app",
                                          id: installs[0].application.id,
                                          clusterID: effectiveCatalogueCluster.id,
                                        })
                                      }
                                    >
                                      Inspect
                                    </Button>
                                  ) : (
                                    <Tooltip
                                      label={itemBlockReason}
                                      disabled={!itemBlockReason}
                                      withArrow
                                    >
                                      <Box component="span" style={{ display: "inline-flex" }}>
                                        <Button
                                          size="compact-xs"
                                          variant="light"
                                          color="nexBlue"
                                          aria-label={`Install ${item.name}`}
                                          disabled={Boolean(itemBlockReason)}
                                          leftSection={
                                            <IconDownload size={14} aria-hidden="true" />
                                          }
                                          onClick={() =>
                                            effectiveCatalogueCluster &&
                                            handleStartCatalogueInstall(
                                              effectiveCatalogueCluster.id,
                                              item
                                            )
                                          }
                                        >
                                          Install
                                        </Button>
                                      </Box>
                                    </Tooltip>
                                  )}
                                </div>
                              </article>
                            );
                          })}
                        </div>
                      ) : (
                        <div className="cat-list-panel">
                          {pagedCatalogue.map((item) => {
                            const installs = entryInstallsOf(item);
                            const hasUpdate = installs.some((a) => a.update_digest);
                            const catLabel = formatCategoryLabel(item.category);
                            const versionLabel =
                              item.version && item.version.toLowerCase() !== "latest"
                                ? `v${item.version}`
                                : "";
                            const itemBlockReason =
                              clusterInstallBlockReason || item.incompatible || "";
                            const statusPill = hasUpdate
                              ? { tone: "update" as const, label: "Update" }
                              : installs.length > 0
                                ? { tone: "ok" as const, label: "Installed" }
                                : item.incompatible
                                  ? { tone: "warn" as const, label: "Incompatible" }
                                  : null;

                            return (
                              <div
                                key={`${item.catalogue_id}:${item.app_id}`}
                                className="cat-list-row"
                              >
                                <button
                                  type="button"
                                  className="cat-list-trigger"
                                  aria-label={`View details for ${item.name}`}
                                  onClick={() =>
                                    effectiveCatalogueCluster &&
                                    setDetailEntryTarget({
                                      cluster: effectiveCatalogueCluster,
                                      entry: item,
                                    })
                                  }
                                >
                                  <AppIconPlate
                                    src={entryLogo(item)}
                                    name={item.name}
                                    id={item.app_id}
                                    size={28}
                                    borderless
                                  />
                                  <span className="cat-tile-heading">
                                    <span className="cat-tile-title-row">
                                      <span className="cat-tile-name">{item.name}</span>
                                      {statusPill && (
                                        <span
                                          className="cat-status-pill"
                                          data-tone={statusPill.tone}
                                        >
                                          <span
                                            className="cat-status-dot"
                                            aria-hidden="true"
                                          />
                                          {statusPill.label}
                                        </span>
                                      )}
                                    </span>
                                    <span className="cat-tile-meta">
                                      <span className="cat-tile-cat">{catLabel}</span>
                                      {versionLabel && (
                                        <>
                                          <span aria-hidden="true">·</span>
                                          <span className="cat-tile-ver">
                                            {versionLabel}
                                          </span>
                                        </>
                                      )}
                                    </span>
                                    {item.incompatible && (
                                      <span className="cat-tile-warn" title={item.incompatible}>
                                        {item.incompatible}
                                      </span>
                                    )}
                                  </span>
                                  <span
                                    className="cat-list-summary"
                                    title={item.summary}
                                  >
                                    {item.summary}
                                  </span>
                                  <span className="cat-list-license">
                                    {item.license || ""}
                                  </span>
                                </button>

                                {installs.length > 0 ? (
                                  <Button
                                    size="compact-xs"
                                    variant={hasUpdate ? "light" : "default"}
                                    color={hasUpdate ? "violet" : undefined}
                                    aria-label={`Inspect ${item.name}`}
                                    onClick={() =>
                                      effectiveCatalogueCluster &&
                                      onOpenDrawer({
                                        kind: "app",
                                        id: installs[0].application.id,
                                        clusterID: effectiveCatalogueCluster.id,
                                      })
                                    }
                                  >
                                    Inspect
                                  </Button>
                                ) : (
                                  <Tooltip
                                    label={itemBlockReason}
                                    disabled={!itemBlockReason}
                                    withArrow
                                  >
                                    <Box component="span" style={{ display: "inline-flex" }}>
                                      <Button
                                        size="compact-xs"
                                        variant="light"
                                        color="nexBlue"
                                        aria-label={`Install ${item.name}`}
                                        disabled={Boolean(itemBlockReason)}
                                        leftSection={
                                          <IconDownload size={14} aria-hidden="true" />
                                        }
                                        onClick={() =>
                                          effectiveCatalogueCluster &&
                                          handleStartCatalogueInstall(
                                            effectiveCatalogueCluster.id,
                                            item
                                          )
                                        }
                                      >
                                        Install
                                      </Button>
                                    </Box>
                                  </Tooltip>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      ))}

                    {totalCataloguePages > 1 && (
                      <Group justify="center" mt="xs">
                        <Pagination
                          size="sm"
                          color="nexBlue"
                          total={totalCataloguePages}
                          value={effectiveCataloguePage}
                          onChange={setCataloguePage}
                        />
                      </Group>
                    )}
                  </>
                )}
              </div>
            );
          })()
      ) : (
          <Stack gap="md">
            {runtimeError && (
              <InlineAlert
                tone="error"
                withCloseButton
                onClose={() => setRuntimeError("")}
              >
                {runtimeError}
              </InlineAlert>
            )}

            {/* Available Application Updates */}
            <Card className="nex-card" padding="md" radius="md">
              <Group justify="space-between" mb="sm" wrap="wrap" gap="xs">
                <Box>
                  <Text size="sm" fw={700}>
                    Available application updates ({updatableApps.length})
                  </Text>
                  <Text size="xs" c="dimmed">
                    Core checks catalogue packages and container registries for newer releases.
                  </Text>
                </Box>
                <Button
                  size="xs"
                  variant="light"
                  color="nexBlue"
                  loading={checkingUpdates}
                  disabled={!canManageAny || ctx.unavailable || !anySwarmEnabled}
                  leftSection={<IconRefresh size={14} />}
                  onClick={() => void handleCheckAllUpdates()}
                >
                  Check for updates
                </Button>
              </Group>

              {updatableApps.length === 0 ? (
                <Text size="xs" c="dimmed">
                  All installed applications are running the latest versions reported by Core.
                </Text>
              ) : (
                <Table.ScrollContainer minWidth={620}>
                  <Table className="nex-table" highlightOnHover>
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>Application</Table.Th>
                        <Table.Th>Cluster</Table.Th>
                        <Table.Th>Version</Table.Th>
                        <Table.Th>Release notes</Table.Th>
                        <Table.Th ta="right">Action</Table.Th>
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {updatableApps.map(({ cluster, report, app }) => {
                        const entry = findEntry(
                          ctx.apps?.catalogues[cluster.id],
                          app.application.source
                        );
                        const canMng = allows(ctx.access, "app.manage", {
                          cluster_id: cluster.id,
                          site_id: cluster.site_id,
                        });
                        const blocked = Boolean(appChangeBlock(app, report, ctx.unavailable));
                        const logo = appLogo(
                          app.application,
                          ctx.apps?.catalogues[cluster.id],
                          cluster.id
                        );
                        return (
                          <Table.Tr key={`${cluster.id}:${app.application.id}`}>
                            <Table.Td>
                              <Group gap="xs" wrap="nowrap">
                                <AppIconPlate
                                  src={logo}
                                  name={app.application.settings.name}
                                  id={app.application.id}
                                  size={28}
                                />
                                <Text size="xs" fw={600}>
                                  {app.application.settings.name}
                                </Text>
                              </Group>
                            </Table.Td>
                            <Table.Td>
                              <Text size="xs">{cluster.name}</Text>
                            </Table.Td>
                            <Table.Td>
                              <Text size="xs" ff="monospace">
                                {app.application.source.version || "Current"} →{" "}
                                <strong>
                                  {app.update_images
                                    ? "Newer image"
                                    : app.update_version || "Newer package"}
                                </strong>
                              </Text>
                            </Table.Td>
                            <Table.Td>
                              {entry?.release_notes_url &&
                              /^https?:\/\/[^\s]+$/i.test(entry.release_notes_url) ? (
                                <Anchor
                                  href={entry.release_notes_url}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  size="xs"
                                >
                                  Release notes
                                </Anchor>
                              ) : (
                                <Text size="xs" c="dimmed">
                                  -
                                </Text>
                              )}
                            </Table.Td>
                            <Table.Td ta="right">
                              <Button
                                size="compact-xs"
                                color="nexBlue"
                                disabled={!canMng || blocked}
                                leftSection={<IconAppUpdate size={14} aria-hidden="true" />}
                                onClick={() =>
                                  setUpdateModalTarget({ clusterID: cluster.id, app })
                                }
                              >
                                Update…
                              </Button>
                            </Table.Td>
                          </Table.Tr>
                        );
                      })}
                    </Table.Tbody>
                  </Table>
                </Table.ScrollContainer>
              )}
            </Card>

            {/* Uneven Copies / Rebalance */}
            {unevenApps.length > 0 && (
              <Card className="nex-card" padding="md" radius="md">
                <Text size="sm" fw={700} mb="xs">
                  Uneven replicas ({unevenApps.length})
                </Text>
                <Stack gap="xs">
                  {unevenApps.map(({ cluster, app }) => {
                    const canOp =
                      allows(ctx.access, "app.operate", {
                        cluster_id: cluster.id,
                        site_id: cluster.site_id,
                      });
                    return (
                      <Group
                        key={`${cluster.id}:${app.application.id}`}
                        justify="space-between"
                        wrap="wrap"
                      >
                        <Text size="xs" fw={600}>
                          {app.application.settings.name} ({cluster.name})
                        </Text>
                        <Button
                          size="compact-xs"
                          variant="light"
                          color="orange"
                          disabled={!canOp}
                          leftSection={<IconRebalance size={14} />}
                          onClick={() => void handleRebalanceApp(cluster, app)}
                        >
                          Rebalance
                        </Button>
                      </Group>
                    );
                  })}
                </Stack>
              </Card>
            )}

            {/* Container Image Registries */}
            <Card className="nex-card" padding="md" radius="md">
              <Stack gap="sm">
                <Text size="sm" fw={700}>
                  Container image registries
                </Text>
                <Text size="xs" c="dimmed">
                  Cluster-wide sign-ins for private registries or docker.io rate limits. Passwords
                  live on the cluster master and are never returned to the Controller.
                </Text>

                {scopedClusters.map((c) => {
                  const report = ctx.apps?.reports[c.id];
                  if (!report) return null;
                  const canMng = allows(ctx.access, "app.manage", {
                    cluster_id: c.id,
                    site_id: c.site_id,
                  });
                  const disabled = !canMng || Boolean(appsReportBlock(report, ctx.unavailable));
                  const regs = report.registries ?? [];

                  return (
                    <Paper
                      key={c.id}
                      p="sm"
                      radius="md"
                      className="nex-subtle-box"
                    >
                      <Group justify="space-between" mb="xs" wrap="wrap">
                        <Group gap="xs">
                          <IconKey size={14} />
                          <Text size="xs" fw={700}>
                            {c.name}
                          </Text>
                          <Badge size="xs" variant="light" color="gray">
                            {regs.length} configured
                          </Badge>
                        </Group>
                        <Button
                          size="compact-xs"
                          variant="light"
                          color="nexBlue"
                          disabled={disabled}
                          leftSection={<IconPlus size={12} />}
                          onClick={() => {
                            setRegServer("");
                            setRegUser("");
                            setRegPass("");
                            setRegError("");
                            setRegistryModal({ cluster: c });
                          }}
                        >
                          Add registry
                        </Button>
                      </Group>

                      {regs.length === 0 ? (
                        <Text size="xs" c="dimmed">
                          No registry sign-ins configured. Public images pull anonymously.
                        </Text>
                      ) : (
                        <Table.ScrollContainer minWidth={460}>
                          <Table className="nex-table">
                            <Table.Thead>
                              <Table.Tr>
                                <Table.Th>Registry server</Table.Th>
                                <Table.Th>Username</Table.Th>
                                <Table.Th ta="right">Actions</Table.Th>
                              </Table.Tr>
                            </Table.Thead>
                            <Table.Tbody>
                              {regs.map((r) => (
                                <Table.Tr key={r.server}>
                                  <Table.Td>
                                    <Text size="xs" ff="monospace" fw={600}>
                                      {r.server}
                                    </Text>
                                  </Table.Td>
                                  <Table.Td>
                                    <Text size="xs">{r.username}</Text>
                                  </Table.Td>
                                  <Table.Td ta="right">
                                    <Group gap={6} justify="flex-end">
                                      <Button
                                        size="compact-xs"
                                        variant="subtle"
                                        disabled={disabled}
                                        leftSection={<IconEdit size={14} />}
                                        onClick={() => {
                                          setRegServer(r.server);
                                          setRegUser(r.username);
                                          setRegPass("");
                                          setRegError("");
                                          setRegistryModal({ cluster: c, current: r });
                                        }}
                                      >
                                        Edit
                                      </Button>
                                      <Button
                                        size="compact-xs"
                                        variant="subtle"
                                        color="red"
                                        disabled={disabled}
                                        leftSection={<IconDelete size={14} />}
                                        onClick={() => {
                                          setRuntimeError("");
                                          setRemoveRegTarget({ cluster: c, server: r.server });
                                        }}
                                      >
                                        Remove
                                      </Button>
                                    </Group>
                                  </Table.Td>
                                </Table.Tr>
                              ))}
                            </Table.Tbody>
                          </Table>
                        </Table.ScrollContainer>
                      )}
                    </Paper>
                  );
                })}
              </Stack>
            </Card>

            {/* Docker Swarm Hosts Readiness Table */}
            <Card className="nex-card" padding="md" radius="md">
              <Text size="sm" fw={700} mb={4}>
                App hosts
              </Text>
              <Text size="xs" c="dimmed" mb="sm">
                Enable or disable the application runtime on each Nex Core host. Turning
                a host off drains share-backed apps elsewhere and stops apps pinned to local disk.
              </Text>

              {scopedClusters.map((c) => {
                const report = ctx.apps?.reports[c.id];
                const stale = Boolean(appsReportBlock(report, ctx.unavailable));
                const canMng = allows(ctx.access, "app.manage", {
                  cluster_id: c.id,
                  site_id: c.site_id,
                });
                const clusterHosts = ctx.data.hosts
                  .filter((h) => h.cluster_id === c.id && !h.revoked)
                  .sort((a, b) => a.hostname.localeCompare(b.hostname));

                return (
                  <Box key={c.id} mb="md">
                    <Text size="xs" fw={700} mb="xs">
                      {c.name}
                    </Text>
                    {!report ? (
                      <Text size="xs" c="dimmed">
                        Waiting for cluster report…
                      </Text>
                    ) : (
                      <Table.ScrollContainer minWidth={640}>
                        <Table className="nex-table" highlightOnHover>
                          <Table.Thead>
                            <Table.Tr>
                              <Table.Th>Host</Table.Th>
                              <Table.Th>Service state</Table.Th>
                              <Table.Th>Running copies</Table.Th>
                              <Table.Th>Apps memory / cap</Table.Th>
                              <Table.Th ta="right">Run applications</Table.Th>
                            </Table.Tr>
                          </Table.Thead>
                          <Table.Tbody>
                            {clusterHosts.map((h) => {
                              const status = report.hosts.find((x) => x.host_id === h.id);
                              const node = status ? nodeState(status) : null;
                              const engineUnknown = status?.node === "unknown";
                              const problem = status?.error || (engineUnknown ? report.detail : "");
                              const carried = copiesOnHost(report, h.id);
                              const copyTotal = carried.reduce((sum, x) => sum + x.copies, 0);
                              const hostUsageEntry = combinedUsage[h.id];
                              const usedMem =
                                status?.enabled && hostUsageEntry && "usage" in hostUsageEntry
                                  ? hostUsageEntry.usage.containers.reduce(
                                      (sum, ct) => sum + (ct.memory_used_bytes ?? 0),
                                      0
                                    )
                                  : null;
                              const capMem = appsMemoryCap(h.inventory?.memory_bytes);
                              const busy = hostFlipBusy === `${c.id}:${h.id}`;

                              return (
                                <Table.Tr key={h.id}>
                                  <Table.Td>
                                    <Group gap={6}>
                                      <IconHosts size={14} />
                                      <Text size="xs" fw={600}>
                                        {h.hostname}
                                      </Text>
                                      {status?.manager && (
                                        <Badge size="xs" variant="light" color="nexBlue">
                                          Manager
                                        </Badge>
                                      )}
                                    </Group>
                                    {problem && (
                                      <Text size="11px" c="red">
                                        {problem}
                                      </Text>
                                    )}
                                  </Table.Td>
                                  <Table.Td>
                                    <StatusBadge
                                      status={stale || !status ? "unknown" : status.node}
                                      label={stale || !node ? "Unknown" : node.label}
                                      size="xs"
                                    />
                                  </Table.Td>
                                  <Table.Td>
                                    <Text size="xs">
                                      {stale || (engineUnknown && copyTotal === 0)
                                        ? "Unknown"
                                        : copyTotal > 0
                                          ? `${copyTotal} (${carried.map((x) => x.name).join(", ")})`
                                          : "None"}
                                    </Text>
                                  </Table.Td>
                                  <Table.Td>
                                    <Text size="xs" ff="monospace">
                                      {usedMem == null
                                        ? "-"
                                        : capMem
                                          ? `${formatBytes(usedMem)} / ${formatBytes(capMem)}`
                                          : formatBytes(usedMem)}
                                    </Text>
                                  </Table.Td>
                                  <Table.Td ta="right">
                                    <Group justify="flex-end">
                                      <Switch
                                        size="sm"
                                        color="nexBlue"
                                        checked={Boolean(status?.enabled)}
                                        disabled={!canMng || stale || !status || busy}
                                        aria-label={`Run applications on ${h.hostname}`}
                                        onChange={(e) => {
                                          const nextOn = e.currentTarget.checked;
                                          if (nextOn) {
                                            void handleFlipSwarmHost(c, h.id, true);
                                          } else {
                                            setRuntimeError("");
                                            setConfirmHostOff({
                                              cluster: c,
                                              hostID: h.id,
                                              hostname: h.hostname,
                                              generation: report.generation,
                                              stops: stopsWhenOff(report, h.id),
                                            });
                                          }
                                        }}
                                      />
                                    </Group>
                                  </Table.Td>
                                </Table.Tr>
                              );
                            })}
                          </Table.Tbody>
                        </Table>
                      </Table.ScrollContainer>
                    )}
                  </Box>
                );
              })}
            </Card>
          </Stack>
      )}

      <AppInstallModal
        opened={Boolean(installModalMode)}
        mode={installModalMode}
        ctx={ctx}
        availableClusters={manageableClusters}
        onClose={() => setInstallModalMode(null)}
        onNotify={onNotify}
        onInspectApp={(cID, appID) => onOpenDrawer({ kind: "app", id: appID, clusterID: cID })}
      />

      <AppSetInstallModal
        opened={Boolean(installSetTarget)}
        set={installSetTarget?.set ?? null}
        cluster={installSetTarget?.cluster ?? null}
        ctx={ctx}
        onClose={() => setInstallSetTarget(null)}
        onNotify={onNotify}
        onInstallSingle={(cID, entry) => handleStartCatalogueInstall(cID, entry)}
        onSuccess={() => onSwitchTab("list")}
      />

      <CatalogueEntryModal
        opened={Boolean(detailEntryTarget)}
        cluster={detailEntryTarget?.cluster ?? null}
        entry={detailEntryTarget?.entry ?? null}
        ctx={ctx}
        onClose={() => setDetailEntryTarget(null)}
        onInstall={(cID, entry) => handleStartCatalogueInstall(cID, entry)}
        onInspectApp={(cID, appID) => onOpenDrawer({ kind: "app", id: appID, clusterID: cID })}
        onReinstallKept={(cID, kept) =>
          setInstallModalMode({ kind: "reinstall", clusterID: cID, kept })
        }
        onClearKept={(cID, kept, removedAt, clusterName) =>
          setClearKeptTarget({ clusterID: cID, clusterName, application: kept, removedAt })
        }
        onSelectEntry={(nextEntry) =>
          setDetailEntryTarget((prev) => (prev ? { ...prev, entry: nextEntry } : prev))
        }
        onConfigureHosts={() => onSwitchTab("runtime")}
      />

      <ClearKeptAppModal
        target={clearKeptTarget}
        ctx={ctx}
        onClose={() => setClearKeptTarget(null)}
        onNotify={onNotify}
      />

      <AppUpdateModal
        opened={Boolean(updateModalTarget)}
        clusterID={updateModalTarget?.clusterID ?? ""}
        app={updateModalTarget?.app ?? null}
        entry={
          updateModalTarget
            ? findEntry(
                ctx.apps?.catalogues[updateModalTarget.clusterID],
                updateModalTarget.app.application.source
              )
            : undefined
        }
        ctx={ctx}
        onClose={() => setUpdateModalTarget(null)}
        onNotify={onNotify}
      />

      {/* Third-party catalogue trust prompt */}
      <Modal
        opened={Boolean(trustAsk)}
        onClose={() => setTrustAsk(null)}
        centered
        size="md"
        radius="md"
        title={`Install from ${trustAsk?.sourceName ?? "catalogue"}?`}
      >
        <Stack gap="md">
          <InlineAlert tone="warn">
            <Text size="xs">
              <strong>{trustAsk?.sourceName}</strong> is not the official Nex catalogue. Nex Core
              reads packages from this source as published without reviewing them. Continue only if
              you trust its publisher.
            </Text>
          </InlineAlert>
          <Group justify="flex-end" gap="xs">
            <Button size="xs" variant="default" onClick={() => setTrustAsk(null)}>
              Cancel
            </Button>
            <Button
              size="xs"
              color="nexBlue"
              onClick={() => {
                if (!trustAsk) return;
                if (trustAsk.kind === "entry") {
                  writeTrustedCatalogue(trustAsk.entry.catalogue_id);
                  const { clusterID: targetCID, entry } = trustAsk;
                  setTrustAsk(null);
                  setInstallModalMode({
                    kind: "install",
                    clusterID: targetCID,
                    entry,
                    defaultHostID: initialCatalogueHostID || undefined,
                  });
                } else {
                  writeTrustedCatalogue(trustAsk.set.catalogue_id);
                  const { cluster: targetCluster, set } = trustAsk;
                  setTrustAsk(null);
                  setInstallSetTarget({ cluster: targetCluster, set });
                }
              }}
            >
              Trust &amp; continue
            </Button>
          </Group>
        </Stack>
      </Modal>

      {/* Confirm turning Swarm off on a host */}
      <Modal
        opened={Boolean(confirmHostOff)}
        onClose={hostFlipBusy ? () => {} : () => setConfirmHostOff(null)}
        closeOnEscape={!hostFlipBusy}
        closeOnClickOutside={!hostFlipBusy}
        withCloseButton={!hostFlipBusy}
        centered
        size="md"
        radius="md"
        title={`Disable applications on ${confirmHostOff?.hostname ?? "host"}?`}
      >
        <Stack gap="md">
          <Text size="sm">
            {confirmHostOff?.stops.length
              ? `The following applications keep folders on this host's local disk and will stop: ${confirmHostOff.stops.join(", ")}.`
              : "Applications running on this host with shared storage will reschedule onto other ready app hosts."}
          </Text>
          {runtimeError && <InlineAlert tone="error">{runtimeError}</InlineAlert>}
          <Group justify="flex-end" gap="xs">
            <Button size="xs" variant="default" disabled={!!hostFlipBusy} onClick={() => setConfirmHostOff(null)}>
              Cancel
            </Button>
            <Button
              size="xs"
              color="red"
              loading={Boolean(hostFlipBusy)}
              onClick={() =>
                confirmHostOff &&
                void handleFlipSwarmHost(confirmHostOff.cluster, confirmHostOff.hostID, false)
              }
            >
              Turn off applications
            </Button>
          </Group>
        </Stack>
      </Modal>

      <Modal
        opened={Boolean(registryModal)}
        onClose={regBusy ? () => {} : () => setRegistryModal(null)}
        centered
        size="md"
        radius="md"
        title={
          registryModal?.current
            ? `Edit registry sign-in: ${registryModal.current.server}`
            : `Add container registry (${registryModal?.cluster.name ?? ""})`
        }
      >
        <Stack gap="sm">
          {regError && (
            <InlineAlert tone="error">
              {regError}
            </InlineAlert>
          )}
          {!registryModal?.current && (
            <TextInput
              label="Registry server"
              required
              placeholder="registry.example.com:5000 or docker.io"
              value={regServer}
              onChange={(e) => setRegServer(e.currentTarget.value)}
            />
          )}
          <TextInput
            label="Username"
            required
            value={regUser}
            onChange={(e) => setRegUser(e.currentTarget.value)}
          />
          <PasswordInput
            label="Password or access token"
            required={!registryModal?.current}
            placeholder={
              registryModal?.current ? "Leave blank to keep existing password" : "Enter token"
            }
            autoComplete="new-password"
            value={regPass}
            onChange={(e) => setRegPass(e.currentTarget.value)}
          />
          <Group justify="flex-end" gap="xs" mt="xs">
            <Button
              size="xs"
              variant="default"
              disabled={regBusy}
              onClick={() => setRegistryModal(null)}
            >
              Cancel
            </Button>
            <Button
              size="xs"
              color="nexBlue"
              loading={regBusy}
              onClick={() => void handleSaveRegistry()}
            >
              Save sign-in
            </Button>
          </Group>
        </Stack>
      </Modal>

      {/* Confirm Remove Registry */}
      {removeRegTarget && (
        <ConfirmModal
          opened={Boolean(removeRegTarget)}
          onClose={() => setRemoveRegTarget(null)}
          onConfirm={handleRemoveRegistry}
          title={`Remove registry sign-in for ${removeRegTarget.server}?`}
          description="Applications pick up the change when next restarted or updated; images requiring credentials from this registry will no longer pull until re-added."
          targetName={removeRegTarget.server}
          targetNoun="registry"
          confirmLabel="Remove sign-in"
          confirmColor="red"
          busy={removeRegBusy}
          error={runtimeError}
        />
      )}
    </Stack>
  );
}
