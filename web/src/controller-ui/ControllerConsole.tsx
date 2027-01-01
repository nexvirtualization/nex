// SPDX-License-Identifier: AGPL-3.0-only
// Root Controller console wiring shell layout, routing,
// account/management modals, full-screen console, and domain pages.
import { lazy, Suspense, useEffect, useMemo, useRef, useState } from "react";
import { readPreference, writePreference } from "../dock";
import { sharedAccessExpiry } from "../shared-network";
import type { ShellContext } from "../shell-types";
import type { Permission, Session } from "../types";
import { AppShellLayout } from "./AppShellLayout";
import { EmptyOrStaleState } from "./EmptyOrStaleState";
import type { AttentionCondition, DrawerTarget, ControllerPageProps, RouteId, ToastMessage, ToastTone } from "./page-types";
import {
  AccountSessionModal,
  ManagementModals,
  type ManagementDialogKind,
} from "./pages/AuthViews";
import { OverviewPage } from "./pages/OverviewPage";
import { buildConsoleHash, buildRouteHash, parseControllerRoute } from "./routes";

const LazyWorkloadsPage = lazy(() =>
  import("./pages/workloads").then(m => ({ default: m.WorkloadsPage })),
);
const LazyHostsPage = lazy(() =>
  import("./pages/hosts").then(m => ({ default: m.HostsPage })),
);
const LazyStoragePage = lazy(() =>
  import("./pages/storage").then(m => ({ default: m.StoragePage })),
);
const LazyNetworksPage = lazy(() =>
  import("./pages/networks").then(m => ({ default: m.NetworksPage })),
);
const LazyBackupsPage = lazy(() =>
  import("./pages/backups").then(m => ({ default: m.BackupsPage })),
);
const LazyActivityPage = lazy(() =>
  import("./pages/activity").then(m => ({ default: m.ActivityPage })),
);
const LazySettingsPage = lazy(() =>
  import("./pages/settings").then(m => ({ default: m.SettingsPage })),
);
const LazyConsolePage = lazy(() =>
  import("./pages/ConsolePage").then(m => ({ default: m.ConsolePage })),
);

const CLUSTER_PREF_KEY = "nex.controller.cluster";

const SECTION_LABELS: Record<RouteId, string> = {
  overview: "Cluster overview",
  workloads: "Workloads",
  vms: "Workloads",
  hosts: "Hosts & cluster",
  storage: "Storage",
  networks: "Networks",
  backups: "Backups",
  apps: "Workloads",
  activity: "Activity & settings",
  settings: "Settings",
};

export type ControllerConsoleProps = {
  ctx: ShellContext;
  session: Session;
  hash: string;
  permissions: Permission[];
  colorScheme: "light" | "dark";
  onToggleTheme: () => void;
  onSignOut: () => void;
  runningTasks: number;
  conditionsFor: (clusterID: string) => AttentionCondition[];
  onDismissCondition: (id: string) => void;
  onClearConditions: (clusterID: string) => void;
  error: string;
  actionError: string;
  actionErrorOp: string;
  onDismissActionError: () => void;
  notice: string;
  noticeOp: string;
  noticeTone?: ToastTone;
  onDismissNotice: () => void;
  onRetry: () => void;
  onAction: (run: () => Promise<void>) => Promise<void>;
  managementForm: ManagementDialogKind | null;
  managementTargetID: string;
  onCloseManagement: () => void;
  openVMConsole: (vmID: string) => Promise<string>;
};

// Invalidate memoized network lists and open placement forms when a check ages out between reports.
function useNetworkChecks(ctx: ShellContext) {
  const { networks } = ctx.data;
  const [revision, setRevision] = useState(0);
  const current = useMemo(() => {
    const now = Date.now();
    let next = Infinity;
    const rows = networks.map(n => {
      if (n.kind !== "shared" || !n.member_access) return n;
      const access = n.member_access.filter(a => {
        const expiry = sharedAccessExpiry(a, now);
        if (!expiry) return false;
        next = Math.min(next, expiry);
        return true;
      });
      return access.length === n.member_access.length ? n : { ...n, member_access: access };
    });
    return { rows, next };
  }, [networks, revision]);
  useEffect(() => {
    if (!Number.isFinite(current.next)) return;
    const timer = setTimeout(() => setRevision(r => r + 1), current.next - Date.now() + 1);
    return () => clearTimeout(timer);
  }, [current]);
  const data = useMemo(() => ({ ...ctx.data, networks: current.rows }), [ctx.data, current.rows]);
  return { ...ctx, data };
}

export function ControllerConsole({
  ctx: rawContext,
  session,
  hash,
  permissions,
  colorScheme,
  onToggleTheme,
  onSignOut,
  runningTasks,
  conditionsFor,
  onDismissCondition,
  onClearConditions,
  error,
  actionError,
  actionErrorOp,
  onDismissActionError,
  notice,
  noticeOp,
  noticeTone,
  onDismissNotice,
  onRetry,
  onAction,
  managementForm,
  managementTargetID,
  onCloseManagement,
  openVMConsole,
}: ControllerConsoleProps) {
  const ctx = useNetworkChecks(rawContext);
  const [searchQuery, setSearchQuery] = useState("");
  const [accountOpen, setAccountOpen] = useState(false);

  const parsed = useMemo(() => parseControllerRoute(hash), [hash]);

  const [savedClusterID, setSavedClusterID] = useState(() => readPreference(CLUSTER_PREF_KEY) || "*");
  const pendingClusterRoute = useRef("");
  const routeClusterID = parsed.params.get("cluster");

  // Sync URL cluster param when present and validate against live clusters.
  const effectiveClusterID = useMemo(() => {
    const candidate = routeClusterID || savedClusterID;
    if (!candidate || candidate === "*") return "*";
    if (ctx.data.clusters.some(c => c.id === candidate)) return candidate;
    return ctx.data.clusters.length === 1 ? ctx.data.clusters[0].id : "*";
  }, [routeClusterID, savedClusterID, ctx.data.clusters]);

  useEffect(() => {
    const selected = pendingClusterRoute.current === hash.replace(/^#/, "");
    pendingClusterRoute.current = "";
    if (selected && routeClusterID) {
      setSavedClusterID(routeClusterID);
      writePreference(CLUSTER_PREF_KEY, routeClusterID);
    }
  }, [hash, routeClusterID]);

  const handleSelectCluster = (next: string) => {
    const nextHash = buildRouteHash(parsed.route, {
      cluster: next || "*",
      tab: parsed.drawer && !parsed.params.has("drawerTab") ? undefined : parsed.params.get("tab") || undefined,
      section: parsed.route === "settings" ? parsed.params.get("section") || undefined : undefined,
    });
    pendingClusterRoute.current = nextHash === location.hash ? "" : nextHash.slice(1);
    location.hash = nextHash;
  };

  const handleNavigate = (route: RouteId, params?: Record<string, string>) => {
    const merged: Record<string, string | undefined> = { ...params };
    if (!merged.cluster && effectiveClusterID !== "*") {
      merged.cluster = effectiveClusterID;
    }
    location.hash = buildRouteHash(route, merged);
  };

  const handleOpenDrawer = (target: DrawerTarget | null) => {
    const nextParams: Record<string, string | undefined> = {};
    parsed.params.forEach((value, name) => { nextParams[name] = value; });
    for (const param of ["drawer", "drawerKind", "drawerCluster", "drawerTab", "drawerSection"]) delete nextParams[param];
    if (parsed.drawer && !parsed.params.has("drawerTab")) delete nextParams.tab;
    if (parsed.drawer && !parsed.params.has("drawerSection")) delete nextParams.section;
    if (effectiveClusterID !== "*") nextParams.cluster = effectiveClusterID;
    location.hash = buildRouteHash(parsed.route, nextParams, target);
  };

  const handleOpenConsole = (kind: "vm" | "host" | "app", id: string, cid?: string) => {
    location.hash = buildConsoleHash(kind, id, cid || (effectiveClusterID !== "*" ? effectiveClusterID : undefined));
  };

  const handleNotify = (message: string, options?: Omit<ToastMessage, "message">) => {
    ctx.onNotice(message, options?.operationID, options?.done, options?.tone);
  };

  const scopeKey = effectiveClusterID === "*" ? "" : effectiveClusterID;
  const conditions = useMemo(() => conditionsFor(scopeKey), [conditionsFor, scopeKey]);

  const pageProps: ControllerPageProps = {
    ctx,
    clusterID: effectiveClusterID,
    onSelectCluster: handleSelectCluster,
    searchQuery,
    onSearchChange: setSearchQuery,
    route: parsed.route,
    routeParams: parsed.params,
    onNavigate: handleNavigate,
    onNotify: handleNotify,
    onOpenConsole: handleOpenConsole,
    drawerTarget: parsed.drawer,
    onOpenDrawer: handleOpenDrawer,
    conditions,
    onDismissCondition,
    onClearConditions,
  };

  const sectionLabel = parsed.console
    ? `${parsed.console.kind === "vm" ? "VM" : parsed.console.kind === "host" ? "Host" : "Application"} console`
    : SECTION_LABELS[parsed.route] ?? "view";
  const pageFallback = <EmptyOrStaleState variant="loading" title={`Loading ${sectionLabel}…`} />;
  let pageContent = <OverviewPage {...pageProps} />;
  if (parsed.route === "workloads" || parsed.route === "vms" || parsed.route === "apps") {
    pageContent = (
      <Suspense fallback={pageFallback}>
        <LazyWorkloadsPage {...pageProps} />
      </Suspense>
    );
  } else if (parsed.route === "hosts") {
    pageContent = (
      <Suspense fallback={pageFallback}>
        <LazyHostsPage {...pageProps} />
      </Suspense>
    );
  } else if (parsed.route === "storage") {
    pageContent = (
      <Suspense fallback={pageFallback}>
        <LazyStoragePage {...pageProps} />
      </Suspense>
    );
  } else if (parsed.route === "networks") {
    pageContent = (
      <Suspense fallback={pageFallback}>
        <LazyNetworksPage {...pageProps} />
      </Suspense>
    );
  } else if (parsed.route === "backups") {
    pageContent = (
      <Suspense fallback={pageFallback}>
        <LazyBackupsPage {...pageProps} />
      </Suspense>
    );
  } else if (parsed.route === "activity") {
    pageContent = (
      <Suspense fallback={pageFallback}>
        <LazyActivityPage {...pageProps} />
      </Suspense>
    );
  } else if (parsed.route === "settings") {
    pageContent = (
      <Suspense fallback={pageFallback}>
        <LazySettingsPage {...pageProps} />
      </Suspense>
    );
  }

  return (
    <>
      {parsed.console ? (
        <Suspense fallback={pageFallback}>
          <LazyConsolePage
            ctx={ctx}
            kind={parsed.console.kind}
            id={parsed.console.id}
            clusterID={parsed.console.clusterID || (effectiveClusterID !== "*" ? effectiveClusterID : undefined)}
            colorScheme={colorScheme}
            onToggleTheme={onToggleTheme}
            openVMConsole={openVMConsole}
            onBack={() =>
              handleNavigate(
                parsed.console!.kind === "vm"
                  ? "vms"
                  : parsed.console!.kind === "host"
                    ? "hosts"
                    : "apps",
              )
            }
            onNavigate={handleNavigate}
            notice={actionError || notice}
          />
        </Suspense>
      ) : (
        <AppShellLayout
          ctx={ctx}
          session={session}
          route={parsed.route}
          clusterID={effectiveClusterID}
          onSelectCluster={handleSelectCluster}
          searchQuery={searchQuery}
          onSearchChange={setSearchQuery}
          onNavigate={handleNavigate}
          onToggleTheme={onToggleTheme}
          onOpenAccount={() => setAccountOpen(true)}
          runningTasks={runningTasks}
          conditions={conditions}
          onDismissCondition={onDismissCondition}
          onClearConditions={onClearConditions}
          error={error}
          actionError={managementForm ? "" : actionError}
          actionErrorOp={actionErrorOp}
          onDismissActionError={onDismissActionError}
          notice={notice}
          noticeOp={noticeOp}
          noticeTone={noticeTone}
          onDismissNotice={onDismissNotice}
          onRetry={onRetry}
        >
          {pageContent}
        </AppShellLayout>
      )}

      <AccountSessionModal
        opened={accountOpen}
        onClose={() => setAccountOpen(false)}
        session={session}
        permissions={permissions}
        busy={ctx.busy}
        onSignOut={() => {
          setAccountOpen(false);
          onSignOut();
        }}
        onNavigateSettings={section => {
          setAccountOpen(false);
          handleNavigate("settings", { section });
        }}
      />

      <ManagementModals
        form={managementForm}
        targetID={managementTargetID}
        data={ctx.data}
        access={ctx.access}
        api={ctx.api}
        busy={ctx.busy}
        loading={ctx.loading}
        unavailable={ctx.unavailable}
        actionError={actionError}
        onAction={onAction}
        onClose={onCloseManagement}
        onReload={ctx.reload}
        onNotice={ctx.onNotice}
        onNavigate={handleNavigate}
      />
    </>
  );
}
