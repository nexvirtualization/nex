// SPDX-License-Identifier: AGPL-3.0-only
// The Controller shell handles site and cluster selection and the global search shortcut (/).
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  ActionIcon,
  Alert,
  Avatar,
  Badge,
  Box,
  Button,
  Drawer,
  Group,
  Menu,
  Notification,
  Popover,
  Portal,
  ScrollArea,
  Stack,
  Text,
  TextInput,
  Tooltip,
  UnstyledButton,
  useComputedColorScheme,
  VisuallyHidden,
} from "@mantine/core";
import {
  IconActivity,
  IconAttention,
  IconBackups,
  IconChevronDown,
  IconChevronRight,
  IconClose,
  IconDark,
  IconError,
  IconHosts,
  IconInformation,
  IconLight,
  IconMenu,
  IconNetworks,
  IconOverview,
  IconProtected,
  IconSearch,
  IconSettings,
  IconSidebarCollapse,
  IconSidebarExpand,
  IconStorage,
  IconUnknown,
  IconWarning,
  IconWorkloads,
} from "../icons";
import { allows, clusterPlace, pageAllowed } from "../access";
import { readPreference, writePreference } from "../dock";
import { clusterState, hostHealth } from "../host-model";
import { releaseVersion } from "../labels";
import type { ShellContext } from "../shell-types";
import type { Session } from "../types";
import { NexBrandMark } from "./NexBrandMark";
import { TaskNotifications } from "./TaskNotifications";
import type { AttentionCondition, RouteId, ToastTone } from "./page-types";
import { buildRouteHash } from "./routes";

const SIDEBAR_COLLAPSED_KEY = "nex.controller.sidebarCollapsed";

const TOAST_ICONS: Record<ToastTone, typeof IconError> = {
  error: IconError,
  warning: IconWarning,
  success: IconInformation,
  info: IconInformation,
};

const SEARCH_PLACEHOLDER: Record<RouteId, string> = {
  overview: "Filter recent tasks… (/)",
  workloads: "Search VMs and applications… (/)",
  vms: "Search VMs and applications… (/)",
  hosts: "Search hosts… (/)",
  storage: "Search storage… (/)",
  networks: "Search networks… (/)",
  apps: "Search VMs and applications… (/)",
  backups: "Search backups… (/)",
  activity: "Search tasks and events… (/)",
  settings: "Search settings… (/)",
};

type NavItemDef = {
  id: RouteId;
  matchRoutes?: RouteId[];
  label: string;
  icon: typeof IconOverview;
  badge?: string;
  visible: boolean;
};

type NavGroupDef = {
  heading: string;
  items: NavItemDef[];
};

export type AppShellLayoutProps = {
  ctx: ShellContext;
  session: Session;
  route: RouteId;
  clusterID: string;
  onSelectCluster: (clusterID: string) => void;
  searchQuery: string;
  onSearchChange: (q: string) => void;
  onNavigate: (route: RouteId, params?: Record<string, string>) => void;
  onToggleTheme: () => void;
  onOpenAccount: () => void;
  runningTasks: number;
  conditions: AttentionCondition[];
  onDismissCondition?: (id: string) => void;
  onClearConditions?: (clusterID: string) => void;
  error: string;
  actionError: string;
  actionErrorOp?: string;
  onDismissActionError: () => void;
  notice: string;
  noticeOp: string;
  noticeTone?: ToastTone;
  onDismissNotice: () => void;
  onRetry: () => void;
  children: ReactNode;
};

// The first line is the title; a task's full reason stays one click away.
function renderToast(message: string, tone: ToastTone, onClose: () => void, onViewTask?: () => void) {
  const [title, ...rest] = message.split("\n");
  const detail = rest.join("\n");
  const ToneIcon = TOAST_ICONS[tone];
  return (
    <Notification
      className="nex-toast"
      role={tone === "error" || tone === "warning" ? "alert" : "status"}
      icon={<ToneIcon size={18} aria-hidden="true" />}
      onClose={onClose}
      closeButtonProps={{ "aria-label": "Dismiss (Escape)", size: "sm" }}
    >
      <Text size="sm" fw={detail ? 600 : 500} lh={1.4}>{title}</Text>
      {detail && <Text size="sm" c="var(--nex-text-muted)" lh={1.4} mt={2} lineClamp={onViewTask ? 3 : undefined}>{detail}</Text>}
      {onViewTask && <Button size="compact-xs" variant="subtle" mt={6} ml={-8} onClick={onViewTask}>View task</Button>}
    </Notification>
  );
}

function initialsFor(username: string): string {
  const parts = username.trim().split(/[\s._-]+/).filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  return username.slice(0, 2).toUpperCase() || "OP";
}

export function AppShellLayout({
  ctx,
  session,
  route,
  clusterID,
  onSelectCluster,
  searchQuery,
  onSearchChange,
  onNavigate,
  onToggleTheme,
  onOpenAccount,
  runningTasks,
  conditions,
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
  children,
}: AppShellLayoutProps) {
  const colorScheme = useComputedColorScheme("light", { getInitialValueInEffect: true });
  const [collapsed, setCollapsed] = useState(() => readPreference(SIDEBAR_COLLAPSED_KEY) === "1");
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [shieldOpen, setShieldOpen] = useState(false);
  const searchRef = useRef<HTMLInputElement>(null);

  const toggleCollapsed = () => {
    setCollapsed(prev => {
      const next = !prev;
      writePreference(SIDEBAR_COLLAPSED_KEY, next ? "1" : "0");
      return next;
    });
  };

  // Global '/' keyboard shortcut focuses the topbar search input when not typing in a field.
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey) return;
      const target = event.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable)
      ) {
        return;
      }
      event.preventDefault();
      searchRef.current?.focus();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const { data, access, apps } = ctx;
  const activeCluster = clusterID && clusterID !== "*" ? data.clusters.find(c => c.id === clusterID) : undefined;
  const workingPlace = activeCluster ? clusterPlace(data, activeCluster.id) : {};

  const scopedVMs = useMemo(
    () => (activeCluster ? data.vms.filter(v => v.cluster_id === activeCluster.id) : data.vms),
    [data.vms, activeCluster],
  );
  const scopedHosts = useMemo(
    () => (activeCluster ? data.hosts.filter(h => h.cluster_id === activeCluster.id) : data.hosts),
    [data.hosts, activeCluster],
  );
  const scopedStorage = useMemo(
    () =>
      data.storage.filter(
        s => !s.tombstone && (!activeCluster || s.cluster_id === activeCluster.id),
      ),
    [data.storage, activeCluster],
  );
  const scopedNetworks = useMemo(
    () =>
      data.networks.filter(
        n => !activeCluster || n.cluster_id === activeCluster.id,
      ),
    [data.networks, activeCluster],
  );
  const scopedAppCount = useMemo(() => {
    if (!apps) return 0;
    const clusters = activeCluster ? [activeCluster] : data.clusters;
    let total = 0;
    for (const c of clusters) {
      if (!allows(access, "app.read", { cluster_id: c.id, site_id: c.site_id })) continue;
      total += apps.reports[c.id]?.applications?.length ?? 0;
    }
    return total;
  }, [apps, activeCluster, data.clusters, access]);

  const canReadConfig = activeCluster
    ? allows(access, "config.read", workingPlace)
    : allows(access, "config.read");
  const canApps = pageAllowed(access, "apps", workingPlace);
  const canBackups = pageAllowed(access, "backups", workingPlace);

  const scopedWorkloadCount = scopedVMs.length + (canApps ? scopedAppCount : 0);

  const navGroups: NavGroupDef[] = useMemo(
    () => [
      {
        heading: "Overview",
        items: [
          {
            id: "overview",
            label: "Cluster overview",
            icon: IconOverview,
            visible: true,
          },
        ],
      },
      {
        heading: "Infrastructure",
        items: [
          {
            id: "workloads",
            matchRoutes: ["workloads", "vms", "apps"],
            label: "Workloads",
            icon: IconWorkloads,
            badge: scopedWorkloadCount > 0 ? String(scopedWorkloadCount) : undefined,
            visible: true,
          },
          {
            id: "hosts",
            label: "Hosts & cluster",
            icon: IconHosts,
            badge: scopedHosts.length > 0 ? String(scopedHosts.length) : undefined,
            visible: true,
          },
          {
            id: "storage",
            label: "Storage",
            icon: IconStorage,
            badge: scopedStorage.length > 0 ? String(scopedStorage.length) : undefined,
            visible: canReadConfig || scopedStorage.length > 0,
          },
          {
            id: "networks",
            label: "Networks",
            icon: IconNetworks,
            badge: scopedNetworks.length > 0 ? String(scopedNetworks.length) : undefined,
            visible: canReadConfig || scopedNetworks.length > 0,
          },
        ],
      },
      {
        heading: "Operations",
        items: [
          {
            id: "backups",
            label: "Backups",
            icon: IconBackups,
            visible: canBackups,
          },
          {
            id: "activity",
            matchRoutes: ["activity", "settings"],
            label: "Activity & settings",
            icon: IconActivity,
            badge: runningTasks > 0 ? String(runningTasks) : undefined,
            visible: true,
          },
        ],
      },
    ],
    [
      scopedWorkloadCount,
      scopedHosts.length,
      scopedStorage.length,
      scopedNetworks.length,
      canReadConfig,
      canBackups,
      runningTasks,
    ],
  );

  // Cluster health for the top bar shield
  const staleHostsCount = scopedHosts.filter(h => h.connection !== "fresh" || h.revoked).length;
  const unhealthyHostsCount = scopedHosts.filter(h => h.connection === "fresh" && hostHealth(h).status !== "healthy").length;
  const hasBadConditions = conditions.some(c => c.tone === "bad");
  const shieldState =
    error || hasBadConditions
      ? "bad"
      : staleHostsCount > 0 || unhealthyHostsCount > 0 || conditions.length > 0
        ? "warn"
        : scopedHosts.length === 0 ? "unknown" : "ok";
  const shieldColor = { ok: "pastelMint", warn: "orange", bad: "red", unknown: "gray" }[shieldState];
  const shieldLabel =
    error
      ? "Controller inventory unreachable"
      : staleHostsCount > 0
        ? `${staleHostsCount} ${staleHostsCount === 1 ? "host is" : "hosts are"} not reporting`
        : unhealthyHostsCount > 0
          ? `${unhealthyHostsCount} ${unhealthyHostsCount === 1 ? "host needs" : "hosts need"} attention`
          : conditions.length > 0
            ? `${conditions.length} active attention ${conditions.length === 1 ? "condition" : "conditions"}`
            : scopedHosts.length > 0
              ? "All reporting hosts healthy"
              : ctx.busy ? "Loading host inventory" : "No hosts in this view";

  const scopeSite = data.sites.find(site => site.id === activeCluster?.site_id)?.name;
  const scopeName = activeCluster?.name ?? "All clusters";
  const scopeLabel = scopeSite ? `${scopeSite} · ${scopeName}` : scopeName;
  // One row of the scope menu: name, host count and a health dot read from the hosts' reports.
  const scopeItem = (id: string, name: string, hosts: typeof data.hosts) => {
    const current = id === "*" ? !activeCluster : activeCluster?.id === id;
    const state = clusterState(hosts, ctx.unavailable);
    return (
      <Menu.Item
        key={id}
        className="nex-scope-item"
        aria-current={current ? "true" : undefined}
        onClick={() => onSelectCluster(id)}
      >
        <span className="nex-scope-item-name">{name}</span>
        <span className="nex-scope-item-hosts">
          {hosts.length} host{hosts.length === 1 ? "" : "s"}
        </span>
        <span className="nex-scope-dot" data-dot={state.dot} title={state.label}>
          <VisuallyHidden>{state.label}</VisuallyHidden>
        </span>
      </Menu.Item>
    );
  };
  const ShieldIcon = shieldState === "ok" ? IconProtected
    : shieldState === "unknown" ? IconUnknown : IconAttention;

  const coreVersion = useMemo(() => {
    const master = activeCluster
      ? data.hosts.find(h => h.id === activeCluster.master_host_id)
      : data.hosts.find(h => h.inventory?.agent_version);
    return releaseVersion(master?.inventory?.agent_version || "");
  }, [activeCluster, data.hosts]);

  const pendingNetworkConfirmations = useMemo(
    () =>
      data.hosts.filter(
        h =>
          !h.revoked &&
          h.inventory?.management_network?.stage === "applied" &&
          allows(access, "config.read", clusterPlace(data, h.cluster_id)),
      ),
    [data, access],
  );

  const handleNavClick = (id: RouteId) => {
    setMobileNavOpen(false);
    onNavigate(id, activeCluster ? { cluster: activeCluster.id } : undefined);
  };

  const handleConditionNavigate = (condition: AttentionCondition) => {
    setShieldOpen(false);
    const href = condition.href || "";
    const cleaned = href.startsWith("#") ? href.slice(1) : href;
    const parts = cleaned.split("/").filter(Boolean).map(p => {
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
      onNavigate("storage", second ? { drawer: second, drawerKind: "storage" } : undefined);
      return;
    }
    if (first === "networks") {
      onNavigate("networks", second ? { drawer: second, drawerKind: "network" } : undefined);
      return;
    }
    if (first === "tasks") {
      onNavigate("activity", second ? { tab: "tasks", item: second } : { tab: "tasks" });
      return;
    }
    if (href) {
      window.location.hash = href;
    }
  };

  const renderNavContent = (isCompact: boolean) => (
    <>
      <div style={{ display: "flex", flexDirection: "column", minHeight: 0, flex: 1 }}>
        <div className="nex-brand">
          <NexBrandMark size={26} />
          {!isCompact && (
            <div style={{ minWidth: 0 }}>
              <Text size="sm" fw={700} c="#ffffff" lh={1.15} truncate>
                Nex Controller
              </Text>
              <Text size="11px" c="#eef2ff" lh={1.2} truncate>
                {activeCluster ? activeCluster.name : `${data.sites.length} ${data.sites.length === 1 ? "site" : "sites"}`}
              </Text>
            </div>
          )}
        </div>

        <nav className="nex-nav-scroll" aria-label="Primary navigation">
          {navGroups.map(group => {
            const visibleItems = group.items.filter(item => item.visible);
            if (!visibleItems.length) return null;
            return (
              <div key={group.heading}>
                {!isCompact && <div className="nex-nav-section">{group.heading}</div>}
                {visibleItems.map(item => {
                  const Icon = item.icon;
                  const active = item.matchRoutes
                    ? item.matchRoutes.includes(route)
                    : route === item.id;
                  const href = buildRouteHash(
                    item.id,
                    activeCluster ? { cluster: activeCluster.id } : undefined,
                  );
                  return (
                    <Tooltip
                      key={item.id}
                      label={item.label}
                      position="right"
                      disabled={!isCompact}
                      events={{ hover: true, focus: true, touch: false }}
                    >
                      <a
                        href={href}
                        className={`nex-nav-item${active ? " active" : ""}`}
                        onClick={e => {
                          if (!e.defaultPrevented && e.button === 0 && !e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey) {
                            e.preventDefault();
                            handleNavClick(item.id);
                          }
                        }}
                        aria-current={active ? "page" : undefined}
                        aria-label={isCompact ? item.label : undefined}
                      >
                        <Icon size={20} style={{ flexShrink: 0 }} aria-hidden="true" />
                        {!isCompact && (
                          <>
                            <span style={{ whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
                              {item.label}
                            </span>
                            {item.badge && <span className="nex-nav-badge">{item.badge}</span>}
                          </>
                        )}
                      </a>
                    </Tooltip>
                  );
                })}
              </div>
            );
          })}
        </nav>
      </div>

      <button
        type="button"
        className="nex-sidebar-footer"
        onClick={() => {
          setMobileNavOpen(false);
          onOpenAccount();
        }}
        aria-label={`Account menu for ${session.username}`}
      >
        <Avatar
          radius="xl"
          size={30}
          styles={{
            root: { backgroundColor: "#edf2ff" },
            placeholder: { color: "#1e2b6b", fontWeight: 700, fontSize: 11 },
          }}
        >
          {initialsFor(session.username)}
        </Avatar>
        {!isCompact && (
          <div style={{ minWidth: 0 }}>
            <Text size="xs" fw={600} c="#ffffff" lh={1.2} truncate>
              {session.username}
            </Text>
            <Text size="11px" c="#eef2ff" lh={1.2} truncate>
              {session.full_access ? "Full access" : "Scoped access"}
            </Text>
          </div>
        )}
      </button>
    </>
  );

  return (
    <Box className="nex-shell">
      <a href="#main" className="nex-skip-link">
        Skip to main content
      </a>

      {/* Desktop collapsible royal-cobalt sidebar */}
      <aside className={`nex-sidebar${collapsed ? " collapsed" : ""}`} aria-label="Sidebar">
        {renderNavContent(collapsed)}
      </aside>

      {/* Mobile slide-out navigation drawer */}
      <Drawer
        opened={mobileNavOpen}
        onClose={() => setMobileNavOpen(false)}
        size={248}
        padding={0}
        withCloseButton
        closeButtonProps={{ "aria-label": "Close navigation" }}
        aria-label="Mobile navigation"
        styles={{
          header: {
            backgroundColor: "var(--nex-sidebar-top)",
            color: "#ffffff",
            borderBottom: "1px solid rgba(255, 255, 255, 0.12)",
            padding: "6px 12px",
            minHeight: 44,
          },
          close: {
            color: "#ffffff",
          },
          body: { height: "calc(100% - 44px)", padding: 0 },
          content: { background: "var(--nex-sidebar-bottom)" },
        }}
      >
        <div className="nex-sidebar-drawer">{renderNavContent(false)}</div>
      </Drawer>

      {/* Main workspace column */}
      <div className="nex-main-col">
        <header className="nex-topbar">
          {/* Mobile menu trigger (CSS hides on desktop) */}
          <ActionIcon
            className="nex-mobile-only"
            variant="subtle"
            size="md"
            radius="sm"
            aria-label="Open navigation menu"
            aria-expanded={mobileNavOpen}
            onClick={() => setMobileNavOpen(true)}
          >
            <IconMenu size={16} aria-hidden="true" />
          </ActionIcon>

          {/* Desktop collapse trigger (CSS hides on mobile) */}
          <Tooltip label={collapsed ? "Expand sidebar" : "Collapse sidebar"}>
            <ActionIcon
              className="nex-desktop-only"
              variant="subtle"
              size="md"
              radius="sm"
              aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
              aria-expanded={!collapsed}
              onClick={toggleCollapsed}
            >
              {collapsed ? (
                <IconSidebarExpand size={20} aria-hidden="true" />
              ) : (
                <IconSidebarCollapse size={20} aria-hidden="true" />
              )}
            </ActionIcon>
          </Tooltip>

          <TextInput
            ref={searchRef}
            className="nex-topbar-search"
            placeholder={SEARCH_PLACEHOLDER[route] ?? "Search… (/)"}
            aria-label="Search console"
            size="xs"
            radius="sm"
            value={searchQuery}
            onChange={e => onSearchChange(e.currentTarget.value)}
            onKeyDown={e => {
              if (e.key === "Escape") {
                if (searchQuery) onSearchChange("");
                e.currentTarget.blur();
              }
            }}
            rightSection={<IconSearch size={14} aria-hidden="true" />}
            styles={{
              input: {
                backgroundColor: "var(--nex-surface-subtle)",
                borderColor: "var(--nex-border)",
                fontSize: 12,
              },
            }}
          />

          <Group className="nex-topbar-tools" gap={6} wrap="nowrap">
            {/* Site / Cluster scope menu */}
            <Menu shadow="md" width={340} position="bottom-end" returnFocus radius="sm">
              <Menu.Target>
                <UnstyledButton
                  className="nex-scope-trigger"
                  aria-label={`Site / cluster: ${scopeLabel}`}
                  title={scopeLabel}
                >
                  <span className="nex-scope-text">
                    <span className="nex-scope-caption">
                      {scopeSite ? `Cluster · ${scopeSite}` : "Scope"}
                    </span>
                    <span className="nex-scope-name">{scopeName}</span>
                  </span>
                  <IconChevronDown size={14} className="nex-scope-chevron" aria-hidden="true" />
                </UnstyledButton>
              </Menu.Target>
              <Menu.Dropdown className="nex-scope-menu">
                <Menu.Label>Switch site / cluster</Menu.Label>
                {scopeItem("*", `All clusters (${data.clusters.length})`, data.hosts)}
                {data.sites.map(site => {
                  const siteClusters = data.clusters.filter(c => c.site_id === site.id);
                  if (!siteClusters.length) return null;
                  return (
                    <Box key={site.id} role="group" aria-label={site.name}>
                      <Menu.Divider />
                      <Menu.Label>{site.name}</Menu.Label>
                      {siteClusters.map(c =>
                        scopeItem(c.id, c.name, data.hosts.filter(h => h.cluster_id === c.id)),
                      )}
                    </Box>
                  );
                })}
              </Menu.Dropdown>
            </Menu>

            <TaskNotifications
              key={`${route}:${clusterID}`}
              ctx={ctx}
              clusterID={clusterID}
              scopedHosts={scopedHosts}
            />

            {/* Cluster authority & health shield */}
            <Popover
              opened={shieldOpen}
              onChange={setShieldOpen}
              position="bottom-end"
              shadow="md"
              width={360}
              withinPortal
            >
              <Popover.Target>
                <Tooltip label={shieldLabel} disabled={shieldOpen}>
                  <ActionIcon
                    variant="subtle"
                    color={shieldColor}
                    radius="xl"
                    size="md"
                    onClick={() => setShieldOpen(open => !open)}
                    aria-label={shieldLabel}
                    aria-haspopup="dialog"
                    aria-expanded={shieldOpen}
                  >
                    <ShieldIcon size={20} aria-hidden="true" />
                  </ActionIcon>
                </Tooltip>
              </Popover.Target>

              <Popover.Dropdown p={0} className="nex-attention-popover">
                <div className="nex-attention-head">
                  <Group gap={8} wrap="nowrap" style={{ minWidth: 0 }}>
                    <ShieldIcon
                      size={16}
                      aria-hidden="true"
                      className="nex-attention-head-icon"
                    />
                    <Text size="xs" fw={700} truncate>
                      {shieldLabel}
                    </Text>
                  </Group>
                  {conditions.length > 0 && (
                    <Badge size="xs" variant="light" color={hasBadConditions ? "red" : "orange"}>
                      {conditions.length}
                    </Badge>
                  )}
                </div>

                {error ? (
                  <Stack gap="xs" p="sm">
                    <Text size="xs" c="dimmed">
                      {error} Workload state cannot be verified until connectivity recovers.
                    </Text>
                    <Group justify="flex-end">
                      <Button
                        size="compact-xs"
                        variant="light"
                        color="red"
                        loading={ctx.busy}
                        onClick={() => {
                          setShieldOpen(false);
                          onRetry();
                        }}
                      >
                        Retry
                      </Button>
                    </Group>
                  </Stack>
                ) : conditions.length > 0 ? (
                  <ScrollArea.Autosize mah={320} type="auto">
                    <div className="nex-attention-list" role="list">
                      {conditions.map(condition => {
                        const critical = condition.tone === "bad";
                        const warning = condition.tone === "warn";
                        const CondIcon = critical
                          ? IconError
                          : warning
                            ? IconWarning
                            : IconInformation;
                        const taskMatch = condition.href?.match(/^#\/tasks\/(.+)$/);
                        let taskId = "";
                        if (taskMatch) {
                          try {
                            taskId = decodeURIComponent(taskMatch[1]);
                          } catch {
                            taskId = taskMatch[1];
                          }
                        }
                        return (
                          <div
                            key={`${condition.href}:${condition.title}:${condition.detail}`}
                            role="listitem"
                            className="nex-attention-row"
                          >
                            <button
                              type="button"
                              className="nex-attention-item"
                              onClick={() => handleConditionNavigate(condition)}
                            >
                              <CondIcon
                                size={15}
                                aria-hidden="true"
                                className="nex-attention-item-icon"
                              />
                              <span className="nex-attention-item-body">
                                <span className="nex-attention-item-title">{condition.title}</span>
                                {condition.detail && (
                                  <span className="nex-attention-item-detail">{condition.detail}</span>
                                )}
                              </span>
                              <IconChevronRight
                                size={14}
                                aria-hidden="true"
                                className="nex-attention-item-arrow"
                              />
                            </button>
                            {taskId && onDismissCondition && (
                              <Tooltip label="Dismiss notice">
                                <ActionIcon
                                  size="xs"
                                  variant="subtle"
                                  color="gray"
                                  className="nex-attention-dismiss"
                                  aria-label={`Dismiss ${condition.title}`}
                                  onClick={() => onDismissCondition(taskId)}
                                >
                                  <IconClose size={13} aria-hidden="true" />
                                </ActionIcon>
                              </Tooltip>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </ScrollArea.Autosize>
                ) : (
                  <Box p="sm">
                    <Text size="xs" c="dimmed">
                      {staleHostsCount > 0 || unhealthyHostsCount > 0
                        ? "Host health alerts were cleared from notices. Open Hosts & cluster to inspect current host status."
                        : scopedHosts.length > 0
                          ? "All reporting hosts are healthy and there are no active attention conditions."
                          : "No hosts are currently enrolled in this view."}
                    </Text>
                  </Box>
                )}

                <div className="nex-attention-foot">
                  <Button
                    size="compact-xs"
                    variant="subtle"
                    color="nexBlue"
                    onClick={() => {
                      setShieldOpen(false);
                      onNavigate("hosts");
                    }}
                  >
                    View Hosts &amp; cluster
                  </Button>
                  {conditions.length > 0 && onClearConditions && (
                    <Button
                      size="compact-xs"
                      variant="subtle"
                      color="gray"
                      onClick={() => {
                        onClearConditions(clusterID || "*");
                        setShieldOpen(false);
                      }}
                    >
                      Clear notices
                    </Button>
                  )}
                </div>
              </Popover.Dropdown>
            </Popover>

            <Group className="nex-topbar-preferences" gap={4} wrap="nowrap">
              {/* Light / Dark theme toggle */}
              <Tooltip label={colorScheme === "dark" ? "Switch to pastel light mode" : "Switch to soft-indigo dark mode"}>
                <ActionIcon
                  variant="subtle"
                  color="gray"
                  radius="xl"
                  size="md"
                  onClick={onToggleTheme}
                  aria-label={colorScheme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
                >
                  {colorScheme === "dark" ? (
                    <IconLight size={20} aria-hidden="true" />
                  ) : (
                    <IconDark size={20} aria-hidden="true" />
                  )}
                </ActionIcon>
              </Tooltip>

              <Tooltip label="Controller settings">
                <ActionIcon
                  variant={route === "settings" ? "filled" : "subtle"}
                  color="nexBlue"
                  radius="xl"
                  size="md"
                  onClick={() => onNavigate("settings")}
                  aria-label="Controller settings"
                  aria-current={route === "settings" ? "page" : undefined}
                >
                  <IconSettings size={20} aria-hidden="true" />
                </ActionIcon>
              </Tooltip>
            </Group>
          </Group>
        </header>

        {/* Controller outages and unconfirmed network changes */}
        {(error || pendingNetworkConfirmations.length > 0) && (
          <Box px={{ base: 14, sm: 22 }} pt={12} style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            {pendingNetworkConfirmations.map(h => {
              const mn = h.inventory?.management_network;
              const fresh = !ctx.unavailable && h.connection === "fresh";
              const canConfirm = allows(access, "host.network", clusterPlace(data, h.cluster_id));
              const deadline = mn?.deadline ? new Date(mn.deadline).toLocaleTimeString() : "";
              let timing: string;
              if (!fresh) {
                timing = `Waiting for the host to reconnect over the new configuration.${deadline ? ` Last reported rollback deadline ${deadline}.` : ""}`;
              } else if (mn?.seconds_remaining === 0) {
                timing = "The rollback window has expired; Nex Core is rolling back unless already confirmed.";
              } else if (typeof mn?.seconds_remaining === "number" && mn.seconds_remaining > 0) {
                const mins = Math.max(1, Math.ceil(mn.seconds_remaining / 60));
                timing = `About ${mins} ${mins === 1 ? "minute" : "minutes"} left${deadline ? ` (until ${deadline})` : ""} before Nex Core rolls back automatically.`;
              } else {
                timing = deadline
                  ? `Nex Core is waiting for confirmation before ${deadline}, or it will roll back automatically.`
                  : "Nex Core is waiting for confirmation or will roll back automatically.";
              }
              return (
                <Alert
                  key={`mgmt-net-${h.id}`}
                  color="orange"
                  variant="light"
                  radius="md"
                  role="alert"
                  icon={<IconWarning size={16} aria-hidden="true" />}
                  title={`Unconfirmed management network change on ${h.hostname || h.id}`}
                >
                  <Group justify="space-between" align="center" gap="sm" wrap="wrap">
                    <Text size="xs">{timing}</Text>
                    <Button
                      size="xs"
                      variant="light"
                      color="orange"
                      onClick={() =>
                        onNavigate("hosts", {
                          cluster: h.cluster_id,
                          drawer: h.id,
                          drawerKind: "host",
                          drawerTab: "network",
                        })
                      }
                    >
                      {canConfirm ? "Review & confirm" : "Review"}
                    </Button>
                  </Group>
                </Alert>
              );
            })}

            {error && (
              <Alert
                color="red"
                variant="light"
                radius="md"
                role="alert"
                icon={<IconWarning size={16} aria-hidden="true" />}
                title="Controller inventory unavailable"
              >
                <Group justify="space-between" align="center" gap="sm" wrap="wrap">
                  <Text size="xs">
                    {error} Running VMs are not affected; state cannot be verified until connection recovers.
                  </Text>
                  <Button size="xs" variant="light" color="red" loading={ctx.busy} onClick={onRetry}>
                    Retry
                  </Button>
                </Group>
              </Alert>
            )}
          </Box>
        )}

        {/* Results of the operator's actions, above any open drawer or dialog */}
        {(actionError || notice) && (
          <Portal>
            <div className="nex-toasts">
              {actionError && renderToast(actionError, "error", onDismissActionError,
                actionErrorOp ? () => onNavigate("activity", { tab: "tasks", item: actionErrorOp }) : undefined)}
              {notice && renderToast(notice, noticeTone ?? "info", onDismissNotice,
                noticeOp ? () => onNavigate("activity", { tab: "tasks", item: noticeOp }) : undefined)}
            </div>
          </Portal>
        )}

        {/* Active Page Canvas */}
        <main id="main" tabIndex={-1} className="nex-content">
          {children}
        </main>

        {/* Footer */}
        <footer className="nex-footer">
          <Group gap="md" wrap="wrap">
            {coreVersion && (
              <Text size="xs" fw={500} style={{ color: "var(--nex-text)" }}>
                Nex Core {coreVersion}
              </Text>
            )}
            <a href="/api/docs/">
              API reference
            </a>
            <a href="https://github.com/nexvirtualization/nex" target="_blank" rel="noopener noreferrer">
              Source code
            </a>
          </Group>
          <Text size="xs" style={{ color: "var(--nex-text-muted)" }}>
            Nex Controller · AGPL-3.0-only
          </Text>
        </footer>
      </div>
    </Box>
  );
}
