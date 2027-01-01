// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import {
  ActionIcon,
  Badge,
  Box,
  Button,
  Card,
  Group,
  NumberInput,
  Paper,
  Popover,
  SegmentedControl,
  Select,
  Stack,
  Table,
  Text,
  Title,
  Tooltip,
} from "@mantine/core";
import {
  IconApplication,
  IconBond,
  IconClose,
  IconDelete,
  IconEdit,
  IconHosts,
  IconLocked,
  IconNetworks,
  IconPlus,
  IconRefresh,
  IconShow,
  IconVm,
} from "../../../icons";
import {
  ConfirmModal,
  EmptyOrStaleState,
  InlineAlert,
  StatusBadge,
  type ControllerPageProps,
} from "../..";
import { allows, clusterPlace, refusal } from "../../../access";
import {
  appsReportBlock,
  appsBase,
  errorText,
  sendApps,
  waitForAppsOperation,
  type AppSwarmNetworkStatus,
} from "../../../apps-model";
import { statusLabel } from "../../../labels";
import type { Place } from "../../../types";
import { networkRequests } from "./network-requests";
import { NetworkDrawer } from "./NetworkDrawer";
import { SwarmNetworkCreateModal } from "./SwarmNetworkCreateModal";
import {
  attachedAppsForNetwork,
  attachedVMsForNetwork,
  bondRequestRejected,
  bondTransportBindings,
  DeleteNetworkModal,
  hostBlocker,
  hostManagedExtra,
  networkDiscardable,
  NetworkFormModal,
  networkHealthSummary,
  networkHostAccess,
  networkKindColor,
  networkKindLabel,
  networkRemovalReady,
  networkRemovable,
  readyHost,
  resourceGeneration,
  stableRequestID,
  type BondNetworkOperation,
  type Network,
  type NetworkKindFilter,
} from "./NetworkModals";

export function NetworksPage(props: ControllerPageProps) {
  return <ScopedNetworksPage key={props.clusterID} {...props} />;
}

function ScopedNetworksPage({
  ctx,
  clusterID,
  searchQuery,
  onSearchChange,
  routeParams,
  onNavigate,
  onNotify,
  drawerTarget,
  onOpenDrawer,
}: ControllerPageProps) {
  const { data, access, reload, unavailable, loading } = ctx;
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

  const [kindFilter, setKindFilter] = useState<NetworkKindFilter>("all");
  const [refreshing, setRefreshing] = useState(false);
  const [showAllIssues, setShowAllIssues] = useState(false);
  const [mtuEditorId, setMtuEditorId] = useState<string | null>(null);
  const [mtuDraft, setMtuDraft] = useState<string | number>(1500);
  const [linkBusyId, setLinkBusyId] = useState<string | null>(null);
  const [linkError, setLinkError] = useState("");
  const linkRequestsRef = useRef<Record<string, { key: string; id: string }>>({});

  const [formState, setFormState] = useState<{
    opened: boolean;
    mode: "create" | "edit";
    network: Network | null;
  }>(() => ({
    opened: routeParams.get("create") === "1",
    mode: "create",
    network: null,
  }));
  const [deleteTarget, setDeleteTarget] = useState<Network | null>(null);
  const [swarmCreateOpen, setSwarmCreateOpen] = useState(false);
  const [swarmDeleteTarget, setSwarmDeleteTarget] = useState<{
    clusterID: string;
    clusterName: string;
    generation: number;
    network: AppSwarmNetworkStatus;
  } | null>(null);
  const [swarmDeleteBusy, setSwarmDeleteBusy] = useState(false);
  const [swarmDeleteError, setSwarmDeleteError] = useState("");
  const swarmDeleteAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      swarmDeleteAbortRef.current?.abort();
      swarmDeleteAbortRef.current = null;
    };
  }, []);

  // Pending bond-network parent operations state (resume / cancel)
  const [resumingOp, setResumingOp] = useState<BondNetworkOperation | null>(null);
  const [cancellingOp, setCancellingOp] = useState<BondNetworkOperation | null>(null);
  const [resumeAddresses, setResumeAddresses] = useState<Record<string, string>>({});
  const [bondOpBusy, setBondOpBusy] = useState(false);
  const [bondOpError, setBondOpError] = useState("");
  const bondLock = useRef(false);

  useEffect(() => {
    if (routeParams.get("create") === "1") {
      setFormState({ opened: true, mode: "create", network: null });
    }
  }, [routeParams]);

  const scopedClusters = useMemo(
    () => (isAllClusters ? data.clusters : selectedCluster ? [selectedCluster] : []),
    [data.clusters, isAllClusters, selectedCluster],
  );
  const scopedHosts = useMemo(
    () => (isAllClusters ? data.hosts : data.hosts.filter((h) => h.cluster_id === clusterID)),
    [data.hosts, isAllClusters, clusterID],
  );
  const scopedNetworks = useMemo(
    () => (isAllClusters ? data.networks : data.networks.filter((n) => n.cluster_id === clusterID)),
    [data.networks, isAllClusters, clusterID],
  );

  const clusterById = useMemo(
    () => new Map(data.clusters.map((c) => [c.id, c])),
    [data.clusters],
  );
  const siteById = useMemo(() => new Map(data.sites.map((s) => [s.id, s])), [data.sites]);
  const hostsByCluster = useMemo(() => {
    const map = new Map<string, typeof data.hosts>();
    for (const h of data.hosts) {
      const list = map.get(h.cluster_id) ?? [];
      list.push(h);
      map.set(h.cluster_id, list);
    }
    return map;
  }, [data.hosts]);

  const staleHosts = useMemo(
    () => scopedHosts.filter((h) => h.revoked || h.connection !== "fresh"),
    [scopedHosts],
  );

  // Pending bond+network operations reported by scoped cluster masters
  const pendingBondOps = useMemo(() => {
    const out: BondNetworkOperation[] = [];
    for (const c of scopedClusters) {
      const master = data.hosts.find((h) => h.id === c.master_host_id);
      const ops = hostManagedExtra(master)?.bond_network_operations || [];
      for (const op of ops) {
        if (
          op.cluster_id === c.id &&
          ((op.stage !== "done" && op.stage !== "completed") || op.status !== "succeeded")
        ) {
          out.push(op);
        }
      }
    }
    return out;
  }, [scopedClusters, data.hosts]);

  // Permission for top-level Register network CTA
  const scopePlace: Place | undefined = selectedCluster
    ? clusterPlace(data, selectedCluster.id)
    : undefined;
  const canManageAnyNetwork = selectedCluster
    ? allows(access, "network.manage", scopePlace)
    : scopedClusters.some((c) => allows(access, "network.manage", clusterPlace(data, c.id)));
  const registerRefusal = canManageAnyNetwork ? "" : refusal("register networks");

  // Docker Swarm overlay networks across scoped clusters
  const swarmCreateClusters = useMemo(
    () =>
      scopedClusters.filter((c) => {
        const master = data.hosts.find((h) => h.id === c.master_host_id);
        return (
          readyHost(master) &&
          allows(access, "app.manage", clusterPlace(data, c.id))
        );
      }),
    [scopedClusters, data, access],
  );
  const swarmClusterOptions = useMemo(
    () => swarmCreateClusters.map((c) => ({ value: c.id, label: c.name })),
    [swarmCreateClusters],
  );
  const canCreateSwarmNetwork = !unavailable && swarmCreateClusters.length > 0;

  const swarmNetworkRows = useMemo(() => {
    const rows: {
      clusterID: string;
      clusterName: string;
      siteName?: string;
      generation: number;
      builtin: boolean;
      canManage: boolean;
      canDelete: boolean;
      masterReady: boolean;
      network: AppSwarmNetworkStatus;
      appCount: number;
      appNames: string[];
      keptNames: string[];
    }[] = [];

    for (const c of scopedClusters) {
      const report = ctx.apps?.reports[c.id];
      if (!report) continue;
      const master = data.hosts.find((h) => h.id === c.master_host_id);
      const site = siteById.get(c.site_id);
      const canManage = allows(access, "app.manage", clusterPlace(data, c.id));
      const canDelete = allows(access, "app.delete", clusterPlace(data, c.id));
      const masterReady = !unavailable && readyHost(master) && !appsReportBlock(report, false);
      const customIDs = new Set((report.swarm_networks ?? []).map((n) => n.id));
      const sharedNetworkReady = Boolean(report.shared_network_ready);

      // Built-in default encrypted Swarm overlay (nex-apps)
      const defaultApps = report.applications.filter(
        (a) => !customIDs.has(a.application.settings.primary_network ?? ""),
      );
      rows.push({
        clusterID: c.id,
        clusterName: c.name,
        siteName: site?.name,
        generation: report.generation,
        builtin: true,
        canManage,
        canDelete,
        masterReady,
        network: {
          id: `${c.id}:nex-apps`,
          name: "nex-apps",
          state: sharedNetworkReady ? "ready" : "pending",
        },
        appCount: defaultApps.length,
        appNames: defaultApps.map((a) => a.application.settings.name),
        keptNames: [],
      });

      for (const sn of report.swarm_networks ?? []) {
        const attached = report.applications.filter(
          (a) =>
            a.application.settings.primary_network === sn.id ||
            (a.application.settings.swarm_networks ?? []).some((att) => att.network_id === sn.id),
        );
        const kept = (report.kept ?? []).filter(
          (k) =>
            k.application.settings.primary_network === sn.id ||
            (k.application.settings.swarm_networks ?? []).some((att) => att.network_id === sn.id),
        );
        rows.push({
          clusterID: c.id,
          clusterName: c.name,
          siteName: site?.name,
          generation: report.generation,
          builtin: false,
          canManage,
          canDelete,
          masterReady,
          network: sn,
          appCount: attached.length,
          appNames: attached.map((a) => a.application.settings.name),
          keptNames: kept.map((k) => k.application.settings.name),
        });
      }
    }
    return rows;
  }, [scopedClusters, ctx.apps?.reports, data, siteById, access, unavailable]);

  const filteredSwarmNetworks = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return swarmNetworkRows;
    return swarmNetworkRows.filter((row) => {
      const hay = [
        row.network.name,
        row.clusterName,
        row.network.subnet ?? "",
        row.network.internal ? "internal isolated" : "",
        row.network.attachable ? "attachable" : "",
        row.builtin ? "default nex-apps" : "custom app",
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
  }, [swarmNetworkRows, searchQuery]);

  // Enrich each scoped network with health & workload counts
  const enrichedNetworks = useMemo(() => {
    return scopedNetworks.map((network) => {
      const cHosts = hostsByCluster.get(network.cluster_id) ?? [];
      const activeHosts = cHosts.filter((h) => !h.revoked);
      const cluster = clusterById.get(network.cluster_id);
      const site = cluster ? siteById.get(cluster.site_id) : undefined;
      const health = networkHealthSummary(network, activeHosts, unavailable);
      const vms = attachedVMsForNetwork(network, data.vms);
      const apps = attachedAppsForNetwork(network, ctx);
      return {
        network,
        cluster,
        site,
        hosts: activeHosts,
        health,
        vmCount: vms.length,
        appCount: apps.length,
      };
    });
  }, [scopedNetworks, hostsByCluster, clusterById, siteById, unavailable, data.vms, ctx]);

  // Readiness summary & actionable host/uplink blockers
  const kpi = useMemo(() => {
    let healthyCount = 0;
    let attentionCount = 0;
    let vlanBridgeCount = 0;
    let vlanCount = 0;
    let privateCount = 0;
    let privateReadyCount = 0;
    const attachedVmIDs = new Set<string>();
    const attachedAppIDs = new Set<string>();

    for (const item of enrichedNetworks) {
      if (item.health.tone === "ok") healthyCount += 1;
      else if (item.health.tone === "warn" || item.health.tone === "bad") attentionCount += 1;

      if (item.network.kind === "private") {
        privateCount += 1;
        if (item.health.tone === "ok") privateReadyCount += 1;
      } else {
        vlanBridgeCount += 1;
        if (item.network.kind === "vlan") vlanCount += 1;
      }

      for (const vm of attachedVMsForNetwork(item.network, data.vms)) {
        attachedVmIDs.add(vm.id);
      }
      for (const app of attachedAppsForNetwork(item.network, ctx)) {
        attachedAppIDs.add(`${item.network.cluster_id}:${app.application.id}`);
      }
    }

    return {
      total: enrichedNetworks.length,
      healthyCount,
      attentionCount,
      vlanBridgeCount,
      vlanCount,
      privateCount,
      privateReadyCount,
      attachedVMs: attachedVmIDs.size,
      attachedApps: attachedAppIDs.size,
      attachedTotal: attachedVmIDs.size + attachedAppIDs.size,
    };
  }, [enrichedNetworks, data.vms, ctx]);

  const readinessIssues = useMemo(() => {
    const issues: {
      key: string;
      network: Network;
      clusterName: string;
      severity: "bad" | "warn";
      statusKey: string;
      label: string;
      detail: string;
      workloadsLabel: string;
      actionLabel: string;
      actionTab: "hosts" | "summary";
    }[] = [];

    for (const { network, cluster, hosts, health, vmCount, appCount } of enrichedNetworks) {
      const isBad = health.tone === "bad" || network.status === "failed";
      const isWarn = health.tone === "warn" || network.status === "needs_attention";
      if (!isBad && !isWarn) continue;

      const hostIssues = networkHostAccess(network, hosts, unavailable).filter(
        (row) => row.tone === "bad" || row.tone === "warn",
      );
      const hostSummary = hostIssues
        .slice(0, 2)
        .map((row) => `${row.host.hostname || row.host.id}: ${row.detail || row.label}`)
        .join("; ");
      const detail = hostIssues.length > 0
        ? `${hostSummary}${hostIssues.length > 2 ? ` (+${hostIssues.length - 2} more hosts)` : ""}`
        : health.error || network.error || health.label;

      const workloadParts: string[] = [];
      if (vmCount > 0) workloadParts.push(`${vmCount} ${vmCount === 1 ? "VM" : "VMs"}`);
      if (appCount > 0) workloadParts.push(`${appCount} ${appCount === 1 ? "app" : "apps"}`);

      issues.push({
        key: network.id || `op:${network.operation_id}`,
        network,
        clusterName: cluster?.name || network.cluster_id,
        severity: isBad ? "bad" : "warn",
        statusKey: health.statusKey,
        label: health.label,
        detail,
        workloadsLabel: workloadParts.join(" · "),
        actionLabel:
          network.kind === "private"
            ? "Host mappings"
            : network.kind === "vlan"
              ? "Map uplinks"
              : "Inspect",
        actionTab: networkRemovable(network) ? "hosts" : "summary",
      });
    }

    issues.sort((a, b) => (a.severity === b.severity ? 0 : a.severity === "bad" ? -1 : 1));
    return issues;
  }, [enrichedNetworks, unavailable]);

  // Filtered rows by kind & global searchQuery
  const filteredNetworks = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return enrichedNetworks.filter(({ network, cluster, site, health }) => {
      if (kindFilter === "swarm") return false;
      if (kindFilter === "private" && network.kind !== "private") return false;
      if (kindFilter === "uplink" && network.kind === "private") return false;
      if (!q) return true;

      const haystack = [
        network.name,
        network.id,
        network.kind,
        networkKindLabel(network),
        network.source,
        network.uplink,
        network.vlan != null ? `vlan ${network.vlan} ${network.vlan}` : "",
        network.private ? `vni ${network.private.vni} mtu ${network.private.mtu}` : "",
        ...(network.host_uplinks || []).map((u) => u.uplink),
        ...(network.bridges || []).map((b) => b.bridge),
        ...(network.private?.bindings || []).flatMap((b) => [b.interface, b.address]),
        cluster?.name || "",
        site?.name || "",
        health.label,
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();

      return haystack.includes(q);
    });
  }, [enrichedNetworks, kindFilter, searchQuery]);

  const handleRefresh = useCallback(async () => {
    setRefreshing(true);
    try {
      await Promise.all([reload(), ctx.apps?.refresh()]);
      onNotify("Refreshed network inventory", { tone: "info" });
    } catch {
      onNotify("Could not refresh network inventory from Nex Controller", { tone: "error" });
    } finally {
      setRefreshing(false);
    }
  }, [reload, ctx.apps, onNotify]);

  async function handleDeleteSwarmNetwork() {
    if (!swarmDeleteTarget) return;
    swarmDeleteAbortRef.current?.abort();
    const controller = new AbortController();
    swarmDeleteAbortRef.current = controller;
    setSwarmDeleteBusy(true);
    setSwarmDeleteError("");
    try {
      // Pin expected_generation to the generation captured when the confirmation modal opened so a
      // concurrent delete + recreate under the same client-supplied UUID with a new name is refused
      // rather than silently authorized by typing the old network name.
      const opID = await sendApps(
        ctx.api,
        `${appsBase(swarmDeleteTarget.clusterID)}/swarm-networks/${encodeURIComponent(swarmDeleteTarget.network.id)}`,
        "DELETE",
        { expected_generation: swarmDeleteTarget.generation },
      );
      const settled = await waitForAppsOperation(ctx.api, opID, {
        signal: controller.signal,
        failMessage: "Removing the app network failed.",
        timeoutMessage:
          "Timed out waiting for the cluster master to remove the app network. Check Activity & Tasks before retrying.",
      });
      if (!settled || controller.signal.aborted) return;
      ctx.apps?.soon();
      await ctx.apps?.refresh(swarmDeleteTarget.clusterID);
      if (controller.signal.aborted) return;
      onNotify(
        `Removal requested for app network ${swarmDeleteTarget.network.name}.`,
        { tone: "info" },
      );
      setSwarmDeleteTarget(null);
    } catch (err) {
      if (controller.signal.aborted) return;
      setSwarmDeleteError(errorText(err));
    } finally {
      if (swarmDeleteAbortRef.current === controller) {
        swarmDeleteAbortRef.current = null;
      }
      if (!controller.signal.aborted) {
        setSwarmDeleteBusy(false);
      }
    }
  }

  async function submitNetworkLinkUpdate(
    network: Network,
    patch: { mtu: number },
    successMessage: string,
  ) {
    if (!network.id || linkBusyId) return;
    const body = {
      cluster_id: network.cluster_id,
      expected_generation: resourceGeneration(network.generation),
      ...patch,
    };
    const scope = `network:${network.id}:link`;
    const request_id = stableRequestID(linkRequestsRef.current, scope, body);
    setLinkBusyId(network.id);
    setLinkError("");
    try {
      await apiRef.current(`networks/${encodeURIComponent(network.id)}`, "PATCH", {
        request_id,
        ...body,
      });
      delete linkRequestsRef.current[scope];
      setMtuEditorId(null);
      onNotify(successMessage, { tone: "success" });
      await reload();
    } catch (err) {
      setLinkError(err instanceof Error ? err.message : String(err));
    } finally {
      setLinkBusyId(null);
    }
  }

  const bondRequests = (id: string) => networkRequests(ctx.session.username, id);
  const pendingBondClusters = scopedClusters.filter((c) => bondRequests(c.id).get("network-parent"));
  const canUpdateBond = (id: string) => {
    const cluster = clusterById.get(id);
    const master = data.hosts.find((h) => h.id === cluster?.master_host_id && h.cluster_id === id);
    return !unavailable && readyHost(master) && allows(access, "network.manage", clusterPlace(data, id));
  };

  async function executeBondOpRequest(clusterID: string) {
    const requests = bondRequests(clusterID);
    const saved = requests.get("network-parent");
    if (!saved || bondLock.current || !canUpdateBond(clusterID)) return;
    bondLock.current = true;
    setBondOpBusy(true);
    setBondOpError("");
    try {
      const { path, body } = JSON.parse(saved.payload);
      await apiRef.current(path, "POST", { ...body, request_id: saved.id });
      requests.set("network-parent", undefined, saved.id);
      setResumingOp(null);
      setCancellingOp(null);
      setResumeAddresses({});
      onNotify("Network change requested.", { tone: "success" });
      await reload();
    } catch (failure) {
      if (bondRequestRejected(failure)) requests.set("network-parent", undefined, saved.id);
      setCancellingOp(null);
      setBondOpError((failure as Error).message);
    } finally {
      bondLock.current = false;
      setBondOpBusy(false);
    }
  }

  async function submitBondRequest(op: BondNetworkOperation, action: "transport" | "cancel", fields = {}) {
    const requests = bondRequests(op.cluster_id);
    if (bondLock.current || !canUpdateBond(op.cluster_id) || requests.get("network-parent")) return;
    requests.set("network-parent", {
      payload: JSON.stringify({
        path: `network-operations/${encodeURIComponent(op.operation_id)}/${action}`,
        body: { cluster_id: op.cluster_id, expected_revision: op.revision, ...fields },
      }),
      id: crypto.randomUUID(),
    });
    await executeBondOpRequest(op.cluster_id);
  }

  async function submitResumeBondOp(event: FormEvent) {
    event.preventDefault();
    if (!resumingOp?.bond || !resumingOp.bond_id) return;
    const reviewed = resumingOp;
    const current = pendingBondOps.find((op) => op.cluster_id === reviewed.cluster_id &&
      op.operation_id === reviewed.operation_id && op.revision === reviewed.revision &&
      op.stage === "waiting-for-transport-address");
    if (!current) {
      setResumingOp(null);
      setBondOpError("The operation changed. Review its current transport bindings before resuming.");
      return;
    }
    const bindings = bondTransportBindings(reviewed).map((b) => ({
      host_id: b.host_id,
      bond_id: reviewed.bond_id,
      interface: b.device!,
      address: resumeAddresses[b.host_id] || "",
    }));
    if (!bindings.length || !bindings.every((binding) => {
      const host = data.hosts.find((h) => h.id === binding.host_id && h.cluster_id === reviewed.cluster_id);
      return readyHost(host) && hostManagedExtra(host)?.private_transports?.some((transport) =>
        transport.eligible && transport.bond_id === binding.bond_id &&
        transport.interface === binding.interface && transport.address === binding.address &&
        transport.max_guest_mtu >= (reviewed.network?.private?.mtu || 1450));
    })) {
      setBondOpError("Select a current eligible transport address for every host.");
      return;
    }
    await submitBondRequest(resumingOp, "transport", { bindings });
  }

  // Initial loading state
  if (loading && data.networks.length === 0 && data.hosts.length === 0) {
    return (
      <Stack gap="md">
        <EmptyOrStaleState
          variant="loading"
          title="Loading cluster networks"
          description="Reading logical VLANs, host bridges, private VXLAN overlays, and uplink readiness from Nex Controller."
        />
      </Stack>
    );
  }

  // Unreachable Controller with no cached network inventory
  if (unavailable && data.networks.length === 0) {
    return (
      <Stack gap="md">
        <EmptyOrStaleState
          variant="error"
          title="Nex Controller is unreachable"
          description="Network inventory cannot be loaded right now. Existing VM and application networking on Nex Core hosts continues unaffected."
          actionLabel="Retry"
          onAction={() => void handleRefresh()}
          busy={refreshing}
        />
      </Stack>
    );
  }

  const scopeSummary = selectedCluster
    ? `${selectedSite ? `${selectedSite.name} · ` : ""}${selectedCluster.name}`
    : data.clusters.length === 1
      ? data.clusters[0].name
      : `All clusters (${data.clusters.length})`;

  const hasReadyHost = scopedHosts.some((h) => readyHost(h));
  const registerDisabledReason =
    registerRefusal ||
    (unavailable
      ? "Controller inventory is unavailable."
      : !hasReadyHost
        ? "At least one online host supporting managed VMs is required."
        : "");

  const activeHostCount = scopedHosts.filter((h) => !h.revoked).length;
  const reportingHostCount = scopedHosts.filter((h) => !h.revoked && h.connection === "fresh").length;
  const workloadParts: string[] = [];
  if (kpi.attachedVMs > 0) workloadParts.push(`${kpi.attachedVMs} ${kpi.attachedVMs === 1 ? "VM" : "VMs"}`);
  if (kpi.attachedApps > 0) workloadParts.push(`${kpi.attachedApps} ${kpi.attachedApps === 1 ? "app" : "apps"}`);
  const workloadsSummary = workloadParts.length > 0 ? `${workloadParts.join(" · ")} attached` : "No workloads attached";
  const hasBadIssue = readinessIssues.some((issue) => issue.severity === "bad");
  const visibleIssues = showAllIssues ? readinessIssues : readinessIssues.slice(0, 4);

  return (
    <Stack gap="md">
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <Box>
          <Title order={2} fz={22} lh={1.2}>
            Networks
          </Title>
          <Text size="xs" c="dimmed" mt={4}>
            {scopeSummary} · {scopedNetworks.length}{" "}
            {scopedNetworks.length === 1 ? "network" : "networks"} across{" "}
            {activeHostCount} {activeHostCount === 1 ? "host" : "hosts"}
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
          {swarmNetworkRows.length > 0 || canCreateSwarmNetwork ? (
            <Tooltip
              label={
                canCreateSwarmNetwork
                  ? "Create an encrypted app network for containers"
                  : "Requires an online cluster master supporting app networks and Manage applications permission"
              }
              disabled={canCreateSwarmNetwork}
            >
              <Button
                size="xs"
                variant="light"
                color="teal"
                leftSection={<IconNetworks size={14} aria-hidden="true" />}
                disabled={!canCreateSwarmNetwork}
                onClick={() => setSwarmCreateOpen(true)}
              >
                New app network
              </Button>
            </Tooltip>
          ) : null}
          <Tooltip
            label={registerDisabledReason || "Register a cluster VLAN, private VXLAN, or host bridge"}
            disabled={!registerDisabledReason}
          >
            <Button
              size="xs"
              color="nexBlue"
              leftSection={<IconPlus size={14} aria-hidden="true" />}
              disabled={Boolean(registerDisabledReason)}
              onClick={() => setFormState({ opened: true, mode: "create", network: null })}
            >
              Register network
            </Button>
          </Tooltip>
        </Group>
      </Group>

      {staleHosts.length > 0 && (
        <EmptyOrStaleState
          variant="stale"
          compact
          title={`${staleHosts.length} ${staleHosts.length === 1 ? "host is" : "hosts are"} not reporting`}
          description={`Per-host uplink and transport readiness on ${staleHosts
            .slice(0, 3)
            .map((h) => h.hostname || h.id)
            .join(", ")}${staleHosts.length > 3 ? ` (+${staleHosts.length - 3} more)` : ""} is shown as Unknown until it reports again.`}
        />
      )}

      {/* Problem-first uplink readiness strip: quiet when healthy, actionable blockers when issues occur */}
      {scopedNetworks.length > 0 && (
        readinessIssues.length > 0 ? (
          <Paper
            withBorder
            radius="md"
            p="sm"
            style={{
              backgroundColor: "var(--nex-surface)",
              borderColor: hasBadIssue
                ? "var(--mantine-color-red-text)"
                : "var(--mantine-color-orange-text)",
            }}
          >
            <Stack gap="xs">
              <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                <Group gap="xs" wrap="wrap">
                  <StatusBadge
                    status={hasBadIssue ? "error" : "needs_attention"}
                    label={`${readinessIssues.length} network readiness ${readinessIssues.length === 1 ? "issue" : "issues"}`}
                    size="xs"
                  />
                  <Text size="xs" c="dimmed">
                    {kpi.healthyCount} of {kpi.total} verified · {reportingHostCount} of {activeHostCount} hosts reporting
                  </Text>
                </Group>
                <Text size="xs" c="dimmed">
                  {workloadsSummary}
                </Text>
              </Group>

              <Stack gap={6}>
                {visibleIssues.map((issue) => (
                  <Paper
                    key={issue.key}
                    withBorder
                    radius="sm"
                    px="sm"
                    py="xs"
                    style={{ backgroundColor: "var(--nex-surface-subtle)" }}
                  >
                    <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                      <Box style={{ minWidth: 0, flex: "1 1 16rem" }}>
                        <Group gap={6} wrap="wrap">
                          <Text size="xs" fw={600}>
                            {issue.network.name}
                          </Text>
                          {isAllClusters && (
                            <Text size="11px" c="dimmed">
                              ({issue.clusterName})
                            </Text>
                          )}
                          <StatusBadge
                            status={issue.statusKey}
                            label={issue.label}
                            size="xs"
                          />
                          {issue.workloadsLabel && (
                            <Text size="11px" c="dimmed">
                              {issue.workloadsLabel} affected
                            </Text>
                          )}
                        </Group>
                        <Text size="11px" c="dimmed" mt={2}>
                          {issue.detail}
                        </Text>
                      </Box>
                      <Button
                        size="compact-xs"
                        variant="light"
                        color="nexBlue"
                        onClick={() =>
                          onOpenDrawer({
                            kind: "network",
                            id: issue.key,
                            clusterID: issue.network.cluster_id,
                            tab: issue.actionTab,
                          })
                        }
                      >
                        {issue.actionLabel}
                      </Button>
                    </Group>
                  </Paper>
                ))}
              </Stack>

              {readinessIssues.length > 4 && (
                <Group justify="flex-end">
                  <Button
                    size="compact-xs"
                    variant="subtle"
                    color="nexBlue"
                    onClick={() => setShowAllIssues((v) => !v)}
                  >
                    {showAllIssues ? "Show fewer issues" : `Show all ${readinessIssues.length} issues`}
                  </Button>
                </Group>
              )}
            </Stack>
          </Paper>
        ) : (
          <Paper
            withBorder
            radius="md"
            px="md"
            py="xs"
            style={{ backgroundColor: "var(--nex-surface)" }}
          >
            <Group justify="space-between" align="center" wrap="wrap" gap="xs">
              <Group gap="xs" wrap="wrap">
                {unavailable || staleHosts.length > 0 || kpi.healthyCount < kpi.total ? (
                  <>
                    <StatusBadge
                      status="unknown"
                      label={
                        unavailable
                          ? "Readiness unknown"
                          : `${kpi.healthyCount} of ${kpi.total} verified`
                      }
                      size="xs"
                    />
                    <Text size="xs" c="dimmed">
                      {reportingHostCount} of {activeHostCount}{" "}
                      {activeHostCount === 1 ? "host" : "hosts"} reporting
                    </Text>
                  </>
                ) : (
                  <>
                    <StatusBadge
                      status="healthy"
                      label={`All ${kpi.total} ${kpi.total === 1 ? "network" : "networks"} verified`}
                      size="xs"
                    />
                    <Text size="xs" c="dimmed">
                      across {activeHostCount} {activeHostCount === 1 ? "host" : "hosts"}
                    </Text>
                  </>
                )}
              </Group>
              <Text size="xs" c="dimmed">
                {pendingBondOps.length === 0
                  ? `0 pending bond ops · ${workloadsSummary}`
                  : `${pendingBondOps.length} pending bond ${pendingBondOps.length === 1 ? "op" : "ops"} · ${workloadsSummary}`}
              </Text>
            </Group>
          </Paper>
        )
      )}

      {/* Pending Bond + Network Operations (if any master reports one) */}
      {(pendingBondOps.length > 0 || pendingBondClusters.length > 0 || bondOpError) && (
        <Card className="nex-card" padding="md">
          <Stack gap="sm">
            <Group justify="space-between" align="center" wrap="wrap">
              <Group gap="xs">
                <IconBond size={16} />
                <Text size="sm" fw={600}>
                  Pending bond &amp; network operations
                </Text>
                <Badge size="xs" color="orange" variant="light">
                  {pendingBondOps.length}
                </Badge>
              </Group>
            </Group>

            {bondOpError && (
              <InlineAlert
                tone="error"
                withCloseButton
                onClose={() => setBondOpError("")}
              >
                <Text size="xs">{bondOpError}</Text>
              </InlineAlert>
            )}

            {!bondOpBusy && pendingBondClusters.map((cluster) => (
              <InlineAlert key={cluster.id} tone="warn">
                <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                  <Text size="xs">
                    It is not known whether the last network change in {cluster.name} arrived.
                  </Text>
                  <Button
                    size="compact-xs"
                    variant="light"
                    color="orange"
                    disabled={!canUpdateBond(cluster.id)}
                    onClick={() => void executeBondOpRequest(cluster.id)}
                  >
                    Resend same request
                  </Button>
                </Group>
              </InlineAlert>
            ))}

            {pendingBondOps.map((op) => {
              const opCluster = clusterById.get(op.cluster_id);
              const opPlace = clusterPlace(data, op.cluster_id);
              const opRefused = allows(access, "network.manage", opPlace)
                ? ""
                : refusal("continue or cancel network creation");
              const opHosts = (hostsByCluster.get(op.cluster_id) ?? []).filter((h) => !h.revoked);
              const opMaster = opHosts.find((h) => h.id === opCluster?.master_host_id);
              const opDisabled =
                Boolean(opRefused) ||
                bondOpBusy ||
                Boolean(bondRequests(op.cluster_id).get("network-parent")) ||
                unavailable ||
                !readyHost(opMaster);

              return (
                <Paper key={op.operation_id} withBorder radius="sm" p="sm">
                  <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                    <Box>
                      <Group gap="xs" wrap="wrap">
                        <Text size="xs" fw={600}>
                          {op.network?.name || "Bond and network"}
                        </Text>
                        <StatusBadge
                          status={op.status}
                          label={
                            op.stage === "waiting-for-transport-address"
                              ? "Needs configuration"
                              : statusLabel(op.status)
                          }
                          size="xs"
                        />
                      </Group>
                      <Text size="11px" c="dimmed" mt={2}>
                        Stage: {op.stage.replaceAll("-", " ")}
                        {op.bond_id ? ` · Bond ${op.bond_id}` : ""}
                        {op.error ? ` · ${op.error}` : ""}
                      </Text>
                    </Box>

                    {op.status === "needs_attention" && (
                      <Group gap="xs">
                        {op.stage === "waiting-for-transport-address" && (
                          <Button
                            size="compact-xs"
                            variant="light"
                            color="nexBlue"
                            disabled={opDisabled}
                            onClick={() => {
                              setResumingOp(op);
                              setCancellingOp(null);
                              setResumeAddresses({});
                              setBondOpError("");
                            }}
                          >
                            Resume
                          </Button>
                        )}
                        <Button
                          size="compact-xs"
                          variant="light"
                          color="red"
                          disabled={opDisabled}
                          onClick={() => {
                            setCancellingOp(op);
                            setResumingOp(null);
                            setBondOpError("");
                          }}
                        >
                          Cancel…
                        </Button>
                      </Group>
                    )}
                  </Group>

                  {resumingOp?.cluster_id === op.cluster_id && resumingOp.operation_id === op.operation_id && (
                    <form onSubmit={submitResumeBondOp}>
                      <Stack gap="xs" mt="sm" pt="sm" style={{ borderTop: "1px solid var(--nex-border)" }}>
                        <Text size="xs" fw={600}>
                          Select confirmed transport addresses to resume
                        </Text>
                        {bondTransportBindings(op).map((binding) => {
                          const h = opHosts.find((item) => item.id === binding.host_id);
                          const reqMtu = op.network?.private?.mtu || 1450;
                          const opts = (hostManagedExtra(h)?.private_transports || []).filter(
                            (opt) => opt.bond_id === op.bond_id && opt.interface === binding.device,
                          );
                          return (
                            <Group key={binding.host_id} align="flex-end" gap="xs" wrap="wrap">
                              <Select
                                size="xs"
                                label={`${h?.hostname || binding.host_id} · ${binding.device || "bond"}`}
                                placeholder="Select an addressed bond"
                                required
                                value={resumeAddresses[binding.host_id] || null}
                                disabled={bondOpBusy || h?.connection !== "fresh"}
                                style={{ flex: 1, minWidth: 220 }}
                                data={opts.map((opt) => ({
                                  value: opt.address,
                                  label: `${opt.address} · max guest MTU ${opt.max_guest_mtu}`,
                                  disabled: !opt.eligible || opt.max_guest_mtu < reqMtu,
                                }))}
                                onChange={(val) =>
                                  setResumeAddresses((cur) => ({
                                    ...cur,
                                    [binding.host_id]: val || "",
                                  }))
                                }
                              />
                              <Button
                                type="button"
                                size="xs"
                                variant="subtle"
                                color="nexBlue"
                                onClick={() =>
                                  onNavigate("hosts", {
                                    drawer: binding.host_id,
                                    drawerKind: "host",
                                    tab: "network",
                                    cluster: op.cluster_id,
                                  })
                                }
                              >
                                Configure address…
                              </Button>
                            </Group>
                          );
                        })}
                        <Group justify="flex-end" gap="xs">
                          <Button
                            type="button"
                            size="xs"
                            variant="default"
                            disabled={bondOpBusy}
                            onClick={() => setResumingOp(null)}
                          >
                            Close
                          </Button>
                          <Button
                            type="submit"
                            size="xs"
                            color="nexBlue"
                            loading={bondOpBusy}
                            disabled={
                              bondOpBusy ||
                              bondTransportBindings(op).length === 0 ||
                              !bondTransportBindings(op).every((b) => {
                                const h = opHosts.find((item) => item.id === b.host_id);
                                const reqMtu = op.network?.private?.mtu || 1450;
                                const opts = (hostManagedExtra(h)?.private_transports || []).filter(
                                  (opt) => opt.bond_id === op.bond_id && opt.interface === b.device,
                                );
                                return (
                                  h?.connection === "fresh" &&
                                  opts.some(
                                    (opt) =>
                                      opt.address === resumeAddresses[b.host_id] &&
                                      opt.eligible &&
                                      opt.max_guest_mtu >= reqMtu,
                                  )
                                );
                              })
                            }
                          >
                            Resume network creation
                          </Button>
                        </Group>
                      </Stack>
                    </form>
                  )}

                </Paper>
              );
            })}
          </Stack>
        </Card>
      )}

      {/* Filter toolbar */}
      <Group justify="space-between" align="center" wrap="wrap" gap="sm">
        <SegmentedControl
          size="xs"
          value={kindFilter}
          onChange={(val) => setKindFilter(val as NetworkKindFilter)}
          data={[
            { label: `All (${kpi.total + swarmNetworkRows.length})`, value: "all" },
            { label: `Bridge / VLAN (${kpi.vlanBridgeCount})`, value: "uplink" },
            { label: `Private (${kpi.privateCount})`, value: "private" },
            { label: `App networks (${swarmNetworkRows.length})`, value: "swarm" },
          ]}
        />

        <Group gap="xs" align="center">
          {(kindFilter !== "all" || searchQuery.trim() !== "") && (
            <>
              <Text size="xs" c="dimmed">
                Showing{" "}
                {kindFilter === "swarm"
                  ? `${filteredSwarmNetworks.length} of ${swarmNetworkRows.length}`
                  : kindFilter === "all"
                    ? `${filteredNetworks.length + filteredSwarmNetworks.length} of ${scopedNetworks.length + swarmNetworkRows.length}`
                    : `${filteredNetworks.length} of ${scopedNetworks.length}`}
              </Text>
              <Button
                size="compact-xs"
                variant="subtle"
                color="gray"
                leftSection={<IconClose size={12} />}
                onClick={() => {
                  setKindFilter("all");
                  if (searchQuery) onSearchChange("");
                }}
              >
                Clear filters
              </Button>
            </>
          )}
        </Group>
      </Group>

      {linkError && !mtuEditorId && (
        <InlineAlert tone="error" withCloseButton onClose={() => setLinkError("")}>
          <Text size="xs">{linkError}</Text>
        </InlineAlert>
      )}

      {/* Main Networks table or empty states */}
      {kindFilter !== "swarm" && (
        scopedNetworks.length === 0 ? (
        kindFilter === "all" &&
        filteredSwarmNetworks.length > 0 &&
        searchQuery.trim() !== "" ? null : (
        <EmptyOrStaleState
          variant="empty"
          title="No networks registered"
          description="Register a cluster 802.1Q VLAN, a shared network over bridges your hosts already have, a private VXLAN overlay, or an existing host bridge so virtual machines and applications can attach to it."
          actionLabel={canManageAnyNetwork && !registerDisabledReason ? "Register network" : undefined}
          onAction={
            canManageAnyNetwork && !registerDisabledReason
              ? () => setFormState({ opened: true, mode: "create", network: null })
              : undefined
          }
        />
        )
      ) : filteredNetworks.length === 0 ? (
        kindFilter === "all" && filteredSwarmNetworks.length > 0 ? null : (
        <EmptyOrStaleState
          variant="empty"
          compact
          title="No networks match your filters"
          description="Try clearing the search query or switching the network kind filter."
          actionLabel="Reset filters"
          onAction={() => {
            setKindFilter("all");
            if (searchQuery) onSearchChange("");
          }}
        />
        )
      ) : (
        <Card className="nex-card" padding={0}>
          <Table.ScrollContainer minWidth={960}>
            <Table className="nex-table" highlightOnHover verticalSpacing="sm" horizontalSpacing="md">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Network</Table.Th>
                  <Table.Th>Cluster</Table.Th>
                  <Table.Th>Kind &amp; Details</Table.Th>
                  <Table.Th>MTU</Table.Th>
                  <Table.Th>Host Readiness</Table.Th>
                  <Table.Th>Attached Workloads</Table.Th>
                  <Table.Th style={{ textAlign: "right" }}>Actions</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {filteredNetworks.map(({ network, cluster, site, hosts, health, vmCount, appCount }) => {
                  const place = clusterPlace(data, network.cluster_id);
                  const canManage = allows(access, "network.manage", place);
                  const canDelete = allows(access, "network.delete", place);
                  const removable = networkRemovable(network);
                  const discardable = networkDiscardable(network);
                  const master = hosts.find((h) => h.id === cluster?.master_host_id);
                  const masterBlocked = Boolean(hostBlocker(master));

                  const editDisabled =
                    !canManage ||
                    !removable ||
                    unavailable ||
                    masterBlocked ||
                    network.status !== "succeeded";

                  const deleteDisabled =
                    !canDelete ||
                    (!removable && !discardable) ||
                    unavailable ||
                    (!discardable && (masterBlocked || !networkRemovalReady(network)));

                  const openDrawer = (tab?: string) =>
                    onOpenDrawer({
                      kind: "network",
                      id: network.id || `op:${network.operation_id}`,
                      clusterID: network.cluster_id,
                      tab,
                    });

                  const isSelected =
                    drawerTarget?.kind === "network" && drawerTarget.id === network.id;

                  return (
                    <Table.Tr
                      key={network.id || `op:${network.operation_id}`}
                      style={
                        isSelected
                          ? { backgroundColor: "var(--nex-surface-subtle)" }
                          : undefined
                      }
                    >
                      {/* Name */}
                      <Table.Td>
                        <Box style={{ minWidth: 0 }}>
                          <Button
                            variant="subtle"
                            size="compact-xs"
                            color="nexBlue"
                            px={0}
                            fw={600}
                            onClick={() => openDrawer("summary")}
                          >
                            {network.name}
                          </Button>
                          <Text size="11px" c="dimmed" ff="monospace" truncate>
                            {network.kind === "private" && network.private
                              ? `VNI ${network.private.vni || "pending"} · MTU ${network.private.mtu}`
                              : network.kind === "shared"
                                ? network.bridges ? `On ${network.bridges.length} of ${hosts.length} ${hosts.length === 1 ? "host" : "hosts"}` : "Hosts unknown"
                                : network.uplink
                                  ? `Uplink ${network.uplink}${network.source ? ` · ${network.source}` : ""}`
                                  : network.source || "-"}
                          </Text>
                        </Box>
                      </Table.Td>

                      {/* Cluster */}
                      <Table.Td>
                        <Stack gap={1}>
                          <Text size="xs" fw={500}>
                            {cluster?.name || network.cluster_id}
                          </Text>
                          {isAllClusters && site && (
                            <Text size="11px" c="dimmed">
                              {site.name}
                            </Text>
                          )}
                        </Stack>
                      </Table.Td>

                      {/* Kind & VLAN / Overlay badge */}
                      <Table.Td>
                        <Group gap={6} wrap="wrap">
                          <Badge
                            size="xs"
                            variant="light"
                            color={networkKindColor(network)}
                          >
                            {networkKindLabel(network)}
                          </Badge>
                          {!removable && (
                            <Badge size="xs" variant="outline" color="gray">
                              Host-local
                            </Badge>
                          )}
                        </Group>
                      </Table.Td>

                      {/* MTU (click to edit on cluster VLANs) */}
                      <Table.Td>
                        {network.kind === "vlan" && removable ? (
                          (() => {
                            const currentMTU = network.mtu || 1500;
                            const isOpen = mtuEditorId === network.id;
                            const parsedDraft =
                              typeof mtuDraft === "number" ? mtuDraft : Number.parseInt(String(mtuDraft), 10);
                            const draftValid =
                              Number.isInteger(parsedDraft) && parsedDraft >= 1280 && parsedDraft <= 9216;
                            const busy = linkBusyId === network.id;
                            const anyLinkBusy = Boolean(linkBusyId);
                            const linkDisabledReason = !canManage
                              ? refusal("edit network MTU")
                              : unavailable
                                ? "Controller inventory is unavailable."
                                : masterBlocked
                                  ? hostBlocker(master) || "Cluster master is unavailable."
                                  : network.status !== "succeeded"
                                    ? "Wait for the network registration to finish."
                                    : "";

                            return (
                              <Popover
                                opened={isOpen}
                                onChange={(open) => {
                                  if (!open) {
                                    setMtuEditorId(null);
                                    setLinkError("");
                                  }
                                }}
                                position="bottom-start"
                                withArrow
                                trapFocus
                                shadow="md"
                                width={272}
                              >
                                <Popover.Target>
                                  <Tooltip
                                    label={linkDisabledReason || "Click to edit host VLAN & bridge MTU"}
                                  >
                                    <Box style={{ display: "inline-flex" }}>
                                      <Button
                                        variant="subtle"
                                        size="compact-xs"
                                        color="nexBlue"
                                        disabled={Boolean(linkDisabledReason) || anyLinkBusy}
                                        loading={busy && isOpen}
                                        rightSection={<IconEdit size={14} aria-hidden="true" />}
                                        ff="monospace"
                                        aria-label={`Edit MTU for ${network.name} (currently ${currentMTU})`}
                                        onClick={() => {
                                          setLinkError("");
                                          setMtuDraft(currentMTU);
                                          setMtuEditorId(isOpen ? null : network.id);
                                        }}
                                      >
                                        {currentMTU}
                                      </Button>
                                    </Box>
                                  </Tooltip>
                                </Popover.Target>
                                <Popover.Dropdown>
                                  <form
                                    onSubmit={(event) => {
                                      event.preventDefault();
                                      if (!draftValid || anyLinkBusy) return;
                                      void submitNetworkLinkUpdate(
                                        network,
                                        { mtu: parsedDraft },
                                        `Queued MTU ${parsedDraft} update for ${network.name}.`,
                                      );
                                    }}
                                  >
                                    <Stack gap="xs">
                                      {isOpen && linkError && (
                                        <InlineAlert
                                          tone="error"
                                          withCloseButton
                                          onClose={() => setLinkError("")}
                                        >
                                          <Text size="xs">{linkError}</Text>
                                        </InlineAlert>
                                      )}
                                      <NumberInput
                                        size="xs"
                                        label="Interface MTU (bytes)"
                                        description="1280 to 9216. Must not exceed host uplink MTU."
                                        min={1280}
                                        max={9216}
                                        step={100}
                                        allowDecimal={false}
                                        value={mtuDraft}
                                        onChange={setMtuDraft}
                                        error={
                                          !draftValid ? "Enter an MTU between 1280 and 9216." : undefined
                                        }
                                      />
                                      <Group gap={6}>
                                        <Button
                                          type="button"
                                          size="compact-xs"
                                          variant={parsedDraft === 1500 ? "light" : "default"}
                                          color="nexBlue"
                                          onClick={() => setMtuDraft(1500)}
                                        >
                                          1500
                                        </Button>
                                        <Button
                                          type="button"
                                          size="compact-xs"
                                          variant={parsedDraft === 9000 ? "light" : "default"}
                                          color="nexBlue"
                                          onClick={() => setMtuDraft(9000)}
                                        >
                                          9000
                                        </Button>
                                      </Group>
                                      <Group justify="flex-end" gap="xs" mt={2}>
                                        <Button
                                          type="button"
                                          size="compact-xs"
                                          variant="default"
                                          disabled={busy}
                                          onClick={() => setMtuEditorId(null)}
                                        >
                                          Cancel
                                        </Button>
                                        <Button
                                          type="submit"
                                          size="compact-xs"
                                          color="nexBlue"
                                          loading={busy}
                                          disabled={!draftValid || parsedDraft === currentMTU}
                                        >
                                          Apply MTU
                                        </Button>
                                      </Group>
                                    </Stack>
                                  </form>
                                </Popover.Dropdown>
                              </Popover>
                            );
                          })()
                        ) : network.kind === "private" && network.private ? (
                          <Tooltip label="Private overlay MTU is set when the network is created">
                            <Text size="xs" ff="monospace" c="dimmed">
                              {network.private.mtu}
                            </Text>
                          </Tooltip>
                        ) : (
                          <Text size="xs" c="dimmed">
                            -
                          </Text>
                        )}
                      </Table.Td>

                      {/* Host Readiness */}
                      <Table.Td>
                        <Stack gap={3}>
                          <Group gap={6} wrap="nowrap">
                            <StatusBadge
                              status={health.statusKey}
                              label={health.label}
                              size="xs"
                            />
                            {health.totalCount > 0 && (
                              <Text size="11px" c="dimmed" style={{ whiteSpace: "nowrap" }}>
                                {health.readyCount} / {health.totalCount} ready
                              </Text>
                            )}
                          </Group>
                          {health.error && (
                            <Text size="11px" c="red" lineClamp={1} title={health.error}>
                              {health.error}
                            </Text>
                          )}
                        </Stack>
                      </Table.Td>

                      {/* Attached Workloads */}
                      <Table.Td>
                        <Group gap={6} wrap="wrap">
                          {vmCount === 0 && appCount === 0 ? (
                            <Text size="xs" c="dimmed">
                              None
                            </Text>
                          ) : (
                            <>
                              {vmCount > 0 && (
                                <Badge
                                  component="button"
                                  type="button"
                                  size="xs"
                                  variant="light"
                                  color="nexBlue"
                                  leftSection={<IconVm size={12} aria-hidden="true" />}
                                  style={{ cursor: "pointer", border: 0 }}
                                  onClick={() => openDrawer("workloads")}
                                >
                                  {vmCount} {vmCount === 1 ? "VM" : "VMs"}
                                </Badge>
                              )}
                              {appCount > 0 && (
                                <Badge
                                  component="button"
                                  type="button"
                                  size="xs"
                                  variant="light"
                                  color="teal"
                                  leftSection={<IconApplication size={12} aria-hidden="true" />}
                                  style={{ cursor: "pointer", border: 0 }}
                                  onClick={() => openDrawer("workloads")}
                                >
                                  {appCount} {appCount === 1 ? "App" : "Apps"}
                                </Badge>
                              )}
                            </>
                          )}
                        </Group>
                      </Table.Td>

                      {/* Actions */}
                      <Table.Td style={{ textAlign: "right" }}>
                        <Group gap={4} justify="flex-end" wrap="nowrap">
                          <Tooltip label="Inspect network">
                            <ActionIcon
                              size="sm"
                              variant="subtle"
                              color="nexBlue"
                              aria-label={`Inspect ${network.name}`}
                              onClick={() => openDrawer("summary")}
                            >
                              <IconShow size={15} aria-hidden="true" />
                            </ActionIcon>
                          </Tooltip>

                          {removable && (
                            <Tooltip
                              label={
                                network.kind === "private"
                                  ? "Host transport mappings"
                                  : network.kind === "shared"
                                    ? "Hosts in this network"
                                    : "Edit host uplinks"
                              }
                            >
                              <ActionIcon
                                size="sm"
                                variant="subtle"
                                color="nexBlue"
                                aria-label={`Host mappings for ${network.name}`}
                                onClick={() => openDrawer("hosts")}
                              >
                                <IconHosts size={15} aria-hidden="true" />
                              </ActionIcon>
                            </Tooltip>
                          )}

                          <Tooltip
                            label={
                              !canManage
                                ? refusal("change networks")
                                : !removable
                                  ? "Host-local bridges are managed on their host"
                                  : editDisabled
                                    ? "Cluster master must be online and reporting"
                                    : network.kind === "shared"
                                      ? "Edit name and hosts"
                                      : "Rename network"
                            }
                          >
                            <ActionIcon
                              size="sm"
                              variant="subtle"
                              color="gray"
                              aria-label={`Edit ${network.name}`}
                              disabled={editDisabled}
                              onClick={() =>
                                setFormState({ opened: true, mode: "edit", network })
                              }
                            >
                              <IconEdit size={15} aria-hidden="true" />
                            </ActionIcon>
                          </Tooltip>

                          {(removable || discardable) && (
                            <Tooltip
                              label={
                                !canDelete
                                  ? refusal("remove networks")
                                  : discardable
                                    ? "Discard failed registration"
                                    : deleteDisabled
                                      ? "Cluster master must be online and network ready to remove"
                                      : "Remove network"
                              }
                            >
                              <ActionIcon
                                size="sm"
                                variant="subtle"
                                color="red"
                                aria-label={`Remove ${network.name}`}
                                disabled={deleteDisabled}
                                onClick={() => setDeleteTarget(network)}
                              >
                                <IconDelete size={15} aria-hidden="true" />
                              </ActionIcon>
                            </Tooltip>
                          )}
                        </Group>
                      </Table.Td>
                    </Table.Tr>
                  );
                })}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        </Card>
      ))}

      {/* Docker Swarm overlay networks section */}
      {(kindFilter === "all" || kindFilter === "swarm") &&
        (swarmNetworkRows.length > 0 || kindFilter === "swarm") && (
          <Stack gap="xs">
            <Group justify="space-between" align="center" wrap="wrap" gap="xs">
              <Group gap="xs">
                <IconNetworks size={16} />
                <Text size="sm" fw={700}>
                  App networks
                </Text>
                <Badge size="xs" variant="light" color="teal">
                  {filteredSwarmNetworks.length}
                </Badge>
              </Group>
              <Text size="xs" c="dimmed">
                Encrypted multi-host overlays managed by each cluster master for container
                applications.
              </Text>
            </Group>

            {filteredSwarmNetworks.length === 0 ? (
              <EmptyOrStaleState
                variant="empty"
                compact
                title={
                  swarmNetworkRows.length === 0
                    ? "No app networks yet"
                    : "No app networks match your search"
                }
                description={
                  swarmNetworkRows.length === 0
                    ? "Create an encrypted app network to isolate or group container applications."
                    : "Try clearing the search filter."
                }
                actionLabel={
                  swarmNetworkRows.length === 0 && canCreateSwarmNetwork
                    ? "New app network"
                    : undefined
                }
                onAction={
                  swarmNetworkRows.length === 0 && canCreateSwarmNetwork
                    ? () => setSwarmCreateOpen(true)
                    : undefined
                }
              />
            ) : (
              <Card className="nex-card" padding={0}>
                <Table.ScrollContainer minWidth={820}>
                  <Table
                    className="nex-table"
                    highlightOnHover
                    verticalSpacing="sm"
                    horizontalSpacing="md"
                  >
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>Network</Table.Th>
                        <Table.Th>Cluster</Table.Th>
                        <Table.Th>Options</Table.Th>
                        <Table.Th>IPAM &amp; MTU</Table.Th>
                        <Table.Th>Status</Table.Th>
                        <Table.Th>Attached Apps</Table.Th>
                        <Table.Th style={{ textAlign: "right" }}>Actions</Table.Th>
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {filteredSwarmNetworks.map((row) => {
                        const sn = row.network;
                        const deleteBlockedReason = row.builtin
                          ? "The default shared app network cannot be removed."
                          : sn.state === "removing"
                            ? "Removal is already in progress on the cluster master."
                            : !row.canDelete
                              ? refusal("remove app networks")
                              : !row.masterReady
                                ? "Cluster master must be online and reporting."
                                : row.appCount > 0
                                  ? `Detach ${row.appNames.slice(0, 2).join(", ")}${row.appCount > 2 ? ` (+${row.appCount - 2} more)` : ""} before removing.`
                                  : row.keptNames.length > 0
                                    ? `Kept application ${row.keptNames[0]} still references this network.`
                                    : "";
                        const labelEntries = Object.entries(sn.labels ?? {});

                        return (
                          <Table.Tr key={`${row.clusterID}:${sn.id}`}>
                            <Table.Td>
                              <Stack gap={2}>
                                <Group gap={6} wrap="nowrap">
                                  <Text size="xs" fw={600} ff="monospace">
                                    {sn.name}
                                  </Text>
                                  {row.builtin && (
                                    <Badge size="xs" variant="light" color="gray">
                                      Default
                                    </Badge>
                                  )}
                                </Group>
                                {labelEntries.length > 0 && (
                                  <Text size="11px" c="dimmed" truncate>
                                    {labelEntries.map(([k, v]) => `${k}=${v}`).join(", ")}
                                  </Text>
                                )}
                              </Stack>
                            </Table.Td>

                            <Table.Td>
                              <Stack gap={1}>
                                <Text size="xs" fw={500}>
                                  {row.clusterName}
                                </Text>
                                {isAllClusters && row.siteName && (
                                  <Text size="11px" c="dimmed">
                                    {row.siteName}
                                  </Text>
                                )}
                              </Stack>
                            </Table.Td>

                            <Table.Td>
                              <Group gap={4} wrap="wrap">
                                <Badge
                                  size="xs"
                                  variant="light"
                                  color="teal"
                                  leftSection={<IconLocked size={12} />}
                                >
                                  Encrypted
                                </Badge>
                                {sn.internal && (
                                  <Badge size="xs" variant="light" color="violet">
                                    Internal
                                  </Badge>
                                )}
                                {sn.attachable && (
                                  <Badge size="xs" variant="light" color="nexBlue">
                                    Attachable
                                  </Badge>
                                )}
                              </Group>
                            </Table.Td>

                            <Table.Td>
                              <Stack gap={2}>
                                <Text size="xs" ff="monospace">
                                  {sn.subnet || "Auto (172.31.0.0/16)"}
                                </Text>
                                <Text size="11px" c="dimmed" ff="monospace">
                                  {[
                                    sn.gateway ? `gw ${sn.gateway}` : "",
                                    sn.ip_range ? `range ${sn.ip_range}` : "",
                                    sn.mtu ? `MTU ${sn.mtu}` : "MTU 1450",
                                  ]
                                    .filter(Boolean)
                                    .join(" · ")}
                                </Text>
                              </Stack>
                            </Table.Td>

                            <Table.Td>
                              <Stack gap={2}>
                                <StatusBadge
                                  status={
                                    !row.masterReady
                                      ? "unknown"
                                      : sn.state === "ready"
                                        ? "healthy"
                                        : sn.state === "error"
                                          ? "failed"
                                          : "pending"
                                  }
                                  label={
                                    !row.masterReady
                                      ? "Unknown (stale)"
                                      : sn.state === "ready"
                                        ? "Ready"
                                        : sn.state === "error"
                                          ? "Error"
                                          : sn.state === "removing"
                                            ? "Removing"
                                            : "Pending"
                                  }
                                  size="xs"
                                />
                                {sn.error && (
                                  <Text size="11px" c="red" lineClamp={2} title={sn.error}>
                                    {sn.error}
                                  </Text>
                                )}
                              </Stack>
                            </Table.Td>

                            <Table.Td>
                              {row.appCount === 0 ? (
                                <Text size="xs" c="dimmed">
                                  None
                                </Text>
                              ) : (
                                <Tooltip label={row.appNames.join(", ")}>
                                  <Badge
                                    size="xs"
                                    variant="light"
                                    color="teal"
                                    leftSection={<IconApplication size={12} aria-hidden="true" />}
                                  >
                                    {row.appCount} {row.appCount === 1 ? "App" : "Apps"}
                                  </Badge>
                                </Tooltip>
                              )}
                            </Table.Td>

                            <Table.Td style={{ textAlign: "right" }}>
                              {!row.builtin && (
                                <Tooltip label={deleteBlockedReason || "Remove app network"}>
                                  <ActionIcon
                                    size="sm"
                                    variant="subtle"
                                    color="red"
                                    aria-label={`Remove app network ${sn.name}`}
                                    disabled={Boolean(deleteBlockedReason)}
                                    onClick={() => {
                                      setSwarmDeleteError("");
                                      setSwarmDeleteTarget({
                                        clusterID: row.clusterID,
                                        clusterName: row.clusterName,
                                        generation: row.generation,
                                        network: sn,
                                      });
                                    }}
                                  >
                                    <IconDelete size={15} aria-hidden="true" />
                                  </ActionIcon>
                                </Tooltip>
                              )}
                            </Table.Td>
                          </Table.Tr>
                        );
                      })}
                    </Table.Tbody>
                  </Table>
                </Table.ScrollContainer>
              </Card>
            )}
          </Stack>
        )}

      {/* Right-hand Network Inspector Drawer */}
      <NetworkDrawer
        key={JSON.stringify([drawerTarget?.clusterID, drawerTarget?.id])}
        ctx={ctx}
        drawerTarget={drawerTarget}
        onClose={() => onOpenDrawer(null)}
        onNavigate={onNavigate}
        onNotify={onNotify}
        onEditNetwork={(net) => setFormState({ opened: true, mode: "edit", network: net })}
        onDeleteNetwork={(net) => setDeleteTarget(net)}
      />

      {/* Register & Edit Network Modal */}
      <NetworkFormModal
        opened={formState.opened}
        mode={formState.mode}
        network={formState.network}
        defaultClusterID={clusterID}
        ctx={ctx}
        onClose={() => setFormState((prev) => ({ ...prev, opened: false }))}
        onNotify={onNotify}
        onOpenHostMappings={(net) =>
          onOpenDrawer({
            kind: "network",
            id: net.id,
            clusterID: net.cluster_id,
            tab: "hosts",
          })
        }
      />

      <ConfirmModal
        key={JSON.stringify([cancellingOp?.cluster_id, cancellingOp?.operation_id])}
        opened={Boolean(cancellingOp)}
        onClose={() => setCancellingOp(null)}
        onConfirm={() => cancellingOp ? submitBondRequest(cancellingOp, "cancel") : undefined}
        title="Cancel network creation?"
        targetName={cancellingOp?.network?.name || cancellingOp?.operation_id || ""}
        confirmLabel="Cancel network creation"
        cancelLabel="Keep waiting"
        disabled={!cancellingOp || !canUpdateBond(cancellingOp.cluster_id)}
        description="Stop further child creation for this request. Existing bond and network resources remain available."
      />

      {/* Exact-target Delete / Discard Network ConfirmModal */}
      <DeleteNetworkModal
        key={deleteTarget?.id}
        opened={Boolean(deleteTarget)}
        network={deleteTarget}
        ctx={ctx}
        onClose={() => setDeleteTarget(null)}
        onNotify={onNotify}
        onDeleted={() => {
          if (drawerTarget?.kind === "network" && drawerTarget.id === deleteTarget?.id) {
            onOpenDrawer(null);
          }
        }}
      />

      <SwarmNetworkCreateModal
        opened={swarmCreateOpen}
        clusterID={selectedCluster ? selectedCluster.id : swarmCreateClusters.length === 1 ? swarmCreateClusters[0].id : ""}
        clusterOptions={swarmClusterOptions}
        ctx={ctx}
        onClose={() => setSwarmCreateOpen(false)}
        onCreated={(created) => {
          onNotify(
            `App network ${created.name} saved.`,
            { tone: "success" },
          );
        }}
      />

      <ConfirmModal
        opened={Boolean(swarmDeleteTarget)}
        onClose={() => {
          if (!swarmDeleteBusy) {
            setSwarmDeleteTarget(null);
            setSwarmDeleteError("");
          }
        }}
        onConfirm={() => void handleDeleteSwarmNetwork()}
        title="Remove app network?"
        targetName={swarmDeleteTarget?.network.name ?? ""}
        confirmLabel="Remove app network"
        busy={swarmDeleteBusy}
        error={swarmDeleteError}
        description={
          swarmDeleteTarget
            ? `Remove the encrypted app network ${swarmDeleteTarget.network.name} from ${swarmDeleteTarget.clusterName}. Each host removes it shortly.`
            : ""
        }
      />
    </Stack>
  );
}
