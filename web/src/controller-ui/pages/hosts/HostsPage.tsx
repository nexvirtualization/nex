// SPDX-License-Identifier: AGPL-3.0-only
// Hosts & cluster page: one panel with the cluster's totals and one row per host. Updates, cluster
// settings and host details open from it.
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  ActionIcon,
  Button,
  Checkbox,
  Group,
  Menu,
  Modal,
  SegmentedControl,
  Stack,
  Text,
  Title,
  Tooltip,
  VisuallyHidden,
} from "@mantine/core";
import {
  IconApplication,
  IconClose,
  IconCluster,
  IconConsole,
  IconDelete,
  IconEdit,
  IconHostUpdate,
  IconKey,
  IconMaintenance,
  IconMigrate,
  IconMoreVertical,
  IconPlus,
  IconPower,
  IconProtected,
  IconRefresh,
  IconReturn,
  IconRevoked,
  IconSettings,
  IconVm,
  IconWarning,
} from "../../../icons";
import { ConfirmModal, EmptyOrStaleState, InlineAlert, type ControllerPageProps } from "../..";
import "./hosts.css";
import { allows, clusterPlace, refusal } from "../../../access";
import { appLogo, appsReportBlock } from "../../../apps-model";
import { channelLabel } from "../../../channel";
import { evacuationSummary, type ImageAction, type Member, type MembersReport } from "../../../cluster-types";
import { guestLogoID, guestLogoSrc } from "../../../guest-os";
import { hostHealth, hostUptimeSeconds } from "../../../host-model";
import { hostPowerActions, hostPowerBlocker, type HostPowerAction } from "../../../host-power";
import { heldRequestID, relativeTime } from "../../../labels";
import { hostActionStates } from "../../../object-actions";
import { useClusterReadings } from "../../../readings";
import type { Cluster, Host, Place } from "../../../types";
import { formatBytes, formatUptime } from "../../format";
import { buildRouteHash } from "../../routes";
import { useReturnFocus } from "../../use-return-focus";
import { isAppHostUnknown, naturalCompare, resolveAppPlacementHostIDs } from "../workloads/workloads-model";
import { ClusterRenameModal, clusterRenameBlocker } from "./ClusterRenameModal";
import { UpdateModals, UpdatesDrawer } from "./ClusterUpdates";
import { EvacuationModal, type EvacuationModalMode } from "./EvacuationModal";
import { computeImageActions, formatRelease, hostCoreVersion, hostImageFromInventory } from "./host-updates";
import { HostInspectorDrawer } from "./HostInspectorDrawer";
import {
  appWorkload,
  clusterStatus,
  clusterTotals,
  gaugeLevel,
  gaugePercent,
  hostReading,
  hostReporting,
  hostStateNote,
  hostUpdateState,
  localDisksByHost,
  vmWorkload,
  type Gauge,
  type GaugeKind,
  type Workload,
} from "./hosts-summary";
import { useClusterUpdates } from "./use-cluster-updates";

function hostIP(host: Host): string {
  return (
    host.inventory?.nics
      ?.find((n) => n.name === "br0")
      ?.addresses?.find((a) => /^\d+\.\d+\.\d+\.\d+\/\d+$/.test(a))
      ?.replace(/\/\d+$/, "") || ""
  );
}

// A disabled menu item cannot show a tooltip itself, so its wrapper gives the reason.
const MenuReason = ({ why, children }: { why: string; children: ReactNode }) => (
  <Tooltip label={why} disabled={!why} position="left">
    <div>{children}</div>
  </Tooltip>
);

type HostFilter = "all" | "online" | "attention";

const GAUGES: { kind: GaugeKind; label: string; amount: (value: number) => string }[] = [
  { kind: "cpu", label: "Processor", amount: (cores) => `${cores.toFixed(1)} cores` },
  { kind: "memory", label: "Memory", amount: formatBytes },
  { kind: "disk", label: "Local disk", amount: formatBytes },
];

const NoReading = () => (
  <>
    <span aria-hidden="true">-</span>
    <VisuallyHidden>No reading</VisuallyHidden>
  </>
);

function Ring({ kind, label, reading, amount }: {
  kind: GaugeKind;
  label: string;
  reading: Gauge | null;
  amount: (value: number) => string;
}) {
  const percent = reading ? gaugePercent(reading) : null;
  const level = percent === null ? undefined : gaugeLevel(kind, percent);
  return (
    <div
      className="hosts-ring"
      data-kind={kind}
      data-level={level}
      title={reading ? `${amount(reading.used)} of ${amount(reading.total)} used` : undefined}
    >
      <svg viewBox="0 0 48 48" width={50} height={50} aria-hidden="true">
        <circle className="hosts-ring-track" cx="24" cy="24" r="19" />
        {percent !== null && percent > 0 && (
          <circle
            cx="24"
            cy="24"
            r="19"
            pathLength={100}
            strokeDasharray={`${Math.max(2, percent)} 100`}
            transform="rotate(-90 24 24)"
          />
        )}
      </svg>
      <div>
        <strong>
          {percent !== null ? `${percent}%` : <NoReading />}
          {level && <IconWarning size={16} role="img" aria-label={level === "bad" ? "Very high" : "High"} />}
        </strong>
        <span className="hosts-sub">{label}</span>
      </div>
    </div>
  );
}

type RowWorkload = Workload & { clusterID: string; logo: string };
const MAX_LOGOS = 6;

// Whether a logo is so dark all over that it disappears on the dark panel.
function isDarkLogo(image: HTMLImageElement): boolean {
  const size = 24;
  const canvas = document.createElement("canvas");
  canvas.width = canvas.height = size;
  const context = canvas.getContext("2d");
  if (!context) return false;
  context.drawImage(image, 0, 0, size, size);
  const { data } = context.getImageData(0, 0, size, size);
  const linear = (value: number) => (value / 255) ** 2.2;
  let drawn = 0;
  let dark = 0;
  for (let i = 0; i < data.length; i += 4) {
    if (data[i + 3] < 128) continue;
    drawn += 1;
    if (0.2126 * linear(data[i]) + 0.7152 * linear(data[i + 1]) + 0.0722 * linear(data[i + 2]) < 0.04) dark += 1;
  }
  return dark > drawn * 0.8;
}

function WorkloadLogo({ item }: { item: RowWorkload }) {
  const [broken, setBroken] = useState(false);
  const [dark, setDark] = useState(false);
  useEffect(() => setBroken(false), [item.logo]);
  const title = `${item.name}, ${item.state.toLowerCase()}`;
  const Fallback = item.kind === "vm" ? IconVm : IconApplication;
  return (
    <a
      className="hosts-logo"
      href={buildRouteHash("workloads", { cluster: item.clusterID }, { kind: item.kind, id: item.id, clusterID: item.clusterID })}
      title={title}
      aria-label={title}
      data-idle={item.idle || undefined}
      data-dark={dark || undefined}
    >
      {item.logo && !broken ? (
        <img
          src={item.logo}
          alt=""
          width={30}
          height={30}
          onLoad={(event) => setDark(isDarkLogo(event.currentTarget))}
          onError={() => setBroken(true)}
        />
      ) : (
        <Fallback size={30} aria-hidden="true" />
      )}
    </a>
  );
}

const WaitingCount = ({ count }: { count: number }) =>
  count > 0 && (
    <span className="hosts-count">
      {count}
      <VisuallyHidden> waiting</VisuallyHidden>
    </span>
  );

export function HostsPage({
  ctx,
  clusterID,
  searchQuery,
  onNotify,
  onOpenConsole,
  drawerTarget,
  onOpenDrawer,
}: ControllerPageProps) {
  const { data } = ctx;

  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;
  const ensureFullHostsRef = useRef(ctx.ensureFullHosts);
  ensureFullHostsRef.current = ctx.ensureFullHosts;

  const [refreshing, setRefreshing] = useState(false);
  const [refreshTick, setRefreshTick] = useState(0);
  const [renameClusterID, setRenameClusterID] = useState("");
  const [hostFilter, setHostFilter] = useState<HostFilter>("all");
  useReturnFocus(Boolean(drawerTarget));

  // Summary refreshes omit disks, bond choices and other host details.
  useEffect(() => {
    if (!ctx.unavailable) void ensureFullHostsRef.current?.();
  }, [clusterID, ctx.unavailable, ctx.sseVersion, refreshTick]);

  const isAllClusters = !clusterID || clusterID === "*";
  const selectedCluster = useMemo(
    () => (isAllClusters ? undefined : data.clusters.find((c) => c.id === clusterID)),
    [data.clusters, isAllClusters, clusterID],
  );
  const activeCluster: Cluster | undefined = useMemo(
    () => selectedCluster ?? (data.clusters.length === 1 ? data.clusters[0] : undefined),
    [selectedCluster, data.clusters],
  );
  useEffect(() => setRenameClusterID(""), [activeCluster?.id]);
  const activeSite = useMemo(
    () => (activeCluster ? data.sites.find((s) => s.id === activeCluster.site_id) : undefined),
    [data.sites, activeCluster],
  );

  const scopedHosts = useMemo(
    () => (isAllClusters ? data.hosts : data.hosts.filter((h) => h.cluster_id === clusterID)),
    [data.hosts, isAllClusters, clusterID],
  );
  const scopedClusterIDs = useMemo(
    () => [...new Set(scopedHosts.map((h) => h.cluster_id).filter(Boolean))],
    [scopedHosts],
  );

  // Use shared useClusterReadings for the active cluster (members + HA)
  const activePlace: Place | undefined = activeCluster
    ? clusterPlace(data, activeCluster.id)
    : undefined;
  const canReadActiveConfig = activeCluster
    ? allows(ctx.access, "config.read", activePlace)
    : false;
  const readings = useClusterReadings(
    ctx.api,
    activeCluster?.id || "",
    { members: Boolean(activeCluster), ha: Boolean(activeCluster) },
    `${ctx.sseVersion ?? 0}:${refreshTick}`,
    canReadActiveConfig,
    ctx.unavailable,
  );

  // Additional cluster membership reports when viewing All Clusters with >1 cluster or inspecting another cluster
  const [extraMembers, setExtraMembers] = useState<Record<string, MembersReport | undefined>>({});
  const [membersReadErrors, setMembersErrors] = useState<Record<string, string | undefined>>({});
  const [powerModal, setPowerModal] = useState<{ host: Host; action: HostPowerAction } | null>(null);
  const [powerDowntimeAck, setPowerDowntimeAck] = useState(false);
  const [powerBusy, setPowerBusy] = useState(false);
  const [powerError, setPowerError] = useState("");
  const heldPower = useRef({ id: "", signature: "" });

  const refreshClusterMembers = useCallback(async (cid: string) => {
    if (!cid) return;
    try {
      const report = await apiRef.current<MembersReport>(
        `clusters/${encodeURIComponent(cid)}/members`,
      );
      setExtraMembers((prev) => ({ ...prev, [cid]: report }));
      setMembersErrors((prev) => ({ ...prev, [cid]: "" }));
      setRefreshTick((t) => t + 1);
    } catch (err) {
      setMembersErrors((prev) => ({
        ...prev,
        [cid]: err instanceof Error ? err.message : String(err),
      }));
      setRefreshTick((t) => t + 1);
    }
  }, []);

  const extraReadableClusterKey = useMemo(
    () =>
      scopedClusterIDs
        .filter(
          (cid) =>
            cid &&
            cid !== activeCluster?.id &&
            allows(ctx.access, "config.read", clusterPlace(data, cid)),
        )
        .sort()
        .join(","),
    [scopedClusterIDs, activeCluster?.id, ctx.access, data],
  );
  useEffect(() => {
    if (ctx.unavailable || !extraReadableClusterKey) return;
    const ids = extraReadableClusterKey.split(",").filter(Boolean);
    if (!ids.length) return;
    let disposed = false;
    void Promise.allSettled(
      ids.map(async (cid) => {
        const rep = await apiRef.current<MembersReport>(
          `clusters/${encodeURIComponent(cid)}/members`,
        );
        return { cid, rep };
      }),
    ).then((results) => {
      if (disposed) return;
      const nextMap: Record<string, MembersReport | undefined> = {};
      const nextErr: Record<string, string | undefined> = {};
      results.forEach((res, idx) => {
        const cid = ids[idx];
        if (res.status === "fulfilled") {
          nextMap[cid] = res.value.rep;
          nextErr[cid] = "";
        } else {
          nextErr[cid] = res.reason instanceof Error ? res.reason.message : String(res.reason);
        }
      });
      setExtraMembers((prev) => ({ ...prev, ...nextMap }));
      setMembersErrors((prev) => ({ ...prev, ...nextErr }));
    });
    return () => {
      disposed = true;
    };
  }, [extraReadableClusterKey, ctx.unavailable, ctx.sseVersion, refreshTick]);

  const membersByCluster = useMemo<Record<string, MembersReport | undefined>>(() => {
    const merged: Record<string, MembersReport | undefined> = { ...extraMembers };
    if (activeCluster && readings.members) {
      const existing = merged[activeCluster.id];
      if (!existing || (readings.members.generation ?? 0) > (existing.generation ?? 0)) {
        merged[activeCluster.id] = readings.members;
      }
    }
    return merged;
  }, [extraMembers, activeCluster, readings.members]);

  // The active cluster's membership is read again on every change, so its latest read decides.
  const membersErrors = useMemo(
    () =>
      activeCluster
        ? {
            ...membersReadErrors,
            [activeCluster.id]: readings.membersFailed
              ? membersReadErrors[activeCluster.id] || "Cluster membership could not be read."
              : "",
          }
        : membersReadErrors,
    [membersReadErrors, activeCluster, readings.membersFailed],
  );

  const updates = useClusterUpdates({ ctx, activeCluster, activePlace, scopedHosts, refreshTick, onNotify });
  const { rollout, rolloutView, rolloutReadError, hostUpdateBusy, runHostImageAction, openHostUpdateModal } = updates;

  // Host cards and the inspector share the maintenance and evacuation dialogs.
  const [evacModal, setEvacModal] = useState<{
    clusterID: string;
    member: Member;
    mode: EvacuationModalMode;
  } | null>(null);

  const [maintModal, setMaintModal] = useState<{
    clusterID: string;
    member: Member;
  } | null>(null);
  const [maintBusy, setMaintBusy] = useState(false);
  const [maintError, setMaintError] = useState("");
  const heldMaint = useRef({ id: "", signature: "" });
  useReturnFocus(Boolean(maintModal || evacModal || powerModal));

  const openMaintenanceModal = (cid: string, member: Member) => {
    setMaintError("");
    setMaintModal({ clusterID: cid, member });
  };

  const handleConfirmMaintenance = async () => {
    if (!maintModal) return;
    const { clusterID: cid, member } = maintModal;
    const rep = membersByCluster[cid];
    if (!rep?.authoritative || !rep.generation) return;
    setMaintBusy(true);
    setMaintError("");
    const enabled = !member.maintenance;
    const request_id = heldRequestID(
      heldMaint.current,
      `${cid}\n${member.host_id}\n${enabled}`,
    );
    try {
      await apiRef.current(
        `clusters/${encodeURIComponent(cid)}/members/${encodeURIComponent(member.host_id)}/maintenance`,
        "POST",
        { request_id, enabled, expected_version: rep.generation },
      );
      heldMaint.current = { id: "", signature: "" };
      setMaintModal(null);
      onNotify(
        enabled
          ? `${member.name || member.host_id} is entering maintenance. Running VMs keep running.`
          : `${member.name || member.host_id} is leaving maintenance.`,
        { tone: "success" },
      );
      await refreshClusterMembers(cid);
      setRefreshTick((t) => t + 1);
    } catch (err) {
      void refreshClusterMembers(cid);
      setMaintError(
        `${err instanceof Error ? err.message : String(err)} Submitting again is safe.`,
      );
    } finally {
      setMaintBusy(false);
    }
  };

  const handleRefreshAll = async () => {
    setRefreshing(true);
    try {
      await ctx.reload();
      if (activeCluster) await refreshClusterMembers(activeCluster.id);
      setRefreshTick((t) => t + 1);
      onNotify("Refreshed host inventory and cluster membership", { tone: "info" });
    } catch {
      onNotify("Could not refresh inventory from Nex Controller", { tone: "error" });
    } finally {
      setRefreshing(false);
    }
  };

  const hostNeedsAttention = useCallback(
    (h: Host): boolean => {
      if (ctx.unavailable || h.revoked || h.connection !== "fresh") return true;
      const health = hostHealth(h);
      if (health.status !== "healthy") return true;
      const rep = membersByCluster[h.cluster_id];
      const member = rep?.authoritative
        ? (rep.members || []).find((m) => m.host_id === h.id)
        : undefined;
      return Boolean(member?.maintenance || member?.restricted || member?.evacuation);
    },
    [ctx.unavailable, membersByCluster],
  );

  const attentionHostCount = useMemo(
    () => scopedHosts.filter(hostNeedsAttention).length,
    [scopedHosts, hostNeedsAttention],
  );

  // Host search and status filters
  const filteredHosts = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const clusterOf = (h: Host) => data.clusters.find((c) => c.id === h.cluster_id);
    const notMaster = (h: Host) => Number(clusterOf(h)?.master_host_id !== h.id);
    const sorted = [...scopedHosts].sort(
      (a, b) =>
        naturalCompare(clusterOf(a)?.name ?? "", clusterOf(b)?.name ?? "") ||
        a.cluster_id.localeCompare(b.cluster_id) ||
        notMaster(a) - notMaster(b) ||
        naturalCompare(a.hostname || a.id, b.hostname || b.id),
    );
    return sorted.filter((h) => {
      if (scopedHosts.length > 1) {
        if (hostFilter === "online" && !hostReporting(h, ctx.unavailable)) return false;
        if (hostFilter === "attention" && !hostNeedsAttention(h)) return false;
      }
      if (!q) return true;
      const cluster = clusterOf(h);
      const isMaster = cluster?.master_host_id === h.id;
      const img = hostImageFromInventory(h);
      const hay = [
        h.hostname,
        h.id,
        cluster?.name || "",
        isMaster ? "master" : "member",
        h.connection,
        h.revoked ? "revoked" : "",
        hostIP(h),
        ctx.unavailable || h.connection !== "fresh" ? "" : formatUptime(hostUptimeSeconds(h)),
        ...(h.inventory?.nics ?? []).map((nic) => nic.name),
        ...(h.inventory?.virtualization ?? []),
        hostCoreVersion(h),
        img?.booted?.slot || "",
        channelLabel(img?.channel),
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
  }, [scopedHosts, searchQuery, data.clusters, hostFilter, hostNeedsAttention, ctx.unavailable]);

  const openHost = (host: Host, tab: string) =>
    onOpenDrawer({ kind: "host", id: host.id, clusterID: host.cluster_id, tab });

  const disks = useMemo(() => localDisksByHost(data.storage ?? [], data.hosts), [data.storage, data.hosts]);

  // The totals and host rows use the same workload counts.
  const workloads = useMemo(() => {
    const hostIDs = new Set(scopedHosts.map((h) => h.id));
    const reporting = new Set(
      scopedHosts.filter((h) => hostReporting(h, ctx.unavailable)).map((h) => h.id),
    );
    const all: Workload[] = [];
    const byHost: Record<string, RowWorkload[]> = {};
    const place = (hostID: string, item: RowWorkload) => (byHost[hostID] ??= []).push(item);
    const appsUnknown = new Set<string>();
    let appReports = 0;
    for (const cid of scopedClusterIDs) {
      if (!allows(ctx.access, "app.read", clusterPlace(data, cid))) continue;
      const report = ctx.apps?.reports[cid];
      const blocked = ctx.unavailable || Boolean(ctx.apps?.errors[cid]);
      if (!report || appsReportBlock(report, blocked)) appsUnknown.add(cid);
      else appReports += 1;
      if (!report) continue;
      for (const app of report.applications) {
        const placed = resolveAppPlacementHostIDs(app, hostIDs);
        if (!placed.length && isAppHostUnknown(app, report)) appsUnknown.add(cid);
        all.push(
          appWorkload(app, report, !placed.length || placed.some((id) => reporting.has(id)), blocked),
        );
        const logo = appLogo(app.application, ctx.apps?.catalogues[cid], cid);
        for (const id of placed) {
          place(id, { ...appWorkload(app, report, reporting.has(id), blocked), clusterID: cid, logo });
        }
      }
    }
    for (const vm of data.vms) {
      if (!scopedClusterIDs.includes(vm.cluster_id)) continue;
      const item = vmWorkload(vm, reporting.has(vm.host_id));
      all.push(item);
      place(vm.host_id, { ...item, clusterID: vm.cluster_id, logo: guestLogoSrc(guestLogoID(vm)) ?? "" });
    }
    for (const items of Object.values(byHost)) {
      items.sort((a, b) => Number(a.idle) - Number(b.idle) || naturalCompare(a.name, b.name));
    }
    const apps: "all" | "some" | "none" =
      !appReports && !appsUnknown.size ? "none" : appReports < scopedClusterIDs.length ? "some" : "all";
    return { all, byHost, apps, appsUnknown };
  }, [data, scopedHosts, scopedClusterIDs, ctx.access, ctx.apps, ctx.unavailable]);

  const canEnroll = activeSite
    ? allows(ctx.access, "host.enroll", { site_id: activeSite.id })
    : allows(ctx.access, "host.enroll");
  const canMoveCluster = activeCluster
    ? allows(ctx.access, "cluster.configure", activePlace)
    : false;
  const canDeleteCluster = activeCluster
    ? allows(ctx.access, "cluster.delete", activePlace)
    : false;
  const activeClusterMaster = activeCluster
    ? data.hosts.find((h) => h.id === activeCluster.master_host_id)
    : undefined;
  const unavailableWhy = ctx.unavailable ? "Controller inventory could not be loaded." : "";
  const busyWhy = ctx.busy ? "Another operation is in progress." : "";
  const renameWhy =
    unavailableWhy ||
    (activeCluster && clusterRenameBlocker(activeCluster, activeClusterMaster, ctx.access, data)) ||
    busyWhy;
  const moveWhy = (canMoveCluster ? "" : refusal("move this cluster")) || busyWhy;
  const removeClusterWhy = (canDeleteCluster ? "" : refusal("remove this cluster")) || busyWhy;

  if (ctx.loading && data.hosts.length === 0) {
    return (
      <Stack gap="md">
        <EmptyOrStaleState
          variant="loading"
          title="Loading hosts and cluster state"
          description="Reading live Nex Core host reports and cluster membership."
        />
      </Stack>
    );
  }

  if (ctx.unavailable && data.hosts.length === 0) {
    return (
      <Stack gap="md">
        <EmptyOrStaleState
          variant="error"
          title="Nex Controller is unreachable"
          description="Host inventory cannot be read right now. Running workloads on Nex Core hosts continue unaffected and are never assumed stopped."
          actionLabel="Retry"
          onAction={() => void handleRefreshAll()}
          busy={refreshing}
        />
      </Stack>
    );
  }

  const activeClusterReport = activeCluster ? membersByCluster[activeCluster.id] : undefined;
  const masterSilent = Boolean(activeClusterReport && !activeClusterReport.authoritative);
  const hostReadings = new Map(
    scopedHosts.map((h) => [h.id, hostReading(h, disks.get(h.id), ctx.unavailable)]),
  );
  const totals = clusterTotals(
    scopedHosts,
    [...hostReadings.values()],
    workloads.all,
    workloads.apps,
    ctx.unavailable,
  );
  const status = clusterStatus({
    hosts: scopedHosts,
    masterIDs: new Set(
      data.clusters.filter((c) => scopedClusterIDs.includes(c.id)).map((c) => c.master_host_id),
    ),
    masterSilent,
    rollout:
      rolloutView?.connection === "fresh" && !rolloutReadError
        ? rollout
        : undefined,
    maintenance: scopedHosts.filter((h) => {
      const report = membersByCluster[h.cluster_id];
      return (
        !h.revoked &&
        report?.authoritative &&
        report.master_connection === "fresh" &&
        !membersErrors[h.cluster_id] &&
        report.members?.some((m) => m.host_id === h.id && m.maintenance)
      );
    }),
    unavailable: ctx.unavailable,
  });
  const updatesWaiting = updates.activeClusterHosts.filter(
    (h) => hostUpdateState(hostImageFromInventory(h), hostReporting(h, ctx.unavailable)).waiting,
  ).length;
  const haPendingApprovals = readings.ha?.approvals?.length ?? 0;
  const openClusterTab = (tab: "members" | "ha") => {
    if (activeCluster) onOpenDrawer({ kind: "cluster", id: activeCluster.id, tab });
  };

  const evacReport = evacModal ? membersByCluster[evacModal.clusterID] : undefined;
  const evacCluster = evacModal
    ? data.clusters.find((c) => c.id === evacModal.clusterID)
    : undefined;

  return (
    <div className="hosts-page">
      <section className="hosts-panel" aria-labelledby="hosts-title">
        <header className="hosts-head">
          <div className="hosts-head-top">
            <div>
              <Title order={2} id="hosts-title">
                {activeCluster?.name ?? "All clusters"}
              </Title>
              {status.length > 0 && (
                <p className="hosts-status" role="status">
                  {status.map((note) => (
                    <span key={note.label} data-tone={note.tone}>
                      {note.label}
                    </span>
                  ))}
                </p>
              )}
            </div>

            <div className="hosts-head-actions">
              <Tooltip label="Refresh">
                <ActionIcon
                  className="hosts-head-btn"
                  variant="filled"
                  size={38}
                  aria-label="Refresh"
                  loading={refreshing}
                  onClick={() => void handleRefreshAll()}
                >
                  <IconRefresh size={18} aria-hidden="true" />
                </ActionIcon>
              </Tooltip>

              <Tooltip label="Select one cluster first" disabled={Boolean(activeCluster)}>
                <span>
                  <Button
                    className="hosts-head-btn"
                    leftSection={<IconHostUpdate size={18} aria-hidden="true" />}
                    disabled={!activeCluster}
                    onClick={() => updates.setDrawerOpen(true)}
                  >
                    Updates
                    <WaitingCount count={updatesWaiting} />
                  </Button>
                </span>
              </Tooltip>

              <Menu shadow="md" position="bottom-end" width={240}>
                <Tooltip label="Select one cluster first" disabled={Boolean(activeCluster)}>
                  <span>
                    <Menu.Target>
                      <Button
                        className="hosts-head-btn"
                        leftSection={<IconSettings size={18} aria-hidden="true" />}
                        disabled={!activeCluster}
                      >
                        Cluster settings
                        <WaitingCount count={haPendingApprovals} />
                      </Button>
                    </Menu.Target>
                  </span>
                </Tooltip>
                {activeCluster && (
                  <Menu.Dropdown>
                    <Menu.Item
                      leftSection={<IconCluster size={14} aria-hidden="true" />}
                      onClick={() => openClusterTab("members")}
                    >
                      Members &amp; authority…
                    </Menu.Item>
                    <Menu.Item
                      leftSection={<IconProtected size={14} aria-hidden="true" />}
                      rightSection={
                        haPendingApprovals > 0 ? (
                          <Text size="xs" c="dimmed">
                            {haPendingApprovals} waiting
                          </Text>
                        ) : undefined
                      }
                      onClick={() => openClusterTab("ha")}
                    >
                      High availability…
                    </Menu.Item>
                    <MenuReason why={renameWhy}>
                      <Menu.Item
                        leftSection={<IconEdit size={14} aria-hidden="true" />}
                        disabled={Boolean(renameWhy)}
                        onClick={() => setRenameClusterID(activeCluster.id)}
                      >
                        Rename cluster…
                      </Menu.Item>
                    </MenuReason>
                    <MenuReason why={moveWhy}>
                      <Menu.Item
                        leftSection={<IconMigrate size={14} aria-hidden="true" />}
                        disabled={Boolean(moveWhy)}
                        onClick={() => ctx.dialogs.moveCluster(activeCluster.id)}
                      >
                        Move cluster to site…
                      </Menu.Item>
                    </MenuReason>
                    <Menu.Divider />
                    <MenuReason why={removeClusterWhy}>
                      <Menu.Item
                        color="red"
                        leftSection={<IconDelete size={14} aria-hidden="true" />}
                        disabled={Boolean(removeClusterWhy)}
                        onClick={() => ctx.dialogs.removeCluster(activeCluster.id)}
                      >
                        Remove cluster…
                      </Menu.Item>
                    </MenuReason>
                  </Menu.Dropdown>
                )}
              </Menu>

              {canEnroll && (
                <Tooltip label={busyWhy} disabled={!busyWhy}>
                  <span>
                    <Button
                      className="hosts-head-btn"
                      data-primary
                      leftSection={<IconPlus size={16} aria-hidden="true" />}
                      disabled={ctx.busy}
                      onClick={() => ctx.dialogs.addHost(activeSite?.id)}
                    >
                      Add host
                    </Button>
                  </span>
                </Tooltip>
              )}
            </div>
          </div>

          {scopedHosts.length > 0 && (
            <dl className="hosts-totals">
              {totals.map((total) => (
                <div key={total.label}>
                  <dt>{total.label}</dt>
                  <dd>{total.value}</dd>
                </div>
              ))}
            </dl>
          )}
        </header>

        {masterSilent && (
          <InlineAlert tone="warn" className="hosts-warning">
            <Group justify="space-between" gap="xs">
              <Text size="sm">
                Open Members &amp; authority to inspect surviving replicas or promote a member.
              </Text>
              <Button size="xs" variant="default" onClick={() => openClusterTab("members")}>
                Members &amp; authority
              </Button>
            </Group>
          </InlineAlert>
        )}

        {scopedHosts.length > 1 && (
          <div className="hosts-filter">
            <SegmentedControl
              size="xs"
              aria-label="Filter hosts by state"
              value={hostFilter}
              onChange={(val) => setHostFilter(val as HostFilter)}
              data={[
                { label: "All", value: "all" },
                { label: "Online", value: "online" },
                {
                  label: attentionHostCount > 0 ? `Attention (${attentionHostCount})` : "Attention",
                  value: "attention",
                },
              ]}
            />
            {filteredHosts.length < scopedHosts.length && (
              <Text size="sm" c="dimmed">
                {filteredHosts.length} of {scopedHosts.length} hosts
              </Text>
            )}
          </div>
        )}

        {scopedHosts.length === 0 ? (
          <EmptyOrStaleState
            variant="empty"
            title="No hosts enrolled yet"
            description="Enroll your first Nex Core host to automatically establish its cluster and start managing virtual machines, storage, and applications."
            actionLabel={canEnroll ? "Add host" : undefined}
            onAction={canEnroll ? () => ctx.dialogs.addHost(activeSite?.id) : undefined}
          />
        ) : filteredHosts.length === 0 ? (
          <EmptyOrStaleState
            variant="empty"
            compact
            title={
              searchQuery.trim()
                ? `No hosts match "${searchQuery}"${hostFilter === "all" ? "" : ` with the ${hostFilter === "online" ? "Online" : "Attention"} filter on`}`
                : hostFilter === "attention"
                  ? "No hosts need attention"
                  : "No online hosts in this filter"
            }
            description={
              !searchQuery.trim()
                ? "Switch back to All hosts to view every enrolled host in scope."
                : hostFilter !== "all"
                  ? "Show all hosts to search every one of them."
                  : "Try searching by hostname, cluster, role, IP address, Nex Core version, boot slot, or channel."
            }
            actionLabel={hostFilter !== "all" ? "Show all hosts" : undefined}
            onAction={hostFilter !== "all" ? () => setHostFilter("all") : undefined}
          />
        ) : (
          filteredHosts.map((host) => {
            const cluster = data.clusters.find((c) => c.id === host.cluster_id);
            const isMaster = cluster?.master_host_id === host.id;
            const report = membersByCluster[host.cluster_id];
            const reportErr = membersErrors[host.cluster_id] || "";
            const actions = hostActionStates(host, report ?? null, ctx, reportErr);
            const member = actions.member;
            const reporting = hostReporting(host, ctx.unavailable);
            const silent = !reporting && !host.revoked;
            const stateUnknown = ctx.unavailable ? "State unknown" : "Not reporting";
            const membershipUnknown =
              Boolean(reportErr) || !allows(ctx.access, "config.read", clusterPlace(data, host.cluster_id));
            const note = hostStateNote(host, isMaster, membershipUnknown ? "unknown" : report, ctx.unavailable);
            const stateLabel = note?.label ?? (isMaster ? "Master" : "Member");
            const clusterName = !activeCluster && cluster ? `, ${cluster.name}` : "";
            const reading = hostReadings.get(host.id);
            const hostWorkloads = workloads.byHost[host.id] ?? [];
            const img = hostImageFromInventory(host);
            const updateState = hostUpdateState(img, reporting);
            const updateDetail = !updateState.waiting
              ? ""
              : updateState.label === "Update failed"
                ? img?.failure?.message
                : img?.staged
                  ? `Staged: ${formatRelease(img.staged)}`
                  : `Available: ${formatRelease(img?.available, false)}`;
            const hostPlace = clusterPlace(data, host.cluster_id);
            const hostImgActions = computeImageActions(img, reporting ? "fresh" : "stale");
            const denied = (permission: string, what: string) =>
              allows(ctx.access, permission, hostPlace) ? "" : refusal(what);
            const updateWhy = (action: ImageAction) =>
              denied("updates.apply", "update hosts") ||
              hostImgActions[action].why ||
              (hostUpdateBusy[host.id] ? "An update operation is already in progress." : busyWhy);
            const refreshWhy =
              denied("host.maintenance", "refresh host inventory") ||
              (host.revoked ? "Access revoked; this host is not reporting." : busyWhy);
            const powerWhy =
              denied("host.power", "change host power") || hostPowerBlocker(host, ctx) || busyWhy;
            const reenrollWhy = denied("host.enroll", "re-enroll this host") || busyWhy;
            const revokeWhy = denied("host.remove", "revoke host access") || busyWhy;
            const sharesCluster = data.hosts.some(
              (h) => h.id !== host.id && h.cluster_id === host.cluster_id,
            );

            const removeWhy =
              denied("host.remove", "remove this host") ||
              (sharesCluster ? "Eject this host from its cluster before removing it." : busyWhy);

            const memberWhy =
              actions.maintenance ||
              (ctx.unavailable
                ? "Controller inventory is unavailable."
                : reportErr
                  ? "Cluster membership report is unavailable."
                  : actions.transferring
                    ? "A cluster master change is in progress."
                    : busyWhy ||
                      (!member || !actions.ready ? "Waiting for the cluster master to report." : ""));
            const maintenanceWhy =
              memberWhy ||
              (actions.maintenanceDisabled ? "A maintenance change is already in progress." : "");
            const returnVMsWhy =
              memberWhy || (!actions.canPlan ? "An evacuation request is already in progress." : "");
            const evacuateWhy =
              returnVMsWhy ||
              (member && member.connection !== "fresh"
                ? "Host must be online and reporting fresh data."
                : !actions.actions.evacuate
                  ? "Evacuation is not available for this host right now."
                  : "");

            return (
              <div key={host.id} className="hosts-row-wrap">
                <div
                  className="hosts-row"
                  onClick={(event) => {
                    // Menus render elsewhere in the page, but their clicks still reach the row.
                    const target = event.target as Element;
                    if (!event.currentTarget.contains(target) || target.closest("a, button, .hosts-tools")) return;
                    // Closing the drawer returns focus here.
                    event.currentTarget.querySelector<HTMLElement>(".hosts-name")?.focus();
                    openHost(host, "summary");
                  }}
                >
                  <div className="hosts-who">
                    <span
                      className="hosts-dot"
                      data-tone={host.revoked ? "bad" : silent ? "silent" : note?.tone ?? "ok"}
                      role="img"
                      aria-label={host.revoked ? "Revoked" : silent ? stateUnknown : note?.label ?? "Online"}
                    />
                    <div>
                      <button
                        type="button"
                        className="hosts-name"
                        title={host.hostname || host.id}
                        onClick={() => openHost(host, "summary")}
                      >
                        {host.hostname || host.id}
                      </button>
                      <span
                        className="hosts-sub"
                        data-line={Boolean(clusterName) || undefined}
                        title={clusterName && stateLabel + clusterName}
                      >
                        <span className="hosts-tone" data-tone={note?.tone}>
                          {stateLabel}
                        </span>
                        {clusterName}
                      </span>
                    </div>
                  </div>

                  {reporting ? (
                    GAUGES.map((gauge) => (
                      <Ring key={gauge.kind} {...gauge} reading={reading?.[gauge.kind] ?? null} />
                    ))
                  ) : (
                    <p className="hosts-silent">
                      <strong>{host.revoked ? "Revoked" : stateUnknown}</strong>
                      {silent && host.last_seen && `, last seen ${relativeTime(host.last_seen)}`}
                    </p>
                  )}

                  <div className="hosts-running">
                    <span className="hosts-cell-label">Running</span>
                    {hostWorkloads.length === 0 ? (
                      <span className="hosts-sub">
                        {!reporting ? "Unknown" : workloads.appsUnknown.has(host.cluster_id)
                          ? "Apps unknown, no VMs"
                          : workloads.apps === "all" ? "No apps or VMs" : "No VMs"}
                      </span>
                    ) : (
                      <div className="hosts-logos">
                        {hostWorkloads.slice(0, MAX_LOGOS).map((item) => (
                          <WorkloadLogo key={`${item.kind}:${item.id}`} item={item} />
                        ))}
                        {hostWorkloads.length > MAX_LOGOS && (
                          <a
                            className="hosts-more"
                            href={buildRouteHash("workloads", { cluster: host.cluster_id })}
                            aria-label={`${hostWorkloads.length - MAX_LOGOS} more on ${host.hostname || host.id}. Open all workloads in the cluster.`}
                            title="Open all workloads in the cluster"
                          >
                            +{hostWorkloads.length - MAX_LOGOS}
                          </a>
                        )}
                      </div>
                    )}
                  </div>

                  <div className="hosts-core">
                    <span className="hosts-cell-label">Nex Core</span>
                    <span>{hostCoreVersion(host)}</span>
                    <Tooltip label={updateDetail} disabled={!updateDetail}>
                      <span className="hosts-sub hosts-tone" data-tone={updateState.tone}>
                        {updateState.label}
                      </span>
                    </Tooltip>
                  </div>

                  <div className="hosts-tools">
                    <Tooltip
                      label={actions.consoleWhy || `Open console for ${host.hostname || host.id}`}
                    >
                      <span style={{ display: "inline-flex" }}>
                        <ActionIcon
                          variant="subtle"
                          size={32}
                          aria-label={`Console for ${host.hostname || host.id}`}
                          disabled={Boolean(actions.consoleWhy)}
                          onClick={() => onOpenConsole("host", host.id, host.cluster_id)}
                        >
                          <IconConsole size={18} aria-hidden="true" />
                        </ActionIcon>
                      </span>
                    </Tooltip>

                    <Menu shadow="md" position="bottom-end" width={256}>
                      <Menu.Target>
                        <ActionIcon
                          variant="subtle"
                          color="gray"
                          size={32}
                          aria-label={`More actions for ${host.hostname || host.id}`}
                        >
                          <IconMoreVertical size={18} aria-hidden="true" />
                        </ActionIcon>
                      </Menu.Target>
                      <Menu.Dropdown>
                        <Menu.Label>Operations</Menu.Label>
                        <MenuReason why={maintenanceWhy}>
                          <Menu.Item
                            leftSection={<IconMaintenance size={14} aria-hidden="true" />}
                            color={member?.maintenance ? "orange" : undefined}
                            disabled={actions.maintenanceDisabled}
                            onClick={() => {
                              if (member) openMaintenanceModal(host.cluster_id, member);
                            }}
                          >
                            {actions.maintenanceLabel}
                          </Menu.Item>
                        </MenuReason>

                        {actions.actions.returnVMs ? (
                          <MenuReason why={returnVMsWhy}>
                            <Menu.Item
                              leftSection={<IconReturn size={14} aria-hidden="true" />}
                              disabled={!actions.canPlan || !member}
                              onClick={() => {
                                if (member) {
                                  setEvacModal({
                                    clusterID: host.cluster_id,
                                    member,
                                    mode: "return",
                                  });
                                }
                              }}
                            >
                              Return VMs…
                            </Menu.Item>
                          </MenuReason>
                        ) : (
                          <MenuReason why={evacuateWhy}>
                            <Menu.Item
                              leftSection={<IconMigrate size={14} aria-hidden="true" />}
                              disabled={actions.evacuateDisabled || !member}
                              onClick={() => {
                                if (member) {
                                  setEvacModal({
                                    clusterID: host.cluster_id,
                                    member,
                                    mode: "evacuate",
                                  });
                                }
                              }}
                            >
                              {actions.actions.evacuateLabel}…
                            </Menu.Item>
                          </MenuReason>
                        )}

                        <MenuReason why={refreshWhy}>
                          <Menu.Item
                            leftSection={<IconRefresh size={14} aria-hidden="true" />}
                            disabled={Boolean(refreshWhy)}
                            onClick={() => ctx.dialogs.refreshHost(host.id)}
                          >
                            Refresh inventory
                          </Menu.Item>
                        </MenuReason>

                        <Menu.Divider />
                        <Menu.Label>Nex Core updates</Menu.Label>
                        <MenuReason why={updateWhy("check")}>
                          <Menu.Item
                            leftSection={<IconRefresh size={14} aria-hidden="true" />}
                            disabled={Boolean(updateWhy("check"))}
                            onClick={() => void runHostImageAction(host, "check")}
                          >
                            Check for updates
                          </Menu.Item>
                        </MenuReason>
                        <MenuReason why={updateWhy("apply")}>
                          <Menu.Item
                            leftSection={<IconHostUpdate size={14} aria-hidden="true" />}
                            disabled={Boolean(updateWhy("apply"))}
                            onClick={() => void runHostImageAction(host, "apply")}
                          >
                            {img?.available && hostImgActions.apply.enabled
                              ? `Download & stage ${img.available.label}`
                              : "Download & stage"}
                          </Menu.Item>
                        </MenuReason>
                        <MenuReason why={updateWhy("activate")}>
                          <Menu.Item
                            color="teal"
                            leftSection={<IconPower size={14} aria-hidden="true" />}
                            disabled={Boolean(updateWhy("activate"))}
                            onClick={() => openHostUpdateModal(host, "activate")}
                          >
                            Reboot into update…
                          </Menu.Item>
                        </MenuReason>
                        {hostImgActions.cancel.enabled && (
                          <MenuReason why={updateWhy("cancel")}>
                            <Menu.Item
                              color="orange"
                              leftSection={<IconClose size={13} aria-hidden="true" />}
                              disabled={Boolean(updateWhy("cancel"))}
                              onClick={() => void runHostImageAction(host, "cancel")}
                            >
                              Cancel update
                            </Menu.Item>
                          </MenuReason>
                        )}
                        <MenuReason why={updateWhy("rollback")}>
                          <Menu.Item
                            color="red"
                            leftSection={<IconReturn size={14} aria-hidden="true" />}
                            disabled={Boolean(updateWhy("rollback"))}
                            onClick={() => openHostUpdateModal(host, "rollback")}
                          >
                            Roll back…
                          </Menu.Item>
                        </MenuReason>
                        <Menu.Item
                          leftSection={<IconSettings size={14} aria-hidden="true" />}
                          onClick={() => openHost(host, "updates")}
                        >
                          Update details…
                        </Menu.Item>

                        <Menu.Divider />
                        <Menu.Label>Host power</Menu.Label>
                        {hostPowerActions.map((item) => (
                          <MenuReason key={item.action} why={powerWhy}>
                            <Menu.Item
                              color={item.forced ? "red" : undefined}
                              leftSection={<IconPower size={14} aria-hidden="true" />}
                              disabled={Boolean(powerWhy)}
                              onClick={() => {
                                setPowerError("");
                                setPowerDowntimeAck(false);
                                heldPower.current = { id: "", signature: "" };
                                setPowerModal({ host, action: item.action });
                              }}
                            >
                              {item.label}…
                            </Menu.Item>
                          </MenuReason>
                        ))}

                        <Menu.Divider />
                        {host.revoked ? (
                          <>
                            <MenuReason why={reenrollWhy}>
                              <Menu.Item
                                leftSection={<IconKey size={14} aria-hidden="true" />}
                                disabled={Boolean(reenrollWhy)}
                                onClick={() => ctx.dialogs.reenrollHost(host.id)}
                              >
                                Re-enroll…
                              </Menu.Item>
                            </MenuReason>
                            <MenuReason why={removeWhy}>
                              <Menu.Item
                                color="red"
                                leftSection={<IconDelete size={14} aria-hidden="true" />}
                                disabled={Boolean(removeWhy)}
                                onClick={() => ctx.dialogs.removeHost(host.id)}
                              >
                                Remove host…
                              </Menu.Item>
                            </MenuReason>
                          </>
                        ) : (
                          <MenuReason why={revokeWhy}>
                            <Menu.Item
                              color="red"
                              leftSection={<IconRevoked size={14} aria-hidden="true" />}
                              disabled={Boolean(revokeWhy)}
                              onClick={() => ctx.dialogs.revokeHost(host.id)}
                            >
                              Revoke access…
                            </Menu.Item>
                          </MenuReason>
                        )}
                      </Menu.Dropdown>
                    </Menu>
                  </div>
                </div>

                {/* Contextual maintenance / evacuation strip beneath the host row (keeps columns aligned) */}
                {report?.authoritative && (member?.evacuation || member?.maintenance || actions.actions.returnVMs) && (
                  <div className="hosts-row-notice">
                    {member?.evacuation ? (
                      <InlineAlert
                        tone={member.evacuation.state === "needs_attention" ? "error" : "info"}
                        radius="sm"
                        p="xs"
                      >
                        <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                          <Text size="xs">{evacuationSummary(member.evacuation)}</Text>
                          {actions.actions.returnVMs && (
                            <Tooltip label={returnVMsWhy || undefined} disabled={!returnVMsWhy}>
                              <span style={{ display: "inline-flex" }}>
                                <Button
                                  size="compact-xs"
                                  variant="light"
                                  color="teal"
                                  leftSection={<IconReturn size={14} aria-hidden="true" />}
                                  disabled={!actions.canPlan || !member}
                                  onClick={() =>
                                    setEvacModal({
                                      clusterID: host.cluster_id,
                                      member,
                                      mode: "return",
                                    })
                                  }
                                >
                                  Return VMs
                                </Button>
                              </span>
                            </Tooltip>
                          )}
                        </Group>
                      </InlineAlert>
                    ) : (
                      <div className="hosts-row-banner">
                        <Group gap={8} wrap="nowrap">
                          <span
                            className="hosts-dot"
                            data-tone={actions.actions.returnVMs ? "info" : "warn"}
                            aria-hidden="true"
                          />
                          <Text size="xs" c="dimmed">
                            {actions.actions.returnVMs
                              ? "Evacuated workloads can be returned to this host."
                              : "Maintenance mode active: new VM starts and placements are paused."}
                          </Text>
                        </Group>
                        <Group gap={6} wrap="wrap">
                          {actions.actions.returnVMs && member && (
                            <Tooltip label={returnVMsWhy || undefined} disabled={!returnVMsWhy}>
                              <span style={{ display: "inline-flex" }}>
                                <Button
                                  size="compact-xs"
                                  variant="light"
                                  color="teal"
                                  leftSection={<IconReturn size={14} aria-hidden="true" />}
                                  disabled={!actions.canPlan}
                                  onClick={() =>
                                    setEvacModal({
                                      clusterID: host.cluster_id,
                                      member,
                                      mode: "return",
                                    })
                                  }
                                >
                                  Return VMs
                                </Button>
                              </span>
                            </Tooltip>
                          )}
                          {member?.maintenance && (
                            <Tooltip label={maintenanceWhy} disabled={!maintenanceWhy}>
                              <span style={{ display: "inline-flex" }}>
                                <Button
                                  size="compact-xs"
                                  variant="light"
                                  color="orange"
                                  leftSection={<IconMaintenance size={14} aria-hidden="true" />}
                                  disabled={actions.maintenanceDisabled}
                                  onClick={() => openMaintenanceModal(host.cluster_id, member)}
                                >
                                  Exit maintenance
                                </Button>
                              </span>
                            </Tooltip>
                          )}
                        </Group>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}
      </section>

      {activeCluster && (
        <UpdatesDrawer
          ctx={ctx}
          activeCluster={activeCluster}
          updates={updates}
          opened={updates.drawerOpen}
          onClose={() => updates.setDrawerOpen(false)}
          onRefresh={() => {
            void updates.refreshRollout();
            setRefreshTick((t) => t + 1);
          }}
        />
      )}
      <UpdateModals ctx={ctx} activeCluster={activeCluster} updates={updates} />

      {/* Maintenance confirmation modal */}
      {maintModal && (
        <Modal
          opened
          onClose={maintBusy ? () => {} : () => setMaintModal(null)}
          title={
            maintModal.member.maintenance
              ? `Take ${maintModal.member.name || maintModal.member.host_id} out of maintenance?`
              : `Put ${maintModal.member.name || maintModal.member.host_id} into maintenance?`
          }
          centered
          radius="md"
          closeOnClickOutside={!maintBusy}
          closeOnEscape={!maintBusy}
        >
          <Stack gap="md">
            {!maintModal.member.maintenance ? (
              <>
                <Text size="xs" c="dimmed">
                  Maintenance mode stops the cluster master from placing new virtual machines on
                  this host and refuses starting virtual machines here.
                </Text>
                <InlineAlert tone="warn">
                  <Text size="xs">
                    Maintenance mode does <strong>not</strong> stop, shut down, or move running
                    guests. Use Evacuate if you want Nex Core to live-migrate running VMs to other
                    hosts first.
                  </Text>
                </InlineAlert>
              </>
            ) : (
              <Text size="xs" c="dimmed">
                The cluster master will allow virtual machines to be placed and started on this host
                again.
              </Text>
            )}

            <Text size="xs">
              {maintModal.member.guests?.known
                ? maintModal.member.guests.total === 0
                  ? "No guests currently on this host."
                  : `${maintModal.member.guests.total} guest${maintModal.member.guests.total === 1 ? "" : "s"} (${maintModal.member.guests.running} running)${maintModal.member.guests.names?.length ? `: ${maintModal.member.guests.names.join(", ")}` : ""}`
                : "Guest list unknown: this host is not reporting."}
            </Text>

            {maintError && (
              <InlineAlert tone="error">
                <Text size="xs">{maintError}</Text>
              </InlineAlert>
            )}

            <Group justify="flex-end" gap="sm">
              <Button
                variant="default"
                disabled={maintBusy}
                onClick={() => setMaintModal(null)}
              >
                Cancel
              </Button>
              <Button
                color={maintModal.member.maintenance ? "nexBlue" : "orange"}
                loading={maintBusy}
                disabled={
                  !membersByCluster[maintModal.clusterID]?.authoritative || ctx.unavailable
                }
                onClick={() => void handleConfirmMaintenance()}
              >
                {maintModal.member.maintenance ? "Exit maintenance" : "Enter maintenance"}
              </Button>
            </Group>
          </Stack>
        </Modal>
      )}

      {/* Evacuation Preview & Return VMs Modal */}
      {evacModal && evacReport && (
        <EvacuationModal
          opened
          mode={evacModal.mode}
          clusterID={evacModal.clusterID}
          clusterName={evacCluster?.name || evacModal.clusterID}
          member={evacModal.member}
          report={evacReport}
          api={ctx.api}
          access={ctx.access}
          place={clusterPlace(data, evacModal.clusterID)}
          submitReady={
            Boolean(evacReport.authoritative && evacReport.generation > 0) &&
            !ctx.unavailable &&
            !membersErrors[evacModal.clusterID]
          }
          onDone={(msg) => {
            const cid = evacModal.clusterID;
            setEvacModal(null);
            onNotify(msg, { tone: "success" });
            void refreshClusterMembers(cid);
            setRefreshTick((t) => t + 1);
          }}
          onClose={() => setEvacModal(null)}
        />
      )}

      {/* Host Power modals (exact-target ConfirmModal for forced actions, downtime ack Modal for graceful) */}
      {(() => {
        if (!powerModal) return null;
        const targetHost = data.hosts.find((h) => h.id === powerModal.host.id);
        const powerItem = hostPowerActions.find((item) => item.action === powerModal.action);
        if (!targetHost || !powerItem) return null;
        const powerPlace = clusterPlace(data, targetHost.cluster_id);
        const powerPermWhy = allows(ctx.access, "host.power", powerPlace)
          ? ""
          : refusal("change host power");
        const powerBlockerText =
          powerPermWhy ||
          (targetHost.cluster_id !== powerModal.host.cluster_id
            ? "The host changed clusters. Reopen the action to confirm its current target."
            : hostPowerBlocker(targetHost, ctx));
        const submitCardPower = async () => {
          if (powerBlockerText) return;
          setPowerBusy(true);
          setPowerError("");
          try {
            const signature = JSON.stringify([targetHost.id, powerItem.action]);
            const requestID = heldRequestID(heldPower.current, signature);
            await apiRef.current(
              `clusters/${encodeURIComponent(targetHost.cluster_id)}/members/${encodeURIComponent(targetHost.id)}/power`,
              "POST",
              { action: powerItem.action, request_id: requestID },
            );
            heldPower.current = { id: "", signature: "" };
            setPowerModal(null);
            onNotify(`${powerItem.label} requested for ${targetHost.hostname || targetHost.id}.`, {
              tone: "info",
            });
            await ctx.reload();
          } catch (err) {
            setPowerError(err instanceof Error ? err.message : String(err));
          } finally {
            setPowerBusy(false);
          }
        };
        if (powerItem.forced) {
          return (
            <ConfirmModal
              opened
              onClose={() => {
                if (!powerBusy) setPowerModal(null);
              }}
              onConfirm={submitCardPower}
              title={`${powerItem.label} ${targetHost.hostname || targetHost.id}?`}
              description={
                <Text size="xs">
                  Nex Core skips workload drain. Running virtual machines and applications will be
                  interrupted immediately and unsaved data may be lost.
                </Text>
              }
              targetName={targetHost.hostname || targetHost.id}
              targetNoun="host"
              confirmLabel={powerItem.label}
              confirmColor="red"
              busy={powerBusy}
              disabled={Boolean(powerBlockerText)}
              error={powerError || powerBlockerText || undefined}
            />
          );
        }
        return (
          <Modal
            opened
            onClose={powerBusy ? () => {} : () => setPowerModal(null)}
            title={`${powerItem.label} ${targetHost.hostname || targetHost.id}?`}
            centered
            radius="md"
            closeOnClickOutside={!powerBusy}
            closeOnEscape={!powerBusy}
          >
            <Stack gap="md">
              <Text size="xs" c="dimmed">
                Nex Core attempts to move eligible HA-covered VMs, then gracefully stops remaining VMs
                and local applications before executing {powerItem.label.toLowerCase()}.
              </Text>
              <Checkbox
                size="xs"
                checked={powerDowntimeAck}
                onChange={(e) => setPowerDowntimeAck(e.currentTarget.checked)}
                disabled={powerBusy}
                label={`Allow workload downtime on ${targetHost.hostname || targetHost.id} and interruption to application scheduling.`}
              />
              {(powerError || powerBlockerText) && (
                <InlineAlert tone="error">
                  <Text size="xs">{powerError || powerBlockerText}</Text>
                </InlineAlert>
              )}
              <Group justify="flex-end" gap="sm">
                <Button variant="default" disabled={powerBusy} onClick={() => setPowerModal(null)}>
                  Cancel
                </Button>
                <Button
                  color="nexBlue"
                  loading={powerBusy}
                  disabled={!powerDowntimeAck || Boolean(powerBlockerText)}
                  onClick={() => void submitCardPower()}
                >
                  {powerItem.label}
                </Button>
              </Group>
            </Stack>
          </Modal>
        );
      })()}

      {/* Cluster Rename Modal */}
      {activeCluster && (
        <ClusterRenameModal
          key={activeCluster.id}
          opened={renameClusterID === activeCluster.id}
          cluster={activeCluster}
          master={activeClusterMaster}
          api={ctx.api}
          access={ctx.access}
          data={data}
          unavailable={ctx.unavailable}
          onReload={ctx.reload}
          onNotify={onNotify}
          onClose={() => setRenameClusterID((id) => (id === activeCluster.id ? "" : id))}
        />
      )}

      {/* Host & Cluster Inspector Drawer */}
      <HostInspectorDrawer
        key={JSON.stringify([drawerTarget?.kind, drawerTarget?.id])}
        ctx={ctx}
        drawerTarget={drawerTarget}
        onClose={() => onOpenDrawer(null)}
        onOpenDrawer={onOpenDrawer}
        onOpenConsole={onOpenConsole}
        onNotify={onNotify}
        membersByCluster={membersByCluster}
        membersErrorByCluster={membersErrors}
        onRefreshClusterMembers={refreshClusterMembers}
        onOpenEvacuation={(cid, member, mode) => setEvacModal({ clusterID: cid, member, mode })}
        onOpenMaintenance={openMaintenanceModal}
      />
    </div>
  );
}
