// SPDX-License-Identifier: AGPL-3.0-only
import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import {
  Badge,
  Box,
  Button,
  Card,
  Checkbox,
  Code,
  Divider,
  Group,
  Loader,
  Menu,
  Modal,
  NumberInput,
  Radio,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Table,
  Tabs,
  Text,
  TextInput,
  Tooltip,
  useComputedColorScheme,
} from "@mantine/core";
import {
  IconAddHost,
  IconChevronLeft,
  IconChevronRight,
  IconCluster,
  IconConsole,
  IconDelete,
  IconDisk,
  IconEdit,
  IconHostUpdate,
  IconHosts,
  IconKey,
  IconMaintenance,
  IconMaster,
  IconMetrics,
  IconMigrate,
  IconNetworks,
  IconNoPermission,
  IconPlus,
  IconPower,
  IconProtected,
  IconRefresh,
  IconReturn,
  IconRevoked,
} from "../../../icons";
import {
  ConfirmModal,
  EmptyOrStaleState,
  InlineAlert,
  MetricAreaChart,
  ResizableDrawer,
  StatusBadge,
  type DrawerTarget,
  type ToastMessage,
} from "../..";
import { buildChartRows, formatAxisTime, useRealtimeStats, useStatsHistory, type MonitorRange } from "../../vm-telemetry";
import { buildConsoleHash } from "../../routes";
import { allows, clusterPlace, refusal } from "../../../access";
import { channelChoices, channelLabel } from "../../../channel";
import {
  evacuationActions,
  evacuationSummary,
  peerOriginOf,
  type AuthorityReport,
  type BondBinding,
  type BondIntent,
  type BondRegistration,
  type Candidate,
  type ImageAction,
  type ImageStatus,
  type LastTransfer,
  type MDArray,
  type Member,
  type MembersReport,
  type Promotion,
  type PromotionVerdict,
  type SystemDiskReport,
  type Transfer,
} from "../../../cluster-types";
import { unfinished } from "../../../dock";
import { hostConsoleBlocker, hostHealth, hostUptimeSeconds } from "../../../host-model";
import { formatBytes as formatBytesBase, formatUptime } from "../../format";
import {
  hostPowerActions,
  hostPowerBlocker,
  type HostPowerAction,
} from "../../../host-power";
import {
  checkLabel,
  confirmMatches,
  heldRequestID,
  relativeTime,
  statusLabel,
  releaseVersion,
} from "../../../labels";
import type { Host as ManagedHost } from "../../../managed";
import { hostActionStates } from "../../../object-actions";
import type { ShellContext } from "../../../shell-types";
import type { Cluster, Host, Operation, StatsHistory } from "../../../types";
import type { EvacuationModalMode } from "./EvacuationModal";
import { ClusterHAPanel } from "./ClusterHAPanel";
import { JoinChecksTable } from "./JoinChecksTable";
import { ClusterRenameModal, clusterRenameBlocker } from "./ClusterRenameModal";
import { ManagementNetworkCard } from "./ManagementNetworkCard";
import { SystemDiskMirrorSection, type MDArraysSection } from "./SystemDiskMirrorCard";
import { computeImageActions, formatRelease, IMAGE_PHASE_LABELS } from "./host-updates";
import "./hosts.css";

const LazyHostConsole = lazy(() =>
  import("../../../host-console").then((m) => ({ default: m.HostConsole })),
);

type HostHardwarePayload = {
  observed_at?: string;
  disks?: { devices?: { name: string; size_bytes: number; rotational: boolean; model?: string; transport?: string }[] };
  md_arrays?: MDArraysSection;
  system_disk?: SystemDiskReport;
};

type UpdateTask = { id: string; status: string; error?: string };

export type HostInspectorDrawerProps = {
  ctx: ShellContext;
  drawerTarget: DrawerTarget | null;
  onClose: () => void;
  onOpenDrawer: (target: DrawerTarget | null) => void;
  onOpenConsole: (kind: "vm" | "host" | "app", id: string, clusterID?: string) => void;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
  membersByCluster: Record<string, MembersReport | undefined>;
  membersErrorByCluster: Record<string, string | undefined>;
  onRefreshClusterMembers: (clusterID: string) => Promise<void>;
  onOpenEvacuation: (clusterID: string, member: Member, mode: EvacuationModalMode) => void;
  onOpenMaintenance: (clusterID: string, member: Member) => void;
};

const MAX_CHART_POINTS = 60;
const LIVE_STATS_POLL_MS = 10000;

const TRANSFER_STAGE_LABELS: Record<string, string> = {
  preflight: "checking the cluster",
  freeze: "pausing cluster changes",
  replicate: "copying cluster records to the new master",
  activate: "handing cluster authority to the new master",
  repoint: "pointing every member at the new master",
  remove: "removing the host from membership",
  leave: "telling the host to leave the cluster",
  done: "finished",
  aborted: "cancelled",
};

const PROMOTION_CHECK_TITLES: Record<string, string> = {
  "replica-integrity": "Candidate copy of cluster records is whole and signed",
  "replica-supremacy": "No reachable host holds a newer copy",
  "accepted-ownership": "Every cluster VM owner agrees with the copy",
  "old-master-exclusion": "Every host that could still act is powered off",
};

const formatBytes = (bytes: number) => formatBytesBase(bytes, "0 B");

function hostImageFromInventory(host: Host): ImageStatus | undefined {
  return (host.inventory as { image?: ImageStatus } | null)?.image;
}

function hostNameInReport(report: { members?: { host_id: string; name?: string }[] }, hostID: string): string {
  return (report.members || []).find((m) => m.host_id === hostID)?.name || hostID;
}

function transferInProgress(transfer?: Transfer | null): boolean {
  return Boolean(transfer) && transfer!.status === "pending";
}

function transferCancellable(report: AuthorityReport): boolean {
  const transfer = report.transfer;
  if (!report.authoritative || !transferInProgress(transfer) || transfer!.role !== "source") {
    return false;
  }
  return transfer!.cancellable === true;
}

function transferResumePrompt(report: AuthorityReport): string {
  const transfer = report.transfer;
  if (!report.authoritative || !transfer || transfer.role !== "source" || !transfer.target_host_id) {
    return "";
  }
  if (typeof transfer.handed_off !== "boolean" || !transfer.handed_off) return "";
  if (transfer.status !== "pending" && transfer.status !== "needs_attention") return "";
  const target = (report.members || []).find((m) => m.host_id === transfer.target_host_id);
  if (target?.connection === "fresh") return "";
  const last = report.last_transfer;
  const lastMsg = last ? last.reason || last.error || "" : "";
  const prompt =
    (last && last.action === "transfer-cancel" && last.status !== "succeeded" && lastMsg) ||
    transfer.error;
  return (
    prompt ||
    `This cluster's authority was handed to ${hostNameInReport(report, transfer.target_host_id)}, and that host is not reporting. The authority stays with it until you power it off and confirm that here.`
  );
}

function lastTransferMessage(last?: LastTransfer | null): string {
  if (!last) return "";
  const reported = last.reason || last.error || "";
  if (last.status === "succeeded") {
    if (last.action !== "transfer-cancel") return "";
    return reported ? `The master change was cancelled: ${reported}` : "The master change was cancelled.";
  }
  if (last.retryable) return `${reported || "Cluster busy."} The cluster is changing master; retry when it completes.`;
  if (last.action === "transfer-cancel" && last.conflict) {
    return `${reported || "Cancel refused."} Nothing was cancelled; the change completes on the hosts.`;
  }
  if (last.conflict) return `${reported || "Cluster changed."} Reload and inspect before retrying.`;
  if (last.status === "failed") return `Transfer failed: ${reported || "Nex Core reported no message."}`;
  if (last.status === "needs_attention") return `Needs attention: ${reported || "Nex Core reported no message."}`;
  return "";
}

function masterChangeBlocker(report: MembersReport, member: Member): string {
  if (member.role === "master") return "This host is already the cluster master.";
  if (!report.authoritative) return `The cluster master is ${report.master_connection}, so membership is not current.`;
  if (transferInProgress(report.transfer)) return "Another cluster authority transfer is already in progress.";
  if (member.status !== "ready" || !member.peer_origin) return "Only a ready member with a peer endpoint can become the cluster master.";
  if (member.connection !== "fresh") return "The selected host must be online and reporting to become the cluster master.";
  return "";
}

function ejectBlocker(report: MembersReport, member: Member): string {
  if (member.role === "master") return "The cluster master cannot be ejected; change the cluster master first.";
  if (!report.authoritative) return `The cluster master is ${report.master_connection}, so membership is not current.`;
  if (transferInProgress(report.transfer)) return "Another cluster authority transfer is already in progress.";
  return "";
}

function promotionBlocker(report: MembersReport, member: Member): string {
  if (member.role === "master") return "This host is already the cluster master.";
  if (report.authoritative) {
    return `The cluster master ${hostNameInReport(report, report.master_host_id)} is reporting. Use "Make cluster master" for a planned master change.`;
  }
  if (member.connection !== "fresh") return "The host to promote must be online and reporting.";
  if (!member.replica || !member.replica.verified) {
    return "This host does not report a verified copy of the cluster records.";
  }
  if (report.promotion?.status === "pending") return "A promotion is already running on this cluster.";
  return "";
}

function buildMetricPoints(
  history: StatsHistory | null,
  range: MonitorRange,
): {
  cpuMem: { label: string; cpu: number | null; memory: number | null }[];
  ioNet: { label: string; diskMBs: number | null; netMBs: number | null }[];
} {
  if (!history || !history.series.length) return { cpuMem: [], ioNet: [] };
  const startMs = Date.parse(history.start);
  const stepMs = (history.step_seconds || 10) * 1000;
  if (!Number.isFinite(startMs) || stepMs <= 0) return { cpuMem: [], ioNet: [] };

  const cpuVals = history.series.find((s) => s.key === "cpu.total")?.values ?? [];
  const memUsed = history.series.find((s) => s.key === "memory.used")?.values ?? [];
  const memTotal = history.series.find((s) => s.key === "memory.total")?.values ?? [];
  const diskSeries = history.series.filter((s) => s.group === "disk" && s.unit === "bytes_per_second");
  const netSeries = history.series.filter((s) => s.group === "network" && s.unit === "bytes_per_second");

  const len = Math.max(
    cpuVals.length,
    memUsed.length,
    ...diskSeries.map((s) => s.values.length),
    ...netSeries.map((s) => s.values.length),
  );
  if (len === 0) return { cpuMem: [], ioNet: [] };

  const bucket = history.range === "live" ? 1 : Math.max(1, Math.ceil(len / MAX_CHART_POINTS));
  const cpuMem: { label: string; cpu: number | null; memory: number | null }[] = [];
  const ioNet: { label: string; diskMBs: number | null; netMBs: number | null }[] = [];

  for (let start = 0; start < len; start += bucket) {
    const end = Math.min(len, start + bucket);
    let cpuSum = 0;
    let cpuCount = 0;
    let memSum = 0;
    let memCount = 0;
    let diskSum = 0;
    let diskCount = 0;
    let netSum = 0;
    let netCount = 0;

    for (let i = start; i < end; i += 1) {
      const c = cpuVals[i];
      if (c != null && Number.isFinite(c)) {
        cpuSum += c;
        cpuCount += 1;
      }
      const mu = memUsed[i];
      const mt = memTotal[i];
      if (mu != null && mt != null && mt > 0 && Number.isFinite(mu) && Number.isFinite(mt)) {
        memSum += (mu / mt) * 100;
        memCount += 1;
      }
      if (diskSeries.length > 0 && diskSeries.some((s) => s.values[i] != null)) {
        diskSum += diskSeries.reduce((acc, s) => acc + (s.values[i] ?? 0), 0);
        diskCount += 1;
      }
      if (netSeries.length > 0 && netSeries.some((s) => s.values[i] != null)) {
        netSum += netSeries.reduce((acc, s) => acc + (s.values[i] ?? 0), 0);
        netCount += 1;
      }
    }

    const label = formatAxisTime(startMs + (end - 1) * stepMs, range);
    cpuMem.push({
      label,
      cpu: cpuCount > 0 ? Math.round((cpuSum / cpuCount) * 10) / 10 : null,
      memory: memCount > 0 ? Math.round((memSum / memCount) * 10) / 10 : null,
    });
    ioNet.push({
      label,
      diskMBs: diskCount > 0 ? Math.round((diskSum / diskCount / (1024 * 1024)) * 100) / 100 : null,
      netMBs: netCount > 0 ? Math.round((netSum / netCount / (1024 * 1024)) * 100) / 100 : null,
    });
  }

  return { cpuMem, ioNet };
}

// The host and cluster drawers share membership, authority and promotion controls.

function ClusterAuthoritySection({
  ctx,
  cluster,
  report,
  reportError,
  focusHost,
  onRefresh,
  onNotify,
  onOpenEvacuation,
  onOpenMaintenance,
}: {
  ctx: ShellContext;
  cluster: Cluster;
  report: MembersReport | undefined;
  reportError: string;
  focusHost?: Host;
  onRefresh: () => Promise<void>;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
  onOpenEvacuation: (clusterID: string, member: Member, mode: EvacuationModalMode) => void;
  onOpenMaintenance: (clusterID: string, member: Member) => void;
}) {
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  const place = clusterPlace(ctx.data, cluster.id);
  const canMembership = allows(ctx.access, "cluster.membership", place);
  const canRecovery = allows(ctx.access, "cluster.recovery", place);
  const canHandover = allows(ctx.access, "cluster.handover", place);
  const canMaintenance = allows(ctx.access, "host.maintenance", place);
  const canEnroll = allows(ctx.access, "host.enroll", { site_id: cluster.site_id });

  const [refreshing, setRefreshing] = useState(false);
  const [actionError, setActionError] = useState("");
  const [busy, setBusy] = useState(false);

  // Add host to cluster modal
  const [joinOpen, setJoinOpen] = useState(false);
  const [candidates, setCandidates] = useState<Candidate[]>([]);
  const [candidatesLoading, setCandidatesLoading] = useState(false);
  const [candidatesError, setCandidatesError] = useState("");
  const [selectedCandidateID, setSelectedCandidateID] = useState("");
  const [peerAddress, setPeerAddress] = useState("");
  const [joinError, setJoinError] = useState("");
  const heldJoin = useRef({ id: "", signature: "" });

  // Planned master change & eject modals
  const [masterChangeTarget, setMasterChangeTarget] = useState<Member | null>(null);
  const [ejectTarget, setEjectTarget] = useState<Member | null>(null);
  const [resumeOpen, setResumeOpen] = useState(false);
  const [resumeAck, setResumeAck] = useState(false);
  const [transferError, setTransferError] = useState("");
  const heldTransfer = useRef({ id: "", signature: "" });
  const heldCancel = useRef({ id: "", signature: "" });
  const heldHandover = useRef({ id: "", signature: "" });

  // Emergency promotion modal
  const [promotionTarget, setPromotionTarget] = useState<Member | null>(null);
  const [verdict, setVerdict] = useState<PromotionVerdict | null>(null);
  const [verdictBusy, setVerdictBusy] = useState(false);
  const [verdictError, setVerdictError] = useState("");
  const [promotionTyped, setPromotionTyped] = useState("");
  const [promotionAck, setPromotionAck] = useState(false);
  const [promotionError, setPromotionError] = useState("");
  const heldPromotion = useRef({ id: "", signature: "" });

  const members = useMemo(
    () => (report?.members || []).filter((m) => m.status !== "ejected"),
    [report],
  );
  const authoritative = Boolean(report?.authoritative);
  const generationReady = Boolean(report?.authoritative && report.generation > 0);
  const writesDisabled = ctx.unavailable || Boolean(reportError);
  const transferring =
    transferInProgress(report?.transfer) || members.some((m) => transferInProgress(m.transfer));
  const membersToConnect = members.filter(
    (m) =>
      m.role !== "master" &&
      m.status === "ready" &&
      m.connection === "unknown" &&
      m.controller_link !== "connected",
  );
  const focusMember = focusHost ? members.find((m) => m.host_id === focusHost.id) : undefined;
  const focusActions = focusHost
    ? hostActionStates(focusHost, report ?? null, ctx, reportError)
    : null;

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      await onRefresh();
    } finally {
      setRefreshing(false);
    }
  };

  const loadCandidates = useCallback(async () => {
    setCandidatesLoading(true);
    setCandidatesError("");
    try {
      const res = await apiRef.current<{ candidates?: Candidate[] }>(
        `clusters/${encodeURIComponent(cluster.id)}/join-candidates`,
      );
      setCandidates(res.candidates || []);
    } catch (err) {
      setCandidatesError(err instanceof Error ? err.message : String(err));
    } finally {
      setCandidatesLoading(false);
    }
  }, [cluster.id]);

  const openJoinModal = () => {
    setSelectedCandidateID("");
    setPeerAddress("");
    setJoinError("");
    setJoinOpen(true);
    void loadCandidates();
  };

  const selectedCandidate = candidates.find((c) => c.host_id === selectedCandidateID);
  const peer = peerOriginOf(peerAddress, selectedCandidate?.peer_port ?? 0);

  const handleConfirmJoin = async (event: FormEvent) => {
    event.preventDefault();
    if (!selectedCandidate || !selectedCandidate.eligible || peer.error || !canMembership) return;
    setBusy(true);
    setJoinError("");
    const request_id = heldRequestID(
      heldJoin.current,
      `${cluster.id}\n${selectedCandidate.host_id}\n${peer.origin}`,
    );
    try {
      await apiRef.current(`clusters/${encodeURIComponent(cluster.id)}/members`, "POST", {
        request_id,
        host_id: selectedCandidate.host_id,
        peer_origin: peer.origin,
      });
      heldJoin.current = { id: "", signature: "" };
      setJoinOpen(false);
      onNotify(
        "Join requested.",
        { tone: "success" },
      );
      await onRefresh();
    } catch (err) {
      void onRefresh();
      setJoinError(
        `${err instanceof Error ? err.message : String(err)} Submitting again is safe; it never starts a second join.`,
      );
    } finally {
      setBusy(false);
    }
  };

  const handleHandover = async () => {
    if (!canHandover || !authoritative || writesDisabled) return;
    setBusy(true);
    setActionError("");
    const request_id = heldRequestID(heldHandover.current, cluster.id);
    try {
      const answer = await apiRef.current<{ host_ids?: string[] }>(
        `clusters/${encodeURIComponent(cluster.id)}/controller-handover`,
        "POST",
        { request_id },
      );
      heldHandover.current = { id: "", signature: "" };
      onNotify(
        answer.host_ids?.length
          ? "Connecting the cluster's members to this Controller."
          : "Every ready member is already connected to this Controller.",
        { tone: "info" },
      );
      await onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handlePlannedMasterChange = async () => {
    if (!masterChangeTarget || !report || !canMembership) return;
    setBusy(true);
    setTransferError("");
    const confirmation = report.cluster_name;
    const request_id = heldRequestID(
      heldTransfer.current,
      `${cluster.id}\nmaster-change\n${masterChangeTarget.host_id}\n${confirmation}`,
    );
    try {
      await apiRef.current(`clusters/${encodeURIComponent(cluster.id)}/master`, "POST", {
        request_id,
        host_id: masterChangeTarget.host_id,
        expected_version: report.generation || 0,
        confirmation,
      });
      heldTransfer.current = { id: "", signature: "" };
      setMasterChangeTarget(null);
      onNotify(
        "Master change requested.",
        { tone: "info" },
      );
      await onRefresh();
    } catch (err) {
      void onRefresh();
      setTransferError(
        `${err instanceof Error ? err.message : String(err)} Submitting again is safe.`,
      );
    } finally {
      setBusy(false);
    }
  };

  const handleEjectMember = async () => {
    if (!ejectTarget || !report || !canMembership) return;
    setBusy(true);
    setTransferError("");
    const confirmation = ejectTarget.name || ejectTarget.host_id;
    const request_id = heldRequestID(
      heldTransfer.current,
      `${cluster.id}\neject\n${ejectTarget.host_id}\n${confirmation}`,
    );
    try {
      await apiRef.current(
        `clusters/${encodeURIComponent(cluster.id)}/members/${encodeURIComponent(ejectTarget.host_id)}`,
        "DELETE",
        {
          request_id,
          expected_version: report.generation || 0,
          confirmation,
        },
      );
      heldTransfer.current = { id: "", signature: "" };
      setEjectTarget(null);
      onNotify(
        `Eject requested for ${confirmation}.`,
        { tone: "info" },
      );
      await onRefresh();
    } catch (err) {
      void onRefresh();
      setTransferError(
        `${err instanceof Error ? err.message : String(err)} Submitting again is safe.`,
      );
    } finally {
      setBusy(false);
    }
  };

  const handleCancelTransfer = async (offTargetID?: string) => {
    if (!report || !canMembership) return;
    const target = report.transfer?.target_host_id || "";
    setBusy(true);
    setActionError("");
    setTransferError("");
    const request_id = heldRequestID(
      heldCancel.current,
      `${cluster.id}\ntransfer-cancel\n${target}\n${offTargetID || ""}`,
    );
    try {
      await apiRef.current(
        `clusters/${encodeURIComponent(cluster.id)}/master/cancel`,
        "POST",
        offTargetID
          ? {
              request_id,
              host_id: target,
              expected_version: report.generation || 0,
              fence_confirmed: true,
              fence_host_ids: [offTargetID],
            }
          : {
              request_id,
              host_id: target,
              expected_version: report.generation || 0,
            },
      );
      heldCancel.current = { id: "", signature: "" };
      setResumeOpen(false);
      setResumeAck(false);
      onNotify(
        offTargetID
          ? "Resume requested."
          : "Cancel requested.",
        { tone: "info" },
      );
      await onRefresh();
    } catch (err) {
      const msg = `${err instanceof Error ? err.message : String(err)} Submitting again is safe.`;
      if (offTargetID) setTransferError(msg);
      else setActionError(msg);
    } finally {
      setBusy(false);
    }
  };

  const runPromotionPreflight = useCallback(
    async (member: Member) => {
      setVerdictBusy(true);
      setVerdictError("");
      try {
        const answer = await apiRef.current<{ promotion?: PromotionVerdict }>(
          `clusters/${encodeURIComponent(cluster.id)}/master/promote/preflight`,
          "POST",
          { host_id: member.host_id },
        );
        setVerdict(answer.promotion || null);
      } catch (err) {
        setVerdictError(err instanceof Error ? err.message : String(err));
      } finally {
        setVerdictBusy(false);
      }
    },
    [cluster.id],
  );

  const openPromotionModal = (member: Member) => {
    setPromotionTarget(member);
    setVerdict(null);
    setVerdictError("");
    setPromotionError("");
    setPromotionTyped("");
    setPromotionAck(false);
    void runPromotionPreflight(member);
  };

  const fenceHostIDs = verdict?.fence_host_ids || [];
  const fenceKey = fenceHostIDs.join("\n");
  useEffect(() => {
    setPromotionAck(false);
  }, [fenceKey]);

  const handleConfirmPromotion = async (event: FormEvent) => {
    event.preventDefault();
    if (!promotionTarget || !report || !canRecovery) return;
    if (!confirmMatches(promotionTyped, report.cluster_name) || !promotionAck || !fenceHostIDs.length) {
      return;
    }
    setBusy(true);
    setPromotionError("");
    const confirmation = promotionTyped.trim();
    const request_id = heldRequestID(
      heldPromotion.current,
      `${cluster.id}\npromote\n${promotionTarget.host_id}\n${confirmation}\n${fenceHostIDs.join(",")}`,
    );
    try {
      await apiRef.current(`clusters/${encodeURIComponent(cluster.id)}/master/promote`, "POST", {
        request_id,
        host_id: promotionTarget.host_id,
        confirmation,
        fence_confirmed: true,
        fence_host_ids: fenceHostIDs,
      });
      heldPromotion.current = { id: "", signature: "" };
      setPromotionTarget(null);
      setVerdict(null);
      onNotify(
        "Promotion requested.",
        { tone: "info" },
      );
      await onRefresh();
    } catch (err) {
      void onRefresh();
      setPromotionError(
        `${err instanceof Error ? err.message : String(err)} Re-run preflight to verify powered-off hosts before retrying.`,
      );
    } finally {
      setBusy(false);
    }
  };

  const resumePrompt = report ? transferResumePrompt(report) : "";
  const lastTransferText = report ? lastTransferMessage(report.last_transfer) : "";
  const promotion: Promotion | null | undefined = report?.promotion;

  return (
    <Stack gap="md">
      {/* Focus host maintenance & evacuation quick card (when opened inside a Host drawer) */}
      {focusHost && focusMember && focusActions && (
        <Card className="nex-card" padding="md" radius="md">
          <Stack gap="sm">
            <Group justify="space-between" align="center" wrap="wrap" gap="xs">
              <div>
                <Text size="sm" fw={700}>
                  Maintenance &amp; evacuation · {focusHost.hostname}
                </Text>
                <Text size="xs" c="dimmed">
                  {focusMember.maintenance
                    ? `In maintenance mode${focusMember.maintenance_since ? ` since ${relativeTime(focusMember.maintenance_since)}` : ""}`
                    : authoritative
                      ? "Accepting new VM placements and starts"
                      : "Maintenance status unknown (cluster master not reporting)"}
                </Text>
              </div>
              <Group gap="xs" wrap="wrap">
                {(() => {
                  const focusPlanWhy =
                    focusActions.maintenance ||
                    (ctx.unavailable
                      ? "Controller inventory is unavailable."
                      : reportError
                        ? "Cluster membership report is unavailable."
                        : focusActions.transferring
                          ? "A cluster master change is in progress."
                          : ctx.busy
                            ? "Another operation is in progress."
                            : !focusActions.ready
                              ? "Waiting for the cluster master to report."
                              : !focusActions.canPlan
                                ? "An evacuation request is already in progress."
                                : "");
                  const focusEvacuateWhy =
                    focusPlanWhy ||
                    (focusMember.connection !== "fresh"
                      ? "Host must be online and reporting fresh data."
                      : !focusActions.actions.evacuate
                        ? "Evacuation is not available for this host right now."
                        : "");
                  return (
                    <>
                      <Tooltip
                        label={focusActions.maintenance || undefined}
                        disabled={!focusActions.maintenance}
                      >
                        <Button
                          size="xs"
                          variant={focusMember.maintenance ? "filled" : "light"}
                          color={focusMember.maintenance ? "orange" : "nexBlue"}
                          leftSection={<IconMaintenance size={14} />}
                          disabled={focusActions.maintenanceDisabled}
                          onClick={() => onOpenMaintenance(cluster.id, focusMember)}
                        >
                          {focusActions.maintenanceLabel}
                        </Button>
                      </Tooltip>

                      {focusActions.actions.evacuate && (
                        <Tooltip
                          label={focusEvacuateWhy || undefined}
                          disabled={!focusEvacuateWhy}
                        >
                          <span style={{ display: "inline-flex" }}>
                            <Button
                              size="xs"
                              variant="default"
                              leftSection={<IconMigrate size={14} />}
                              disabled={focusActions.evacuateDisabled}
                              onClick={() => onOpenEvacuation(cluster.id, focusMember, "evacuate")}
                            >
                              {focusActions.actions.evacuateLabel}
                            </Button>
                          </span>
                        </Tooltip>
                      )}

                      {focusActions.actions.returnVMs && (
                        <Tooltip
                          label={focusPlanWhy || undefined}
                          disabled={!focusPlanWhy}
                        >
                          <span style={{ display: "inline-flex" }}>
                            <Button
                              size="xs"
                              variant="light"
                              color="teal"
                              leftSection={<IconReturn size={14} />}
                              disabled={!focusActions.canPlan}
                              onClick={() => onOpenEvacuation(cluster.id, focusMember, "return")}
                            >
                              Return VMs
                            </Button>
                          </span>
                        </Tooltip>
                      )}
                    </>
                  );
                })()}
              </Group>
            </Group>

            {authoritative && focusMember.evacuation && (
              <InlineAlert
                tone={focusMember.evacuation.state === "needs_attention" ? "error" : "info"}
                role={focusMember.evacuation.state === "needs_attention" ? "alert" : "status"}
              >
                <Text size="xs">{evacuationSummary(focusMember.evacuation)}</Text>
              </InlineAlert>
            )}
          </Stack>
        </Card>
      )}

      {/* Cluster membership header */}
      <Group justify="space-between" align="center" wrap="wrap" gap="xs">
        <Group gap="xs" wrap="wrap">
          <Text size="sm" fw={700}>
            Cluster membership &amp; authority
          </Text>
          {report && (
            <Badge size="xs" variant="light" color="nexBlue" radius="sm">
              Gen {report.generation}
            </Badge>
          )}
          {report && !authoritative && (
            <StatusBadge size="xs" status="stale" label="Not current" />
          )}
        </Group>

        <Group gap="xs" wrap="wrap">
          {membersToConnect.length > 0 && (
            <Tooltip
              label={canHandover ? undefined : refusal("connect members to this Controller")}
              disabled={canHandover}
            >
              <Button
                size="xs"
                variant="light"
                color="teal"
                disabled={writesDisabled || !authoritative || busy || !canHandover}
                onClick={() => void handleHandover()}
              >
                Connect members ({membersToConnect.length})
              </Button>
            </Tooltip>
          )}
          <Tooltip
            label={canMembership ? undefined : refusal("add hosts to this cluster")}
            disabled={canMembership}
          >
            <Button
              size="xs"
              color="nexBlue"
              leftSection={<IconAddHost size={14} />}
              disabled={writesDisabled || !report || transferring || !canMembership}
              onClick={openJoinModal}
            >
              Add host to cluster
            </Button>
          </Tooltip>
          <Button
            size="xs"
            variant="default"
            leftSection={<IconRefresh size={14} />}
            loading={refreshing}
            onClick={() => void handleRefresh()}
          >
            Refresh
          </Button>
        </Group>
      </Group>

      {reportError && (
        <InlineAlert tone="error">
          <Text size="xs">
            The cluster master could not be asked for its membership: {reportError}
          </Text>
        </InlineAlert>
      )}

      {actionError && (
        <InlineAlert tone="error">
          <Text size="xs">{actionError}</Text>
        </InlineAlert>
      )}

      {report && !authoritative && !reportError && (
        <InlineAlert tone="warn" role="status" title="Cluster master is not reporting">
          <Text size="xs">
            The cluster master {hostNameInReport(report, report.master_host_id)} is{" "}
            {report.master_connection}
            {report.master_seen_at ? ` (last seen ${relativeTime(report.master_seen_at)})` : ""}. Its
            state is unknown; this does not mean its VMs have stopped. If it is permanently lost, a
            surviving member with a verified authority copy can be promoted below.
          </Text>
        </InlineAlert>
      )}

      {report?.master_conflict && report.master_conflict.length > 0 && (
        <InlineAlert tone="error" title="More than one host claims to be cluster master">
          <Text size="xs">
            {report.master_conflict.map((id) => hostNameInReport(report, id)).join(", ")} also
            reports being cluster master alongside {hostNameInReport(report, report.master_host_id)}
            . Nothing is changed automatically while hosts disagree.
          </Text>
        </InlineAlert>
      )}

      {/* Active authority transfer strip */}
      {report && (report.transfer || lastTransferText) && (
        <InlineAlert
          tone={
            report.transfer?.status === "failed" || report.last_transfer?.status === "failed"
              ? "error"
              : "info"
          }
          role="status"
          title="Cluster authority transfer"
        >
          <Stack gap="xs">
            {report.transfer && (
              <Text size="xs">
                Target:{" "}
                <strong>{hostNameInReport(report, report.transfer.target_host_id)}</strong> · Stage:{" "}
                <strong>
                  {TRANSFER_STAGE_LABELS[report.transfer.stage] || report.transfer.stage}
                </strong>{" "}
                · Status: <strong>{statusLabel(report.transfer.status)}</strong>
                {report.transfer.error ? `: ${report.transfer.error}` : ""}
              </Text>
            )}
            {report.transfer?.frozen && (
              <Text size="xs">
                Cluster writes, placements, joins, and maintenance changes are refused while the
                transfer runs. Running VMs continue unaffected.
              </Text>
            )}
            {lastTransferText && <Text size="xs">{lastTransferText}</Text>}
            <Group gap="xs" wrap="wrap">
              {transferCancellable(report) && (
                <Button
                  size="compact-xs"
                  variant="light"
                  color="orange"
                  loading={busy}
                  disabled={!canMembership}
                  onClick={() => void handleCancelTransfer()}
                >
                  Cancel master change
                </Button>
              )}
              {resumePrompt && (
                <Button
                  size="compact-xs"
                  variant="light"
                  color="red"
                  disabled={!canMembership || busy}
                  onClick={() => {
                    setTransferError("");
                    setResumeAck(false);
                    setResumeOpen(true);
                  }}
                >
                  Resume on current master…
                </Button>
              )}
            </Group>
          </Stack>
        </InlineAlert>
      )}

      {/* Active emergency promotion strip */}
      {report && promotion && (
        <InlineAlert
          tone={promotion.status === "failed" ? "error" : "warn"}
          role="status"
          title="Cluster master promotion"
        >
          <Text size="xs">
            Candidate <strong>{hostNameInReport(report, promotion.host_id)}</strong> · stage{" "}
            <strong>{promotion.stage || "unknown"}</strong> · status{" "}
            <strong>{statusLabel(promotion.status || "unknown")}</strong>
            {promotion.error ? `: ${promotion.error}` : ""}
          </Text>
        </InlineAlert>
      )}

      {/* Members Table */}
      {!report ? (
        <EmptyOrStaleState
          variant={reportError ? "error" : "empty"}
          compact
          title={reportError ? "Membership unavailable" : "No membership report loaded"}
          description={
            reportError
              ? reportError
              : "The cluster master has not reported a membership list yet."
          }
          actionLabel="Retry"
          onAction={() => void handleRefresh()}
          busy={refreshing}
        />
      ) : members.length === 0 ? (
        <EmptyOrStaleState
          variant="empty"
          compact
          title="No hosts reported"
          description="Enrolled hosts appear here once the cluster master reports membership."
        />
      ) : (
        <Table.ScrollContainer minWidth={560}>
          <Table className="nex-table" verticalSpacing="xs" horizontalSpacing="sm">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Host</Table.Th>
                <Table.Th>Role</Table.Th>
                <Table.Th>Connection</Table.Th>
                <Table.Th>Maintenance</Table.Th>
                <Table.Th>Authority copy</Table.Th>
                <Table.Th ta="right">Actions</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {members.map((member) => {
                const isMaster = member.role === "master";
                const mcWhy =
                  (!canMembership ? refusal("change the cluster master") : "") ||
                  masterChangeBlocker(report, member);
                const ejWhy =
                  (!canMembership ? refusal("eject hosts") : "") || ejectBlocker(report, member);
                const promWhy =
                  (!canRecovery ? refusal("promote a member") : "") ||
                  promotionBlocker(report, member);
                const evac = evacuationActions(member, authoritative);
                const replicaLabel = isMaster
                  ? "Master record"
                  : member.replica
                    ? `${statusLabel(member.replica.state)} (gen ${member.replica.generation})`
                    : "Not reported";
                const maintenanceStatus =
                  !authoritative || member.maintenance == null
                    ? "unknown"
                    : member.maintenance
                      ? "maintenance"
                      : "healthy";
                const maintenanceLabel =
                  !authoritative || member.maintenance == null
                    ? "Unknown"
                    : member.maintenance
                      ? "Maintenance"
                      : "Active";

                return (
                  <Table.Tr key={member.host_id}>
                    <Table.Td>
                      <Stack gap={2}>
                        <Group gap={6} wrap="nowrap">
                          <Text size="xs" fw={600}>
                            {member.name || member.host_id}
                          </Text>
                          {member.restricted && (
                            <StatusBadge size="xs" status="failed" label="Restricted" />
                          )}
                        </Group>
                        {member.peer_origin && (
                          <Text size="xs" ff="monospace" c="dimmed">
                            {member.peer_origin}
                          </Text>
                        )}
                      </Stack>
                    </Table.Td>
                    <Table.Td>
                      <Badge
                        size="xs"
                        variant={isMaster ? "filled" : "light"}
                        color="nexBlue"
                        radius="sm"
                      >
                        {isMaster ? "Master" : "Member"}
                      </Badge>
                    </Table.Td>
                    <Table.Td>
                      <StatusBadge size="xs" status={member.connection} />
                    </Table.Td>
                    <Table.Td>
                      <StatusBadge size="xs" status={maintenanceStatus} label={maintenanceLabel} />
                    </Table.Td>
                    <Table.Td>
                      <StatusBadge
                        size="xs"
                        status={authoritative ? isMaster ? "master" : member.replica?.state || "unknown" : "stale"}
                        label={replicaLabel}
                      />
                    </Table.Td>
                    <Table.Td ta="right">
                      <Menu shadow="md" position="bottom-end" width={220}>
                        <Menu.Target>
                          <Button
                            size="compact-xs"
                            variant="default"
                            disabled={writesDisabled}
                            aria-label={`Actions for ${member.name || member.host_id}`}
                          >
                            Actions
                          </Button>
                        </Menu.Target>
                        <Menu.Dropdown>
                          <Menu.Item
                            leftSection={<IconMaintenance size={14} />}
                            disabled={!generationReady || !canMaintenance || transferring}
                            onClick={() => onOpenMaintenance(cluster.id, member)}
                          >
                            {member.maintenance ? "Exit maintenance" : "Enter maintenance"}
                          </Menu.Item>
                          {evac.evacuate && (
                            <Menu.Item
                              leftSection={<IconMigrate size={14} />}
                              disabled={
                                !generationReady ||
                                !canMaintenance ||
                                transferring ||
                                member.connection !== "fresh"
                              }
                              onClick={() => onOpenEvacuation(cluster.id, member, "evacuate")}
                            >
                              {evac.evacuateLabel}
                            </Menu.Item>
                          )}
                          {evac.returnVMs && (
                            <Menu.Item
                              leftSection={<IconReturn size={14} />}
                              disabled={!generationReady || !canMaintenance || transferring}
                              onClick={() => onOpenEvacuation(cluster.id, member, "return")}
                            >
                              Return VMs
                            </Menu.Item>
                          )}
                          {!isMaster && (
                            <>
                              <Menu.Divider />
                              <Tooltip label={mcWhy || undefined} disabled={!mcWhy} position="left">
                                <Menu.Item
                                  leftSection={<IconMaster size={14} />}
                                  disabled={Boolean(mcWhy)}
                                  onClick={() => {
                                    setTransferError("");
                                    setMasterChangeTarget(member);
                                  }}
                                >
                                  Make cluster master…
                                </Menu.Item>
                              </Tooltip>
                              <Tooltip label={promWhy || undefined} disabled={!promWhy} position="left">
                                <Menu.Item
                                  color="orange"
                                  leftSection={<IconProtected size={14} />}
                                  disabled={Boolean(promWhy)}
                                  onClick={() => openPromotionModal(member)}
                                >
                                  Promote to master (recovery)…
                                </Menu.Item>
                              </Tooltip>
                              <Tooltip label={ejWhy || undefined} disabled={!ejWhy} position="left">
                                <Menu.Item
                                  color="red"
                                  leftSection={<IconDelete size={14} />}
                                  disabled={Boolean(ejWhy)}
                                  onClick={() => {
                                    setTransferError("");
                                    setEjectTarget(member);
                                  }}
                                >
                                  Eject from cluster…
                                </Menu.Item>
                              </Tooltip>
                            </>
                          )}
                        </Menu.Dropdown>
                      </Menu>
                    </Table.Td>
                  </Table.Tr>
                );
              })}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
      )}

      {/* Add host to cluster modal */}
      <Modal
        opened={joinOpen}
        onClose={busy ? () => {} : () => setJoinOpen(false)}
        title={`Add host to ${cluster.name}`}
        size="lg"
        centered
        radius="md"
        closeOnClickOutside={!busy}
        closeOnEscape={!busy}
      >
        <form onSubmit={handleConfirmJoin}>
          <Stack gap="md">
            <Text size="xs" c="dimmed">
              Join a host that is already enrolled in this site. Every newly enrolled host starts as
              master of its own cluster before joining another.
            </Text>

            {candidatesError && (
              <InlineAlert tone="error">
                <Group justify="space-between" align="center">
                  <Text size="xs">{candidatesError}</Text>
                  <Button size="compact-xs" variant="light" color="red" onClick={() => void loadCandidates()}>
                    Retry
                  </Button>
                </Group>
              </InlineAlert>
            )}

            {candidatesLoading && !candidates.length ? (
              <Group justify="center" py="md">
                <Loader size="sm" color="nexBlue" />
                <Text size="xs" c="dimmed">
                  Asking hosts for their current state…
                </Text>
              </Group>
            ) : !candidates.length ? (
              <EmptyOrStaleState
                variant="empty"
                compact
                title="No candidate hosts available"
                description="Enroll another host at this site first; once it reports, it appears here."
                actionLabel={canEnroll ? "Enroll a new host…" : undefined}
                onAction={
                  canEnroll
                    ? () => {
                        setJoinOpen(false);
                        ctx.dialogs.addHost(cluster.site_id);
                      }
                    : undefined
                }
              />
            ) : (
              <Radio.Group
                label="Host to add"
                value={selectedCandidateID}
                onChange={(val) => {
                  setSelectedCandidateID(val);
                  const found = candidates.find((c) => c.host_id === val);
                  setPeerAddress(found?.peer_address || "");
                }}
              >
                <Stack gap="xs" mt="xs">
                  {candidates.map((candidate) => {
                    const refusals = (candidate.rows || []).filter(
                      (row) => row.result === "refuses_join",
                    );
                    return (
                      <Card key={candidate.host_id} className="nex-card" padding="xs" radius="md">
                        <Radio
                          value={candidate.host_id}
                          disabled={!candidate.eligible || busy}
                          label={
                            <Group gap="xs">
                              <Text size="xs" fw={600}>
                                {candidate.name || candidate.host_id}
                              </Text>
                              <StatusBadge size="xs" status={candidate.connection} />
                              {!candidate.eligible && (
                                <Badge size="xs" variant="light" color="red">
                                  Cannot join
                                </Badge>
                              )}
                            </Group>
                          }
                        />
                        {refusals.length > 0 && (
                          <Stack gap={2} mt={4} pl={28}>
                            {refusals.map((r, idx) => (
                              <Text
                                key={`${r.check}-${idx}`}
                                size="xs"
                                style={{ color: "var(--nex-delta-negative)" }}
                              >
                                {r.subject || r.check}: {r.detail || "Nex Core refuses this host."}
                              </Text>
                            ))}
                          </Stack>
                        )}
                      </Card>
                    );
                  })}
                </Stack>
              </Radio.Group>
            )}

            {selectedCandidate && (
              <>
                {(selectedCandidate.rows || []).length > 0 && <JoinChecksTable rows={selectedCandidate.rows!} />}

                <TextInput
                  label="Peer address reachable by the cluster master"
                  description="Enter the bare IP address or hostname only; Nex Core supplies the peer port."
                  placeholder="192.0.2.12"
                  value={peerAddress}
                  onChange={(e) => setPeerAddress(e.currentTarget.value)}
                  error={peerAddress.trim() && peer.error ? peer.error : undefined}
                  disabled={busy}
                  required
                />
              </>
            )}

            {joinError && (
              <InlineAlert tone="error">
                <Text size="xs">{joinError}</Text>
              </InlineAlert>
            )}

            <Group justify="flex-end" gap="sm">
              <Button variant="default" onClick={() => setJoinOpen(false)} disabled={busy}>
                Cancel
              </Button>
              {selectedCandidate && (
                <Button
                  type="submit"
                  color="nexBlue"
                  loading={busy}
                  disabled={!selectedCandidate.eligible || Boolean(peer.error) || !generationReady}
                >
                  Add host to cluster
                </Button>
              )}
            </Group>
          </Stack>
        </form>
      </Modal>

      {/* Planned master change exact-target ConfirmModal */}
      {report && masterChangeTarget && (
        <ConfirmModal
          opened
          onClose={() => {
            if (!busy) setMasterChangeTarget(null);
          }}
          onConfirm={handlePlannedMasterChange}
          title={`Make ${masterChangeTarget.name || masterChangeTarget.host_id} the cluster master?`}
          description={
            <Stack gap="xs">
              <Text size="xs">
                {hostNameInReport(report, report.master_host_id)} currently holds authority for{" "}
                <strong>{report.cluster_name}</strong>.{" "}
                <strong>{masterChangeTarget.name || masterChangeTarget.host_id}</strong> will take
                over cluster authority.
              </Text>
              <InlineAlert tone="warn">
                <Text size="xs">
                  Cluster settings, placements, joins, and maintenance changes are refused while the
                  transfer runs. Running virtual machines continue unaffected.
                </Text>
              </InlineAlert>
            </Stack>
          }
          targetName={report.cluster_name}
          targetNoun="cluster"
          confirmLabel="Make cluster master"
          confirmColor="nexBlue"
          busy={busy}
          disabled={!generationReady || writesDisabled}
          error={transferError || undefined}
        />
      )}

      {/* Eject member exact-target ConfirmModal */}
      {report && ejectTarget && (
        <ConfirmModal
          opened
          onClose={() => {
            if (!busy) setEjectTarget(null);
          }}
          onConfirm={handleEjectMember}
          title={`Eject ${ejectTarget.name || ejectTarget.host_id} from ${report.cluster_name}?`}
          description={
            <Text size="xs">
              <strong>{ejectTarget.name || ejectTarget.host_id}</strong> leaves this cluster.
              Cluster-shared networks, storage, and ISOs are removed from it.
            </Text>
          }
          targetName={ejectTarget.name || ejectTarget.host_id}
          targetNoun="host"
          confirmLabel="Eject from cluster"
          confirmColor="red"
          busy={busy}
          disabled={!generationReady || writesDisabled}
          error={transferError || undefined}
        />
      )}

      {/* Resume transfer after lost target ConfirmModal */}
      {report && resumeOpen && resumePrompt && report.transfer?.target_host_id && (
        <ConfirmModal
          opened
          onClose={() => {
            if (!busy) setResumeOpen(false);
          }}
          onConfirm={() => handleCancelTransfer(report.transfer!.target_host_id)}
          title={`Resume ${report.cluster_name} on ${hostNameInReport(report, report.master_host_id)}?`}
          description={
            <Stack gap="xs">
              <Text size="xs">{resumePrompt}</Text>
              <InlineAlert tone="error">
                <Text size="xs">
                  <strong>Nex never powers a host off.</strong> Power off{" "}
                  {hostNameInReport(report, report.transfer.target_host_id)} yourself and keep it
                  off before confirming, otherwise two hosts can act as cluster master.
                </Text>
              </InlineAlert>
            </Stack>
          }
          targetName={report.cluster_name}
          targetNoun="cluster"
          confirmLabel="Resume on current master"
          confirmColor="red"
          busy={busy}
          disabled={!resumeAck || !generationReady || writesDisabled}
          error={transferError || undefined}
        >
          <Checkbox
            checked={resumeAck}
            onChange={(e) => setResumeAck(e.currentTarget.checked)}
            label={`I have powered off ${hostNameInReport(report, report.transfer.target_host_id)} and confirmed it is still off.`}
            size="xs"
            disabled={busy}
          />
        </ConfirmModal>
      )}

      {/* Emergency master promotion modal (preflight + exact-target + powered-off confirmation) */}
      {report && promotionTarget && (
        <Modal
          opened
          onClose={busy ? () => {} : () => setPromotionTarget(null)}
          title={`Promote ${promotionTarget.name || promotionTarget.host_id} to cluster master`}
          size="lg"
          centered
          radius="md"
          closeOnClickOutside={!busy}
          closeOnEscape={!busy}
        >
          <Stack gap="md">
            <Group justify="space-between" align="center">
              <Text size="xs" fw={700}>
                Step 1: Nex Core preflight checks
              </Text>
              <Button
                size="compact-xs"
                variant="default"
                leftSection={<IconRefresh size={14} />}
                loading={verdictBusy}
                disabled={busy}
                onClick={() => void runPromotionPreflight(promotionTarget)}
              >
                Check again
              </Button>
            </Group>

            {verdictError && (
              <InlineAlert tone="error">
                <Text size="xs">{verdictError}</Text>
              </InlineAlert>
            )}

            {verdictBusy && !verdict ? (
              <Group justify="center" py="md">
                <Loader size="sm" color="nexBlue" />
                <Text size="xs" c="dimmed">
                  Asking {promotionTarget.name || promotionTarget.host_id} to verify cluster records…
                </Text>
              </Group>
            ) : verdict ? (
              <Stack gap="xs">
                <Text size="xs" c="dimmed">
                  Authority copy generation {verdict.authority_generation}
                  {verdict.observed_at ? ` · observed ${relativeTime(verdict.observed_at)}` : ""}
                </Text>
                {(verdict.checks || []).map((check) => (
                  <Group key={check.name} justify="space-between" align="flex-start" wrap="nowrap">
                    <Box style={{ minWidth: 0 }}>
                      <Text size="xs" fw={600}>
                        {PROMOTION_CHECK_TITLES[check.name] || check.name}
                      </Text>
                      {check.reason && (
                        <Text
                          size="xs"
                          style={{
                            color:
                              check.status === "blocked"
                                ? "var(--nex-delta-negative)"
                                : "var(--nex-text-muted)",
                          }}
                        >
                          {check.reason}
                        </Text>
                      )}
                    </Box>
                    <StatusBadge size="xs" status={check.status} />
                  </Group>
                ))}
                {(verdict.blocking || []).length > 0 && (
                  <InlineAlert tone="error">
                    <Stack gap={2}>
                      {verdict.blocking!.map((reason, idx) => (
                        <Text key={idx} size="xs">
                          {reason}
                        </Text>
                      ))}
                    </Stack>
                  </InlineAlert>
                )}
              </Stack>
            ) : null}

            <Divider />

            <Text size="xs" fw={700}>
              Step 2: Confirm promotion
            </Text>

            {promotionError && (
              <InlineAlert tone="error">
                <Text size="xs">{promotionError}</Text>
              </InlineAlert>
            )}

            {verdict && (verdict.can_promote || verdict.ready_to_fence) && fenceHostIDs.length > 0 ? (
              <form onSubmit={handleConfirmPromotion}>
                <Stack gap="sm">
                  <InlineAlert tone="warn">
                    <Text size="xs">
                      <strong>Nex never powers a host off.</strong> Power off{" "}
                      {fenceHostIDs.map((id) => hostNameInReport(report, id)).join(", ")} yourself
                      and keep {fenceHostIDs.length === 1 ? "it" : "them"} off before confirming.
                    </Text>
                  </InlineAlert>

                  <TextInput
                    label={
                      <Text size="xs" fw={600}>
                        Type the cluster name <Code fz="xs">{report.cluster_name}</Code> to confirm
                      </Text>
                    }
                    value={promotionTyped}
                    onChange={(e) => setPromotionTyped(e.currentTarget.value)}
                    placeholder={report.cluster_name}
                    autoComplete="off"
                    spellCheck={false}
                    disabled={busy}
                  />

                  <Checkbox
                    size="xs"
                    checked={promotionAck}
                    onChange={(e) => setPromotionAck(e.currentTarget.checked)}
                    disabled={busy}
                    label={`I have powered off these hosts and they are still off: ${fenceHostIDs
                      .map((id) => hostNameInReport(report, id))
                      .join(", ")}`}
                  />

                  <Group justify="flex-end" gap="sm">
                    <Button
                      type="button"
                      variant="default"
                      disabled={busy}
                      onClick={() => setPromotionTarget(null)}
                    >
                      Cancel
                    </Button>
                    <Button
                      type="submit"
                      color="red"
                      loading={busy}
                      disabled={
                        !confirmMatches(promotionTyped, report.cluster_name) ||
                        !promotionAck ||
                        writesDisabled
                      }
                    >
                      Promote to cluster master
                    </Button>
                  </Group>
                </Stack>
              </form>
            ) : (
              <Text size="xs" c="dimmed">
                {!verdict
                  ? "Waiting for Nex Core preflight checks."
                  : "This promotion is blocked by the checks above. Resolve what Nex Core reported and check again."}
              </Text>
            )}
          </Stack>
        </Modal>
      )}
    </Stack>
  );
}


function HostDrawerTabsList({
  activeTab,
  resetKey,
  children,
}: {
  activeTab: string;
  resetKey: string;
  children: ReactNode;
}) {
  const listRef = useRef<HTMLDivElement>(null);
  const [scrollState, setScrollState] = useState<{ left: boolean; right: boolean }>({
    left: false,
    right: false,
  });

  const updateScrollState = useCallback(() => {
    const el = listRef.current;
    if (!el) return;
    const left = el.scrollLeft > 1;
    const right = el.scrollLeft + el.clientWidth < el.scrollWidth - 1;
    setScrollState((prev) =>
      prev.left === left && prev.right === right ? prev : { left, right },
    );
  }, []);

  useEffect(() => {
    const el = listRef.current;
    if (!el) return;
    updateScrollState();
    const raf = window.requestAnimationFrame(updateScrollState);

    const onWheel = (event: WheelEvent) => {
      if (Math.abs(event.deltaY) <= Math.abs(event.deltaX)) return;
      const maxScroll = el.scrollWidth - el.clientWidth;
      if (maxScroll <= 1) return;
      const canScrollInDir =
        (event.deltaY > 0 && el.scrollLeft < maxScroll - 1) ||
        (event.deltaY < 0 && el.scrollLeft > 1);
      if (!canScrollInDir) return;
      el.scrollBy({ left: event.deltaY, behavior: "instant" as ScrollBehavior });
      event.preventDefault();
    };
    el.addEventListener("wheel", onWheel, { passive: false });

    const observer = typeof ResizeObserver !== "undefined"
      ? new ResizeObserver(() => updateScrollState())
      : null;
    observer?.observe(el);

    return () => {
      window.cancelAnimationFrame(raf);
      el.removeEventListener("wheel", onWheel);
      observer?.disconnect();
    };
  }, [updateScrollState, resetKey]);

  useEffect(() => {
    const scrollActive = () => {
      const el = listRef.current;
      if (!el) return;
      const activeEl =
        el.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]') ??
        el.querySelector<HTMLElement>('[data-active="true"]');
      activeEl?.scrollIntoView({ inline: "nearest", block: "nearest" });
      updateScrollState();
    };
    scrollActive();
    const raf = window.requestAnimationFrame(scrollActive);
    return () => window.cancelAnimationFrame(raf);
  }, [activeTab, resetKey, updateScrollState]);

  const scrollByStep = (direction: -1 | 1) => {
    const el = listRef.current;
    if (!el) return;
    const step = 260;
    const maxScroll = Math.max(0, el.scrollWidth - el.clientWidth);
    let target = el.scrollLeft + direction * step;
    if (direction < 0 && target < 40) target = 0;
    if (direction > 0 && maxScroll - target < 40) target = maxScroll;
    el.scrollTo({ left: target, behavior: "smooth" });
  };

  const fade = scrollState.left && scrollState.right
    ? "both"
    : scrollState.left
      ? "left"
      : scrollState.right
        ? "right"
        : "none";

  return (
    <div className="host-drawer-tabs-wrap">
      {scrollState.left && (
        <button
          type="button"
          className="host-drawer-tabs-arrow host-drawer-tabs-arrow-left"
          aria-label="Scroll tabs left"
          tabIndex={-1}
          onClick={() => scrollByStep(-1)}
        >
          <IconChevronLeft size={16} aria-hidden="true" />
        </button>
      )}
      <Tabs.List
        ref={listRef}
        className="host-drawer-tabs-list"
        data-fade={fade}
        onScroll={updateScrollState}
      >
        {children}
      </Tabs.List>
      {scrollState.right && (
        <button
          type="button"
          className="host-drawer-tabs-arrow host-drawer-tabs-arrow-right"
          aria-label="Scroll tabs right"
          tabIndex={-1}
          onClick={() => scrollByStep(1)}
        >
          <IconChevronRight size={16} aria-hidden="true" />
        </button>
      )}
    </div>
  );
}

export function HostInspectorDrawer({
  ctx,
  drawerTarget,
  onClose,
  onOpenDrawer,
  onOpenConsole,
  onNotify,
  membersByCluster,
  membersErrorByCluster,
  onRefreshClusterMembers,
  onOpenEvacuation,
  onOpenMaintenance,
}: HostInspectorDrawerProps) {
  const colorScheme = useComputedColorScheme("light", { getInitialValueInEffect: true });
  const isDark = colorScheme === "dark";

  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;
  const ensureFullHostsRef = useRef(ctx.ensureFullHosts);
  ensureFullHostsRef.current = ctx.ensureFullHosts;

  const isHostDrawer = drawerTarget?.kind === "host";
  const isClusterDrawer = drawerTarget?.kind === "cluster";
  const opened = Boolean(isHostDrawer || isClusterDrawer);

  const host = useMemo(
    () => (isHostDrawer ? ctx.data.hosts.find((h) => h.id === drawerTarget?.id) : undefined),
    [isHostDrawer, ctx.data.hosts, drawerTarget?.id],
  );
  const cluster = useMemo(() => {
    if (isClusterDrawer) {
      return ctx.data.clusters.find((c) => c.id === drawerTarget?.id);
    }
    if (host) {
      return ctx.data.clusters.find((c) => c.id === host.cluster_id);
    }
    return undefined;
  }, [isClusterDrawer, ctx.data.clusters, drawerTarget?.id, host]);

  const [activeTab, setActiveTab] = useState<string>("summary");
  const [clusterTab, setClusterTab] = useState<string>("members");
  const [renameClusterOpen, setRenameClusterOpen] = useState(false);

  // Sync tab with drawerTarget when target changes
  useEffect(() => {
    if (!drawerTarget) return;
    if (drawerTarget.kind === "host") {
      const requested = drawerTarget.tab || "summary";
      const valid = ["summary", "monitor", "network", "updates", "cluster", "console"].includes(requested)
        ? requested
        : "summary";
      setActiveTab(valid);
    } else if (drawerTarget.kind === "cluster") {
      const requested = drawerTarget.tab || "members";
      setClusterTab(requested === "ha" ? "ha" : "members");
    }
  }, [drawerTarget?.kind, drawerTarget?.id, drawerTarget?.tab]);

  // Ensure full host inventory (NICs, disks, checks, bond_member_choices) is hydrated
  useEffect(() => {
    if (!opened) return;
    if (host?.id) {
      void ensureFullHostsRef.current?.(host.id);
    } else if (cluster?.id) {
      void ensureFullHostsRef.current?.();
    }
  }, [opened, host?.id, cluster?.id]);

  // System disk MD mirror
  const [hardware, setHardware] = useState<HostHardwarePayload | null>(null);
  const [hardwareError, setHardwareError] = useState("");
  const [hardwareLoading, setHardwareLoading] = useState(false);
  const [hardwareTick, setHardwareTick] = useState(0);
  const lastHardwareHostIDRef = useRef<string>("");
  const refreshHardware = useCallback(() => setHardwareTick((t) => t + 1), []);

  const hostOnline = Boolean(host && !ctx.unavailable && !host.revoked && host.connection === "fresh");

  useEffect(() => {
    if (!opened || !isHostDrawer || !host || !hostOnline) {
      lastHardwareHostIDRef.current = "";
      setHardware(null);
      setHardwareError("");
      setHardwareLoading(false);
      return;
    }
    if (lastHardwareHostIDRef.current !== host.id) {
      lastHardwareHostIDRef.current = host.id;
      setHardware(null);
      setHardwareError("");
    }
    if (activeTab !== "summary") {
      return;
    }
    let disposed = false;
    setHardwareLoading(true);
    setHardwareError("");
    apiRef.current<HostHardwarePayload>(`hosts/${encodeURIComponent(host.id)}/hardware`)
      .then((hw) => {
        if (!disposed) setHardware(hw);
      })
      .catch((err) => {
        if (!disposed) setHardwareError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (!disposed) setHardwareLoading(false);
      });
    return () => {
      disposed = true;
    };
  }, [opened, isHostDrawer, activeTab, host?.id, hostOnline, hardwareTick]);

  // Live monitor readings
  const [monitorRange, setMonitorRange] = useState<MonitorRange>("10m");
  const monitorOpen = Boolean(opened && isHostDrawer && activeTab === "monitor" && host);
  const [realtime, setRealtime] = useRealtimeStats(monitorOpen && hostOnline);
  const {
    history: statsHistory,
    loading: statsLoading,
    error: statsError,
    reload: reloadStats,
  } = useStatsHistory({
    api: ctx.api,
    path:
      host && hostOnline
        ? `hosts/${encodeURIComponent(host.id)}/stats?range=${realtime ? "live" : monitorRange}`
        : null,
    enabled: monitorOpen,
    pollMs: realtime ? 1000 : monitorRange === "10m" ? LIVE_STATS_POLL_MS : monitorRange === "24h" ? 60_000 : undefined,
  });

  const metricPoints = useMemo(
    () => buildMetricPoints(statsHistory, realtime ? "10m" : monitorRange),
    [statsHistory, realtime, monitorRange],
  );

  // Networking and bonds
  const hostPlace = host ? clusterPlace(ctx.data, host.cluster_id) : {};
  const canManageBonds = host ? allows(ctx.access, "network.manage", hostPlace) : false;
  const canDeleteBonds = host ? allows(ctx.access, "network.delete", hostPlace) : false;
  const [bondReport, setBondReport] = useState<{ scope: string; rows: BondRegistration[] }>();
  const bondScope = JSON.stringify([ctx.session.username, host?.cluster_id]);
  const bonds = bondReport?.scope === bondScope ? bondReport.rows : [];
  const [bondsError, setBondsError] = useState("");
  const [bondsLoading, setBondsLoading] = useState(false);
  const [bondModalMode, setBondModalMode] = useState<"create" | BondRegistration | null>(null);
  const [bondDeleteTarget, setBondDeleteTarget] = useState<BondRegistration | null>(null);
  const [bondBusy, setBondBusy] = useState(false);
  const [bondActionError, setBondActionError] = useState("");
  const [bondName, setBondName] = useState("");
  const [bondMode, setBondMode] = useState("active-backup");
  const [bondBindings, setBondBindings] = useState<BondBinding[]>([]);
  const heldBond = useRef<{ key: string; id: string } | null>(null);

  const bondRequest = useRef(0);
  const loadBonds = useCallback(async () => {
    if (!host || !canManageBonds) return;
    const at = ++bondRequest.current;
    setBondsLoading(true);
    try {
      const rows = await apiRef.current<BondRegistration[]>("bonds");
      if (at !== bondRequest.current) return;
      setBondReport({ scope: bondScope, rows: rows.filter(r => r.bond.cluster_id === host.cluster_id) });
      setBondsError("");
    } catch (error) {
      if (at === bondRequest.current) setBondsError(error instanceof Error ? error.message : String(error));
    } finally {
      if (at === bondRequest.current) setBondsLoading(false);
    }
  }, [host?.cluster_id, bondScope, canManageBonds]);

  useEffect(() => {
    if (!opened || !isHostDrawer || activeTab !== "network") return;
    void loadBonds();
    return () => { bondRequest.current++; };
  }, [opened, isHostDrawer, activeTab, loadBonds, ctx.sseVersion]);

  const clusterManagedHosts = useMemo(
    () =>
      host
        ? (ctx.data.hosts.filter(
            (h) => h.cluster_id === host.cluster_id && !h.revoked,
          ) as unknown as ManagedHost[])
        : [],
    [ctx.data.hosts, host],
  );
  const allClusterHostsFresh =
    !ctx.unavailable &&
    clusterManagedHosts.length > 0 &&
    clusterManagedHosts.every((h) => h.connection === "fresh");

  const openBondEditor = (target: "create" | BondRegistration) => {
    setBondActionError("");
    setBondModalMode(target);
    if (target === "create") {
      setBondName("");
      setBondMode("active-backup");
      setBondBindings(host ? [{ host_id: host.id, mtu: 1500, members: [] }] : []);
    } else {
      setBondName(target.bond.name);
      setBondMode(target.bond.mode);
      setBondBindings(
        target.bond.bindings.map((b) => ({
          host_id: b.host_id,
          mtu: b.mtu,
          members: [...b.members],
        })),
      );
    }
  };

  const sendBondMutation = async (path: string, method: string, body: Record<string, unknown>) => {
    const key = JSON.stringify({ path, method, body });
    if (heldBond.current && heldBond.current.key !== key) {
      setBondActionError(
        "An earlier bond change may not have arrived. Retry it with the same entries or check Tasks.",
      );
      return;
    }
    heldBond.current ||= { key, id: crypto.randomUUID() };
    setBondBusy(true);
    setBondActionError("");
    try {
      await apiRef.current(path, method, { ...body, request_id: heldBond.current.id });
      heldBond.current = null;
      setBondModalMode(null);
      setBondDeleteTarget(null);
      onNotify("Bond change requested.", { tone: "success" });
      await loadBonds();
    } catch (err) {
      const status = (err as { status?: number } | null)?.status || 0;
      if (status === 400 || status === 409) heldBond.current = null;
      setBondActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setBondBusy(false);
    }
  };

  const handleBondSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (!host || !bondModalMode) return;
    if (!bondName.trim()) {
      setBondActionError("Enter a bond name.");
      return;
    }
    if (!bondBindings.length || bondBindings.some((b) => b.members.length < 2)) {
      setBondActionError("Choose at least two physical interfaces on each selected host.");
      return;
    }
    const intent: BondIntent = {
      name: bondName.trim(),
      mode: bondMode,
      bindings: bondBindings,
    };
    if (bondModalMode === "create") {
      await sendBondMutation("bonds", "POST", { cluster_id: host.cluster_id, ...intent });
    } else {
      await sendBondMutation(`bonds/${encodeURIComponent(bondModalMode.bond.id)}`, "PATCH", {
        cluster_id: host.cluster_id,
        expected_generation: bondModalMode.bond.generation,
        ...intent,
      });
    }
  };

  // Updates
  const canUpdatesApply = host ? allows(ctx.access, "updates.apply", hostPlace) : false;
  const canUpdatesSource = host ? allows(ctx.access, "updates.source", hostPlace) : false;

  const [imageTask, setImageTask] = useState<UpdateTask | null>(null);
  const [imageError, setImageError] = useState("");
  const [imageBusy, setImageBusy] = useState(false);
  const [channelDraft, setChannelDraft] = useState<string>();
  const [activateOpen, setActivateOpen] = useState(false);
  const [rollbackOpen, setRollbackOpen] = useState(false);
  const [shutdownVMs, setShutdownVMs] = useState(false);
  const heldImage = useRef({ id: "", signature: "" });

  const effectiveImage = host ? hostImageFromInventory(host) : undefined;
  const selectedChannel = channelDraft ?? effectiveImage?.channel;
  useEffect(() => {
    setChannelDraft(undefined);
  }, [host?.id, host?.cluster_id, effectiveImage?.channel, effectiveImage?.base_url]);
  const imageOpRunning = Boolean(effectiveImage?.operation && !effectiveImage.operation.finished_at);
  const followingImage = imageOpRunning || Boolean(imageTask && unfinished.has(imageTask.status));

  useEffect(() => {
    if (!opened || !isHostDrawer || activeTab !== "updates" || !imageTask || !unfinished.has(imageTask.status)) return;
    const current = ctx.data.operations.find(o => o.id === imageTask.id);
    if (current) {
      if (current.status !== imageTask.status) setImageTask(current);
      return;
    }
    // A busy cluster can push the task beyond the summary's latest 50 operations.
    let active = true;
    void apiRef.current<UpdateTask[]>("operations").then(tasks => {
      const task = tasks.find(o => o.id === imageTask.id);
      if (active && task && task.status !== imageTask.status) setImageTask(task);
    }).catch(() => {});
    return () => { active = false; };
  }, [opened, isHostDrawer, activeTab, imageTask, ctx.data.operations, ctx.sseVersion]);

  const runImageAction = async (action: ImageAction) => {
    if (!host || !canUpdatesApply) return;
    setImageBusy(true);
    setImageError("");
    try {
      const body: Record<string, unknown> = {};
      if (action === "apply") {
        if (effectiveImage?.available?.sequence) body.sequence = effectiveImage.available.sequence;
        body.activate = "stage_only";
      }
      if (action === "apply" || action === "activate" || action === "rollback") {
        body.running_vms = action !== "apply" && shutdownVMs ? "shutdown" : "refuse";
      }
      body.request_id = heldRequestID(
        heldImage.current,
        `${host.id}:${action}:${JSON.stringify(body)}`,
      );
      const res = await apiRef.current<{ operation: UpdateTask }>(
        `hosts/${encodeURIComponent(host.id)}/updates/${action}`,
        "POST",
        body,
      );
      heldImage.current = { id: "", signature: "" };
      setImageTask(res.operation);
      setActivateOpen(false);
      setRollbackOpen(false);
      setShutdownVMs(false);
      onNotify(`Update ${action} requested for ${host.hostname}.`, {
        tone: "info",
        operationID: res.operation.id,
      });
    } catch (err) {
      setImageError(err instanceof Error ? err.message : String(err));
    } finally {
      setImageBusy(false);
    }
  };

  const handleSaveChannel = async () => {
    if (!host || !hostOnline || !canUpdatesSource || !effectiveImage?.channel || !channelDraft) return;
    setImageBusy(true);
    setImageError("");
    try {
      const body: Record<string, unknown> = { channel: channelDraft };
      if (effectiveImage.base_url) body.base_url = effectiveImage.base_url;
      body.request_id = heldRequestID(
        heldImage.current,
        `${host.id}:settings:${JSON.stringify(body)}`,
      );
      const res = await apiRef.current<{ operation: UpdateTask }>(
        `hosts/${encodeURIComponent(host.id)}/updates/settings`,
        "POST",
        body,
      );
      heldImage.current = { id: "", signature: "" };
      setImageTask(res.operation);
      setChannelDraft(undefined);
      onNotify(
        `Update channel change to ${channelLabel(selectedChannel)} requested on ${host.hostname}.`,
        { tone: "info", operationID: res.operation.id },
      );
    } catch (err) {
      setImageError(err instanceof Error ? err.message : String(err));
    } finally {
      setImageBusy(false);
    }
  };

  // Forced power actions require an exact target match. Graceful actions require downtime acknowledgement.
  const [powerModalAction, setPowerModalAction] = useState<HostPowerAction | null>(null);
  const [powerDowntimeAck, setPowerDowntimeAck] = useState(false);
  const [powerBusy, setPowerBusy] = useState(false);
  const [powerError, setPowerError] = useState("");
  const powerReqID = useRef("");

  const openPowerModal = (action: HostPowerAction) => {
    setPowerModalAction(action);
    setPowerDowntimeAck(false);
    setPowerError("");
    powerReqID.current = crypto.randomUUID();
  };

  const submitPowerAction = async () => {
    if (!host || !powerModalAction) return;
    const item = hostPowerActions.find((a) => a.action === powerModalAction);
    if (!item) return;
    setPowerBusy(true);
    setPowerError("");
    try {
      const path = `clusters/${encodeURIComponent(host.cluster_id)}/members/${encodeURIComponent(host.id)}/power`;
      const result = await apiRef.current<{ operation: Operation }>(path, "POST", {
        request_id: powerReqID.current || crypto.randomUUID(),
        action: powerModalAction,
        confirmed_host_id: host.id,
        ...(item.forced ? {} : { allow_swarm_downtime: true }),
      });
      setPowerModalAction(null);
      onNotify(`${item.label} requested for ${host.hostname || host.id}.`, {
        tone: "info",
        operationID: result.operation.id,
      });
    } catch (err) {
      setPowerError(err instanceof Error ? err.message : String(err));
    } finally {
      setPowerBusy(false);
    }
  };

  // Host header and summary
  const clusterReport = cluster ? membersByCluster[cluster.id] : undefined;
  const clusterReportErr = cluster ? membersErrorByCluster[cluster.id] || "" : "";
  const hostHealthInfo = host ? hostHealth(host) : null;
  const isMasterHost = Boolean(host && cluster && cluster.master_host_id === host.id);
  const member = host
    ? (clusterReport?.members || []).find((m) => m.host_id === host.id)
    : undefined;
  const mgmtIP =
    host?.inventory?.nics
      ?.find((n) => n.name === "br0")
      ?.addresses?.find((a) => /^\d+\.\d+\.\d+\.\d+\/\d+$/.test(a))
      ?.replace(/\/\d+$/, "") || "";

  const powerBlockerText = host ? hostPowerBlocker(host, ctx) : "";
  const canHostPower = host ? allows(ctx.access, "host.power", hostPlace) : false;
  const canRefreshInv = host ? allows(ctx.access, "host.maintenance", hostPlace) : false;
  const canReenroll = host ? allows(ctx.access, "host.enroll", hostPlace) : false;
  const canRemoveHost = host ? allows(ctx.access, "host.remove", hostPlace) : false;
  const hasConsolePermission = host ? allows(ctx.access, "host.console", hostPlace) : false;
  const canConsole = host
    ? hasConsolePermission && !hostConsoleBlocker(host) && !ctx.unavailable
    : false;
  const sharesCluster = host
    ? ctx.data.hosts.some((h) => h.id !== host.id && h.cluster_id === host.cluster_id)
    : false;

  const imgActions = computeImageActions(effectiveImage, hostOnline ? "fresh" : "stale");

  const drawerTitle = isHostDrawer && host ? (
    <Group gap="xs" wrap="nowrap">
      <IconHosts size={28} />
      <div style={{ minWidth: 0 }}>
        <Group gap={6}>
          <Text fw={700} size="sm" truncate>
            {host.hostname || host.id}
          </Text>
          <Badge size="xs" variant={isMasterHost ? "filled" : "light"} color="nexBlue" radius="sm">
            {isMasterHost ? "Master" : "Member"}
          </Badge>
          <StatusBadge
            size="xs"
            status={
              host.revoked
                ? "revoked"
                : ctx.unavailable
                  ? "unknown"
                  : host.connection !== "fresh"
                    ? host.connection
                    : member?.maintenance
                      ? "maintenance"
                      : hostHealthInfo?.status || "unknown"
            }
          />
        </Group>
        <Text size="xs" c="dimmed" truncate>
          {cluster?.name || "Cluster"}
          {mgmtIP ? ` · ${mgmtIP}` : ""}
          {host.inventory?.agent_version ? ` · Nex Core ${releaseVersion(host.inventory.agent_version)}` : ""}
        </Text>
      </div>
    </Group>
  ) : isClusterDrawer && cluster ? (
    <Group gap="xs" wrap="nowrap">
      <IconCluster size={28} />
      <div style={{ minWidth: 0 }}>
        <Group gap={6} wrap="nowrap">
          <Text fw={700} size="sm" truncate>
            {cluster.name}
          </Text>
          <Badge size="xs" variant="light" color="nexBlue" radius="sm">
            Cluster
          </Badge>
        </Group>
        <Text size="xs" c="dimmed" truncate>
          {ctx.data.sites.find((s) => s.id === cluster.site_id)?.name || "Site"} ·{" "}
          {ctx.data.hosts.filter((h) => h.cluster_id === cluster.id).length} hosts
        </Text>
      </div>
    </Group>
  ) : (
    "Inspector"
  );

  const powerItem = powerModalAction
    ? hostPowerActions.find((a) => a.action === powerModalAction)
    : null;

  return (
    <>
      <ResizableDrawer
        opened={opened}
        onClose={onClose}
        position="right"
        size="xl"
        className="nex-host-drawer"
        title={drawerTitle}
        styles={{
          header: {
            borderBottom: "1px solid var(--nex-border)",
            backgroundColor: "var(--nex-surface)",
          },
          body: {
            backgroundColor: "var(--nex-canvas)",
            paddingTop: 16,
          },
        }}
      >
        {isHostDrawer && !host ? (
          <EmptyOrStaleState
            variant="empty"
            title="Host not found"
            description="This host is no longer present in the loaded inventory."
            actionLabel="Close"
            onAction={onClose}
          />
        ) : isClusterDrawer && !cluster ? (
          <EmptyOrStaleState
            variant="empty"
            title="Cluster not found"
            description="This cluster is no longer present in the loaded inventory."
            actionLabel="Close"
            onAction={onClose}
          />
        ) : isClusterDrawer && cluster ? (
          <Stack gap="md">
            <Card className="nex-card" padding="md" radius="md">
              <Group justify="space-between" align="center" wrap="wrap" gap="sm">
                <Stack gap={2}>
                  <Text size="xs" fw={700}>
                    Cluster authority summary
                  </Text>
                  <Text size="xs" c="dimmed">
                    Master:{" "}
                    <strong>
                      {ctx.data.hosts.find((h) => h.id === cluster.master_host_id)?.hostname ||
                        cluster.master_host_id}
                    </strong>{" "}
                    · {ctx.data.hosts.filter((h) => h.cluster_id === cluster.id).length} enrolled
                    hosts
                  </Text>
                </Stack>
                <Group gap="xs" wrap="wrap">
                  {(() => {
                    const clusterMaster = ctx.data.hosts.find(
                      (h) => h.id === cluster.master_host_id,
                    );
                    const renameBlocker = clusterRenameBlocker(
                      cluster,
                      clusterMaster,
                      ctx.access,
                      ctx.data,
                    );
                    return (
                      <Tooltip
                        label={
                          ctx.unavailable
                            ? "Controller inventory could not be loaded."
                            : renameBlocker || undefined
                        }
                        disabled={!ctx.unavailable && !renameBlocker}
                      >
                        <Button
                          size="xs"
                          variant="default"
                          leftSection={<IconEdit size={14} />}
                          disabled={ctx.unavailable || ctx.busy || Boolean(renameBlocker)}
                          onClick={() => setRenameClusterOpen(true)}
                        >
                          Rename cluster…
                        </Button>
                      </Tooltip>
                    );
                  })()}
                  {allows(ctx.access, "cluster.configure", clusterPlace(ctx.data, cluster.id)) && (
                    <Button
                      size="xs"
                      variant="default"
                      onClick={() => ctx.dialogs.moveCluster(cluster.id)}
                    >
                      Move to site…
                    </Button>
                  )}
                  {allows(ctx.access, "cluster.delete", clusterPlace(ctx.data, cluster.id)) && (
                    <Button
                      size="xs"
                      variant="light"
                      color="red"
                      onClick={() => ctx.dialogs.removeCluster(cluster.id)}
                    >
                      Remove cluster…
                    </Button>
                  )}
                </Group>
              </Group>
            </Card>

            <Tabs
              keepMounted={false}
              value={clusterTab}
              onChange={(val) => {
                const next = val === "ha" ? "ha" : "members";
                setClusterTab(next);
                onOpenDrawer({
                  kind: "cluster",
                  id: cluster.id,
                  clusterID: cluster.id,
                  tab: next,
                });
              }}
              color="nexBlue"
              radius="md"
            >
              <Tabs.List mb="md">
                <Tabs.Tab value="members" leftSection={<IconCluster size={14} />}>
                  Members &amp; authority
                </Tabs.Tab>
                <Tabs.Tab value="ha" leftSection={<IconProtected size={14} />}>
                  HA
                </Tabs.Tab>
              </Tabs.List>

              <Tabs.Panel value="members">
                <ClusterAuthoritySection
                  ctx={ctx}
                  cluster={cluster}
                  report={clusterReport}
                  reportError={clusterReportErr}
                  onRefresh={() => onRefreshClusterMembers(cluster.id)}
                  onNotify={onNotify}
                  onOpenEvacuation={onOpenEvacuation}
                  onOpenMaintenance={onOpenMaintenance}
                />
              </Tabs.Panel>

              <Tabs.Panel value="ha">
                <ClusterHAPanel ctx={ctx} cluster={cluster} onNotify={onNotify} />
              </Tabs.Panel>
            </Tabs>
          </Stack>
        ) : host ? (
          <Stack gap="md" className={activeTab === "console" ? "host-drawer-console-body" : undefined}>
            {/* Stale data and access restrictions */}
            {host.revoked && (
              <InlineAlert
                tone="error"
                role="status"
                icon={<IconRevoked size={16} />}
                title="Host access revoked"
              >
                <Text size="xs">
                  This host is no longer reporting. Re-enroll it to resume management or remove it
                  once ejected from its cluster.
                </Text>
              </InlineAlert>
            )}

            {!host.revoked && host.connection !== "fresh" && (
              <InlineAlert tone="warn" role="status" title="Host is not reporting fresh data">
                <Text size="xs">
                  {host.last_seen ? `Last seen ${relativeTime(host.last_seen)}. ` : "No recent report. "}
                  VMs on this host are shown as Unknown, never assumed stopped. Details below reflect
                  its last reported inventory.
                </Text>
              </InlineAlert>
            )}

            {member?.restricted && (
              <InlineAlert tone="error" title="Cluster recovery required: host restricted">
                <Text size="xs">
                  {member.restricted.reason} While restricted, this host starts no virtual machines
                  and makes no cluster changes until it reconciles with the current cluster master.
                </Text>
              </InlineAlert>
            )}

            <Tabs
              keepMounted={false}
              className={activeTab === "console" ? "host-drawer-console-tabs" : undefined}
              value={activeTab}
              onChange={(val) => {
                const next = val || "summary";
                setActiveTab(next);
                onOpenDrawer({
                  kind: "host",
                  id: host.id,
                  clusterID: host.cluster_id,
                  tab: next,
                });
              }}
              color="nexBlue"
              radius="md"
            >
              <HostDrawerTabsList activeTab={activeTab} resetKey={host.id}>
                <Tabs.Tab value="summary" leftSection={<IconHosts size={14} />} style={{ flexShrink: 0 }}>
                  Summary &amp; Hardware
                </Tabs.Tab>
                <Tabs.Tab value="console" leftSection={<IconConsole size={14} />} style={{ flexShrink: 0 }}>
                  Console
                </Tabs.Tab>
                <Tabs.Tab value="monitor" leftSection={<IconMetrics size={14} />} style={{ flexShrink: 0 }}>
                  Monitor
                </Tabs.Tab>
                <Tabs.Tab value="network" leftSection={<IconNetworks size={14} />} style={{ flexShrink: 0 }}>
                  Networking &amp; Bonds
                </Tabs.Tab>
                <Tabs.Tab value="updates" leftSection={<IconHostUpdate size={14} />} style={{ flexShrink: 0 }}>
                  Updates
                </Tabs.Tab>
                <Tabs.Tab value="cluster" leftSection={<IconCluster size={14} />} style={{ flexShrink: 0 }}>
                  Cluster &amp; Maintenance
                </Tabs.Tab>
              </HostDrawerTabsList>

              <Tabs.Panel value="summary">
                <Stack gap="md">
                  {/* Quick host action bar */}
                  <Card className="nex-card" padding="sm" radius="md">
                    <Group gap="xs" wrap="wrap">
                      <Tooltip
                        label={
                          canConsole
                            ? undefined
                            : allows(ctx.access, "host.console", hostPlace)
                              ? hostConsoleBlocker(host) || "Inventory unavailable."
                              : refusal("open the host console")
                        }
                        disabled={canConsole}
                      >
                        <Button
                          size="xs"
                          variant="light"
                          color="nexBlue"
                          leftSection={<IconConsole size={14} />}
                          disabled={!canConsole}
                          onClick={() => onOpenConsole("host", host.id, host.cluster_id)}
                        >
                          Console
                        </Button>
                      </Tooltip>

                      <Tooltip
                        label={canRefreshInv ? undefined : refusal("refresh host inventory")}
                        disabled={canRefreshInv}
                      >
                        <Button
                          size="xs"
                          variant="default"
                          leftSection={<IconRefresh size={14} />}
                          disabled={ctx.busy || host.revoked || !canRefreshInv}
                          onClick={() => ctx.dialogs.refreshHost(host.id)}
                        >
                          Refresh inventory
                        </Button>
                      </Tooltip>

                      {(() => {
                        const powerBtnWhy = !canHostPower
                          ? refusal("control host power")
                          : powerBlockerText
                            ? powerBlockerText
                            : ctx.busy
                              ? "Another operation is in progress."
                              : "";
                        const reenrollWhy = !canReenroll
                          ? refusal("re-enroll hosts")
                          : ctx.busy
                            ? "Another operation is in progress."
                            : "";
                        const removeHostWhy = sharesCluster
                          ? "Eject this host from its cluster before removing it."
                          : !canRemoveHost
                            ? refusal("remove hosts")
                            : ctx.busy
                              ? "Another operation is in progress."
                              : "";
                        const revokeHostWhy = !canRemoveHost
                          ? refusal("revoke host access")
                          : ctx.busy
                            ? "Another operation is in progress."
                            : "";
                        return (
                          <>
                            <Tooltip label={powerBtnWhy || undefined} disabled={!powerBtnWhy}>
                              <span style={{ display: "inline-flex" }}>
                                <Menu shadow="md" position="bottom-start" width={200}>
                                  <Menu.Target>
                                    <Button
                                      size="xs"
                                      variant="default"
                                      leftSection={<IconPower size={14} />}
                                      disabled={!canHostPower || Boolean(powerBlockerText) || ctx.busy}
                                    >
                                      Power
                                    </Button>
                                  </Menu.Target>
                                  <Menu.Dropdown>
                                    <Menu.Label>Host power</Menu.Label>
                                    {hostPowerActions.map((item) => (
                                      <Menu.Item
                                        key={item.action}
                                        color={item.forced ? "red" : undefined}
                                        leftSection={<IconPower size={14} />}
                                        onClick={() => openPowerModal(item.action)}
                                      >
                                        {item.label}…
                                      </Menu.Item>
                                    ))}
                                  </Menu.Dropdown>
                                </Menu>
                              </span>
                            </Tooltip>

                            {host.revoked && (
                              <Tooltip label={reenrollWhy || undefined} disabled={!reenrollWhy}>
                                <span style={{ display: "inline-flex" }}>
                                  <Button
                                    size="xs"
                                    variant="light"
                                    color="teal"
                                    leftSection={<IconKey size={14} />}
                                    disabled={ctx.busy || !canReenroll}
                                    onClick={() => ctx.dialogs.reenrollHost(host.id)}
                                  >
                                    Re-enroll…
                                  </Button>
                                </span>
                              </Tooltip>
                            )}

                            {host.revoked ? (
                              <Tooltip label={removeHostWhy || undefined} disabled={!removeHostWhy}>
                                <span style={{ display: "inline-flex" }}>
                                  <Button
                                    size="xs"
                                    variant="light"
                                    color="red"
                                    leftSection={<IconDelete size={14} />}
                                    disabled={ctx.busy || sharesCluster || !canRemoveHost}
                                    onClick={() => ctx.dialogs.removeHost(host.id)}
                                  >
                                    Remove host…
                                  </Button>
                                </span>
                              </Tooltip>
                            ) : (
                              <Tooltip label={revokeHostWhy || undefined} disabled={!revokeHostWhy}>
                                <span style={{ display: "inline-flex" }}>
                                  <Button
                                    size="xs"
                                    variant="light"
                                    color="red"
                                    leftSection={<IconRevoked size={14} />}
                                    disabled={ctx.busy || !canRemoveHost}
                                    onClick={() => ctx.dialogs.revokeHost(host.id)}
                                  >
                                    Revoke access…
                                  </Button>
                                </span>
                              </Tooltip>
                            )}
                          </>
                        );
                      })()}
                    </Group>
                    {powerBlockerText && canHostPower && (
                      <Text size="xs" mt={6} c="dimmed">
                        Power actions unavailable: {powerBlockerText}
                      </Text>
                    )}
                  </Card>

                  {/* Hardware & System Facts */}
                  <Card className="nex-card" padding="md" radius="md">
                    <Text size="xs" fw={700} mb="sm" c="dimmed">
                      Hardware &amp; platform
                    </Text>
                    <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
                      <Box>
                        <Text size="xs" c="dimmed">
                          CPU
                        </Text>
                        <Text size="xs" fw={600}>
                          {host.inventory?.cpu_model || "Not reported"}
                          {host.inventory?.cpu_count ? ` (${host.inventory.cpu_count} cores)` : ""}
                        </Text>
                      </Box>
                      <Box>
                        <Text size="xs" c="dimmed">
                          Total memory
                        </Text>
                        <Text size="xs" fw={600}>
                          {host.inventory?.memory_bytes
                            ? formatBytes(host.inventory.memory_bytes)
                            : "Not reported"}
                        </Text>
                      </Box>
                      <Box>
                        <Text size="xs" c="dimmed">
                          Uptime
                        </Text>
                        <Text size="xs" fw={600}>
                          {hostOnline ? formatUptime(hostUptimeSeconds(host), "-") : "Unknown (not reporting)"}
                        </Text>
                      </Box>
                      <Box>
                        <Text size="xs" c="dimmed">
                          Last report
                        </Text>
                        <Text size="xs" fw={600}>
                          {host.last_seen ? relativeTime(host.last_seen) : "Never"}
                        </Text>
                      </Box>
                      <Box>
                        <Text size="xs" c="dimmed">
                          OS version
                        </Text>
                        <Text size="xs" ff="monospace" fw={600}>
                          {host.inventory?.os_version || "Not reported"}
                        </Text>
                      </Box>
                      <Box>
                        <Text size="xs" c="dimmed">
                          Agent version
                        </Text>
                        <Text size="xs" ff="monospace" fw={600}>
                          {releaseVersion(host.inventory?.agent_version || "") || "Not reported"}
                        </Text>
                      </Box>
                      <Box>
                        <Text size="xs" c="dimmed">
                          Management IP
                        </Text>
                        <Text size="xs" ff="monospace" fw={600}>
                          {mgmtIP || "Not reported"}
                        </Text>
                      </Box>
                      <Box>
                        <Text size="xs" c="dimmed">
                          Virtualization
                        </Text>
                        <Text size="xs" fw={600}>
                          {host.inventory?.virtualization?.length
                            ? host.inventory.virtualization.join(", ")
                            : "Not reported"}
                        </Text>
                      </Box>
                    </SimpleGrid>
                  </Card>

                  {/* Health checks table */}
                  <Card className="nex-card" padding="md" radius="md">
                    <Group justify="space-between" mb="xs">
                      <Text size="xs" fw={700} c="dimmed">
                        Health checks
                      </Text>
                      <StatusBadge
                        size="xs"
                        status={hostOnline ? "current" : "stale"}
                        label={hostOnline ? "Current report" : "Last observed"}
                      />
                    </Group>
                    {host.inventory?.checks?.length ? (
                      <Table.ScrollContainer minWidth={420}>
                        <Table className="nex-table" verticalSpacing="xs">
                          <Table.Thead>
                            <Table.Tr>
                              <Table.Th>Check</Table.Th>
                              <Table.Th>Status</Table.Th>
                              <Table.Th>Detail</Table.Th>
                              <Table.Th>Observed</Table.Th>
                            </Table.Tr>
                          </Table.Thead>
                          <Table.Tbody>
                            {host.inventory.checks.map((c) => {
                              const st = hostOnline
                                ? c.freshness === "fresh"
                                  ? c.status
                                  : c.freshness || "unknown"
                                : "unknown";
                              return (
                                <Table.Tr key={c.name}>
                                  <Table.Td>
                                    <Text size="xs" fw={600}>
                                      {checkLabel(c.name)}
                                    </Text>
                                  </Table.Td>
                                  <Table.Td>
                                    <StatusBadge size="xs" status={st} />
                                  </Table.Td>
                                  <Table.Td>
                                    <Text
                                      size="xs"
                                      style={{
                                        color: c.error
                                          ? "var(--nex-delta-negative)"
                                          : "var(--nex-text-muted)",
                                      }}
                                    >
                                      {c.error || "No error reported"}
                                    </Text>
                                  </Table.Td>
                                  <Table.Td>
                                    <Text size="xs" c="dimmed">
                                      {c.observed_at ? relativeTime(c.observed_at) : "-"}
                                    </Text>
                                  </Table.Td>
                                </Table.Tr>
                              );
                            })}
                          </Table.Tbody>
                        </Table>
                      </Table.ScrollContainer>
                    ) : (
                      <Text size="xs" c="dimmed">
                        No health checks reported yet.
                      </Text>
                    )}
                  </Card>

                  {/* Disks & System Disk Mirror */}
                  <Card className="nex-card" padding="md" radius="md">
                    <Group justify="space-between" mb="xs">
                      <Group gap={6}>
                        <IconDisk size={14} />
                        <Text size="xs" fw={700} c="dimmed">
                          Disks &amp; system mirror
                        </Text>
                      </Group>
                      {hardwareLoading && <Loader size={12} color="nexBlue" />}
                    </Group>

                    {host.inventory?.disks?.length ? (
                      <Table.ScrollContainer minWidth={380}>
                        <Table className="nex-table" verticalSpacing="xs">
                          <Table.Thead>
                            <Table.Tr>
                              <Table.Th>Device</Table.Th>
                              <Table.Th>Capacity</Table.Th>
                              <Table.Th>Type / Role</Table.Th>
                            </Table.Tr>
                          </Table.Thead>
                          <Table.Tbody>
                            {host.inventory.disks.map((d) => {
                              const hwDisk = hardware?.disks?.devices?.find((x) => x.name === d.name);
                              const boot = hardware?.system_disk?.booted_disk === `/dev/${d.name}`;
                              const mediaType = hwDisk
                                ? hwDisk.transport === "nvme"
                                  ? "NVMe"
                                  : hwDisk.rotational
                                    ? "HDD"
                                    : "SSD"
                                : "";
                              return (
                                <Table.Tr key={d.name}>
                                  <Table.Td>
                                    <Text size="xs" ff="monospace" fw={600}>
                                      {d.name}
                                    </Text>
                                  </Table.Td>
                                  <Table.Td>
                                    <Text size="xs">{formatBytes(d.size_bytes)}</Text>
                                  </Table.Td>
                                  <Table.Td>
                                    <Group gap={6}>
                                      {mediaType && (
                                        <Badge size="xs" variant="light" color="gray">
                                          {mediaType}
                                        </Badge>
                                      )}
                                      {boot && (
                                        <Badge size="xs" variant="light" color="teal">
                                          Running system
                                        </Badge>
                                      )}
                                      {hwDisk?.model && (
                                        <Text size="xs" c="dimmed">
                                          {hwDisk.model}
                                        </Text>
                                      )}
                                    </Group>
                                  </Table.Td>
                                </Table.Tr>
                              );
                            })}
                          </Table.Tbody>
                        </Table>
                      </Table.ScrollContainer>
                    ) : (
                      <Text size="xs" c="dimmed">
                        No disks reported yet.
                      </Text>
                    )}

                    {hardwareError && (
                      <Text size="xs" mt="xs" c="dimmed">
                        Live hardware details unavailable: {hardwareError}
                      </Text>
                    )}

                    {hardware && hostOnline && (
                      <SystemDiskMirrorSection
                        mdSection={hardware.md_arrays}
                        disks={hardware.disks?.devices ?? []}
                        hostID={host.id}
                        clusterID={host.cluster_id}
                        systemDisk={hardware.system_disk}
                        hostOnline={hostOnline}
                        unavailable={ctx.unavailable}
                        api={ctx.api}
                        access={ctx.access}
                        place={hostPlace}
                        onRefresh={refreshHardware}
                        onNotify={onNotify}
                      />
                    )}
                  </Card>
                </Stack>
              </Tabs.Panel>

              {/* Tab 2: Live Monitor */}
              <Tabs.Panel value="monitor">
                <Stack gap="md">
                  <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                    <div>
                      <Text size="sm" fw={700}>
                        Host resource monitor
                      </Text>
                      <Text size="xs" c="dimmed">
                        {realtime ? "Realtime · Last 2 minutes" : monitorRange === "10m"
                          ? "Live 10-minute host telemetry"
                          : monitorRange === "24h"
                            ? "Last 24 hours"
                            : monitorRange === "30d" ? "Last 30 days" : "Last year"}
                      </Text>
                    </div>
                    <Group gap="xs">
                    <SegmentedControl
                      size="xs"
                      color="nexBlue"
                      value={monitorRange}
                      disabled={realtime}
                      onChange={(val) => setMonitorRange(val as MonitorRange)}
                      data={[
                        { label: "10m", value: "10m" },
                        { label: "24h", value: "24h" },
                        { label: "30d", value: "30d" },
                        { label: "1y", value: "1y" },
                      ]}
                    />
                    <Switch size="xs" label="Show realtime stats (1-second samples)" checked={realtime}
                      disabled={!hostOnline} onChange={event => setRealtime(event.currentTarget.checked)} />
                    <Button size="compact-xs" variant="light" disabled={!hostOnline} onClick={reloadStats}>Refresh</Button>
                    </Group>
                  </Group>

                  {!hostOnline ? (
                    <EmptyOrStaleState
                      variant="stale"
                      title="Live metrics unavailable"
                      description="This host is not currently reporting. Live telemetry resumes automatically once the host reconnects."
                    />
                  ) : statsError ? (
                    <EmptyOrStaleState
                      variant="error"
                      title="Could not read host stats"
                      description={statsError}
                      actionLabel="Retry"
                      onAction={reloadStats}
                    />
                  ) : statsLoading && !statsHistory ? (
                    <EmptyOrStaleState
                      variant="loading"
                      compact
                      title="Reading host telemetry…"
                    />
                  ) : (
                    (() => {
                      const monitorWindowLabel = realtime
                        ? "Last 2 minutes (1s)"
                        : monitorRange === "10m"
                          ? "Last 10 minutes"
                          : monitorRange === "24h"
                            ? "Last 24 hours"
                            : monitorRange === "30d"
                              ? "Last 30 days"
                              : "Last year";
                      return (
                        <>
                          <Card className="nex-card" padding="md" radius="md">
                            <Group justify="space-between" align="center" mb="sm" gap="xs" wrap="wrap">
                              <Text size="xs" fw={700} c="dimmed">
                                CPU &amp; memory utilization (%)
                              </Text>
                              <Text size="xs" c="dimmed">
                                {monitorWindowLabel}
                              </Text>
                            </Group>
                            <MetricAreaChart
                              data={metricPoints.cpuMem}
                              series={[
                                {
                                  name: "cpu",
                                  label: "CPU %",
                                  color: "var(--nex-chart-cpu)",
                                },
                                {
                                  name: "memory",
                                  label: "Memory %",
                                  color: "var(--nex-chart-memory)",
                                },
                              ]}
                              unit="%"
                              height={210}
                              live={realtime || monitorRange === "10m"}
                              emptyMessage="No CPU or memory samples reported for this window."
                            />
                          </Card>

                          <Card className="nex-card" padding="md" radius="md">
                            <Group justify="space-between" align="center" mb="sm" gap="xs" wrap="wrap">
                              <Text size="xs" fw={700} c="dimmed">
                                Disk &amp; network throughput (MB/s)
                              </Text>
                              <Text size="xs" c="dimmed">
                                {monitorWindowLabel}
                              </Text>
                            </Group>
                            <MetricAreaChart
                              data={metricPoints.ioNet}
                              series={[
                                {
                                  name: "diskMBs",
                                  label: "Disk I/O",
                                  color: "var(--nex-chart-cpu)",
                                },
                                {
                                  name: "netMBs",
                                  label: "Network",
                                  color: "var(--nex-workload-storage)",
                                },
                              ]}
                              unit=" MB/s"
                              height={200}
                              live={realtime || monitorRange === "10m"}
                              emptyMessage="No disk or network throughput samples reported for this window."
                            />
                          </Card>
                          {(["load", "temperature"] as const).map(group => {
                            const series = (statsHistory?.series ?? []).filter(item => item.group === group);
                            if (!series.length) return null;
                            return (
                              <Card key={group} className="nex-card" padding="md" radius="md">
                                <Group justify="space-between" align="center" mb="sm" gap="xs" wrap="wrap">
                                  <Text size="xs" fw={700} c="dimmed">
                                    {group === "temperature" ? "Temperature (°C)" : "Load average"}
                                  </Text>
                                  <Text size="xs" c="dimmed">
                                    {monitorWindowLabel}
                                  </Text>
                                </Group>
                                <MetricAreaChart
                                  data={buildChartRows(statsHistory, series, ms => formatAxisTime(ms, realtime ? "10m" : monitorRange))}
                                  series={series.map((item, i) => ({
                                    name: item.key, label: item.label || item.key,
                                    color: [
                                      "var(--nex-chart-cpu)",
                                      "var(--nex-chart-memory)",
                                      "var(--nex-workload-storage)",
                                      "var(--nex-workload-networks)",
                                    ][i % 4],
                                  }))}
                                  unit={group === "temperature" ? " °C" : undefined}
                                  live={realtime || monitorRange === "10m"}
                                />
                              </Card>
                            );
                          })}
                        </>
                      );
                    })()
                  )}
                </Stack>
              </Tabs.Panel>

              <Tabs.Panel value="network">
                <Stack gap="md">
                  {activeTab === "network" && (
                    <ManagementNetworkCard key={JSON.stringify([ctx.session.username, host.cluster_id, host.id])}
                      ctx={ctx} host={host} bonds={bonds}
                      bondsReady={bondReport?.scope === bondScope && !bondsError} onNotify={onNotify} />
                  )}

                  {/* Host NICs table */}
                  <Card className="nex-card" padding="md" radius="md">
                    <Text size="xs" fw={700} mb="xs" c="dimmed">
                      Host network interfaces ({host.inventory?.nics?.length ?? 0})
                    </Text>
                    {host.inventory?.nics?.length ? (
                      <div className="host-nics-scroll">
                        <Table className="nex-table host-nics-table">
                          <Table.Thead>
                            <Table.Tr>
                              <Table.Th>Interface</Table.Th>
                              <Table.Th>State</Table.Th>
                              <Table.Th>Speed</Table.Th>
                              <Table.Th>MAC</Table.Th>
                              <Table.Th>Addresses / Master</Table.Th>
                            </Table.Tr>
                          </Table.Thead>
                          <Table.Tbody>
                            {host.inventory.nics.map((nic) => (
                              <Table.Tr key={nic.name}>
                                <Table.Td>
                                  <Group gap={6} wrap="nowrap">
                                    <Text size="xs" ff="monospace" fw={600}>
                                      {nic.name}
                                    </Text>
                                    {nic.kind && (
                                      <Badge size="xs" variant="light" color="gray" radius="sm">
                                        {nic.kind}
                                      </Badge>
                                    )}
                                  </Group>
                                </Table.Td>
                                <Table.Td>
                                  <StatusBadge size="xs" status={nic.state || "unknown"} />
                                </Table.Td>
                                <Table.Td>
                                  <Text size="xs" c="dimmed">
                                    {nic.speed_mbps
                                      ? nic.speed_mbps >= 1000
                                        ? `${nic.speed_mbps / 1000} GbE`
                                        : `${nic.speed_mbps} Mbps`
                                      : "-"}
                                  </Text>
                                </Table.Td>
                                <Table.Td>
                                  <Text size="xs" ff="monospace" c="dimmed">
                                    {nic.mac || "-"}
                                  </Text>
                                </Table.Td>
                                <Table.Td>
                                  <Stack gap={2}>
                                    {nic.addresses?.length ? (
                                      <Text size="xs" ff="monospace">
                                        {nic.addresses.join(", ")}
                                      </Text>
                                    ) : null}
                                    {(nic.master || nic.parent) && (
                                      <Text size="xs" c="dimmed">
                                        {nic.master ? `Master: ${nic.master}` : ""}
                                        {nic.master && nic.parent ? " · " : ""}
                                        {nic.parent ? `Parent: ${nic.parent}` : ""}
                                      </Text>
                                    )}
                                    {!nic.addresses?.length && !nic.master && !nic.parent && (
                                      <Text size="xs" c="dimmed">
                                        -
                                      </Text>
                                    )}
                                  </Stack>
                                </Table.Td>
                              </Table.Tr>
                            ))}
                          </Table.Tbody>
                        </Table>
                      </div>
                    ) : (
                      <Text size="xs" c="dimmed">
                        No network interfaces reported yet.
                      </Text>
                    )}
                  </Card>

                  {/* Bonds management */}
                  <Card className="nex-card" padding="md" radius="md">
                    <Group justify="space-between" align="center" mb="xs" wrap="wrap" gap="xs">
                      <Text size="xs" fw={700} c="dimmed">
                        Cluster bonds ({bonds.length})
                      </Text>
                      <Tooltip
                        label={
                          !canManageBonds
                            ? refusal("manage bonds")
                            : !allClusterHostsFresh
                              ? "Requires a fresh connection to every cluster host"
                              : undefined
                        }
                        disabled={canManageBonds && allClusterHostsFresh}
                      >
                        <Button
                          size="compact-xs"
                          color="nexBlue"
                          leftSection={<IconPlus size={12} />}
                          disabled={!canManageBonds || !allClusterHostsFresh || bondBusy}
                          onClick={() => openBondEditor("create")}
                        >
                          Create bond
                        </Button>
                      </Tooltip>
                    </Group>

                    {!canManageBonds ? (
                      <Text size="xs" c="dimmed">
                        {refusal("manage bonds")}
                      </Text>
                    ) : bondsError ? (
                      <InlineAlert tone="error">
                        <Text size="xs">{bondsError}</Text>
                      </InlineAlert>
                    ) : bondsLoading && !bonds.length ? (
                      <Text size="xs" role="status">Reading cluster bonds…</Text>
                    ) : bonds.length === 0 ? (
                      <Text size="xs" c="dimmed">
                        No managed bonds configured on this cluster.
                      </Text>
                    ) : (
                      <Table.ScrollContainer minWidth={460}>
                        <Table className="nex-table" verticalSpacing="xs">
                          <Table.Thead>
                            <Table.Tr>
                              <Table.Th>Bond</Table.Th>
                              <Table.Th>Mode</Table.Th>
                              <Table.Th>Status</Table.Th>
                              <Table.Th>Bindings</Table.Th>
                              <Table.Th ta="right">Actions</Table.Th>
                            </Table.Tr>
                          </Table.Thead>
                          <Table.Tbody>
                            {bonds.map((reg) => (
                              <Table.Tr key={reg.bond.id || reg.operation_id}>
                                <Table.Td>
                                  <Text size="xs" fw={600}>
                                    {reg.bond.name}
                                  </Text>
                                </Table.Td>
                                <Table.Td>
                                  <Badge size="xs" variant="light" color="nexBlue" radius="sm">
                                    {reg.bond.mode === "802.3ad" ? "LACP" : "Active-backup"}
                                  </Badge>
                                </Table.Td>
                                <Table.Td>
                                  <StatusBadge
                                    size="xs"
                                    status={reg.tombstone ? "pending" : reg.status}
                                    label={reg.tombstone ? "Removing" : undefined}
                                  />
                                </Table.Td>
                                <Table.Td>
                                  <Text size="xs" c="dimmed">
                                    {reg.bond.bindings
                                      .map((b) => {
                                        const hName =
                                          ctx.data.hosts.find((x) => x.id === b.host_id)?.hostname ||
                                          b.host_id;
                                        return `${hName}: ${b.device || "pending"} (${b.members.map((m) => m.name).join("+")}, MTU ${b.mtu})`;
                                      })
                                      .join(" · ")}
                                  </Text>
                                </Table.Td>
                                <Table.Td ta="right">
                                  {(() => {
                                    const editBondWhy = reg.tombstone
                                      ? "Bond removal is in progress."
                                      : !reg.bond.id
                                        ? "Bond registration is still pending."
                                        : !allClusterHostsFresh
                                          ? "Requires a fresh connection to every cluster host."
                                          : bondBusy
                                            ? "A bond operation is in progress."
                                            : "";
                                    const deleteBondWhy = !canDeleteBonds
                                      ? refusal("remove bonds")
                                      : editBondWhy;
                                    return (
                                      <Group gap={4} justify="flex-end" wrap="nowrap">
                                        <Tooltip label={editBondWhy || undefined} disabled={!editBondWhy}>
                                          <span style={{ display: "inline-flex" }}>
                                            <Button
                                              size="compact-xs"
                                              variant="default"
                                              disabled={
                                                !allClusterHostsFresh ||
                                                bondBusy ||
                                                !reg.bond.id ||
                                                Boolean(reg.tombstone)
                                              }
                                              onClick={() => openBondEditor(reg)}
                                            >
                                              Edit
                                            </Button>
                                          </span>
                                        </Tooltip>
                                        <Tooltip label={deleteBondWhy || undefined} disabled={!deleteBondWhy}>
                                          <span style={{ display: "inline-flex" }}>
                                            <Button
                                              size="compact-xs"
                                              variant="light"
                                              color="red"
                                              disabled={
                                                !canDeleteBonds ||
                                                !allClusterHostsFresh ||
                                                bondBusy ||
                                                !reg.bond.id ||
                                                Boolean(reg.tombstone)
                                              }
                                              onClick={() => {
                                                setBondActionError("");
                                                setBondDeleteTarget(reg);
                                              }}
                                            >
                                              Remove
                                            </Button>
                                          </span>
                                        </Tooltip>
                                      </Group>
                                    );
                                  })()}
                                </Table.Td>
                              </Table.Tr>
                            ))}
                          </Table.Tbody>
                        </Table>
                      </Table.ScrollContainer>
                    )}
                  </Card>
                </Stack>
              </Tabs.Panel>

              {/* Host A/B image updates */}
              <Tabs.Panel value="updates">
                <Stack gap="md">
                  {imageError && (
                    <InlineAlert tone="error">
                      <Text size="xs">{imageError}</Text>
                    </InlineAlert>
                  )}

                  {effectiveImage?.failure && (
                    <InlineAlert tone="error" role="status">
                      <Text size="xs">
                        {effectiveImage.failure.code === "boot_failed"
                          ? "The new release failed its health check and the host returned to the previous release. "
                          : ""}
                        {effectiveImage.failure.code}: {effectiveImage.failure.message}
                      </Text>
                    </InlineAlert>
                  )}

                  {effectiveImage?.operation?.error && (
                    <InlineAlert tone="warn" role="status">
                      <Text size="xs">
                        {effectiveImage.operation.error.code}:{" "}
                        {effectiveImage.operation.error.message}
                      </Text>
                    </InlineAlert>
                  )}

                  {imageTask && (
                    <InlineAlert
                      tone={
                        imageTask.status === "failed"
                          ? "error"
                          : imageTask.status === "succeeded"
                            ? "ok"
                            : "info"
                      }
                      role="status"
                    >
                      <Text size="xs">
                        Task {imageTask.id}: <strong>{statusLabel(imageTask.status)}</strong>
                        {imageTask.error ? `: ${imageTask.error}` : ""}
                      </Text>
                    </InlineAlert>
                  )}

                  {/* Action toolbar */}
                  <Card className="nex-card" padding="md" radius="md">
                    <Group justify="space-between" align="center" mb="sm" wrap="wrap" gap="xs">
                      <Group gap="xs">
                        <Text size="sm" fw={700}>
                          A/B host image controls
                        </Text>
                        {effectiveImage && (
                          <StatusBadge
                            size="xs"
                            status={
                              !hostOnline
                                ? "stale"
                                : imageOpRunning
                                  ? "updating"
                                  : effectiveImage.failure
                                    ? "failed"
                                    : effectiveImage.phase === "armed"
                                      ? "warning"
                                      : effectiveImage.phase === "staged"
                                        ? "staged"
                                        : "healthy"
                            }
                            label={
                              hostOnline
                                ? IMAGE_PHASE_LABELS[effectiveImage.phase] || effectiveImage.phase
                                : "Last reported"
                            }
                          />
                        )}
                      </Group>
                      <Button
                        size="compact-xs"
                        variant="default"
                        leftSection={<IconRefresh size={14} />}
                        onClick={() => void ctx.reload()}
                      >
                        Refresh
                      </Button>
                    </Group>

                    <Group gap="xs" wrap="wrap">
                      <Tooltip
                        label={
                          !canUpdatesApply
                            ? refusal("update hosts")
                            : imgActions.check.why || undefined
                        }
                        disabled={canUpdatesApply && imgActions.check.enabled}
                      >
                        <Button
                          size="xs"
                          variant="default"
                          leftSection={<IconRefresh size={14} />}
                          loading={imageBusy}
                          disabled={!canUpdatesApply || !imgActions.check.enabled || ctx.busy}
                          onClick={() => void runImageAction("check")}
                        >
                          Check for updates
                        </Button>
                      </Tooltip>

                      <Tooltip
                        label={
                          !canUpdatesApply
                            ? refusal("update hosts")
                            : imgActions.apply.why || undefined
                        }
                        disabled={canUpdatesApply && imgActions.apply.enabled}
                      >
                        <Button
                          size="xs"
                          color="nexBlue"
                          leftSection={<IconHostUpdate size={14} />}
                          loading={imageBusy}
                          disabled={!canUpdatesApply || !imgActions.apply.enabled || ctx.busy}
                          onClick={() => void runImageAction("apply")}
                        >
                          Download &amp; stage
                        </Button>
                      </Tooltip>

                      <Tooltip
                        label={
                          !canUpdatesApply
                            ? refusal("update hosts")
                            : imgActions.activate.why || undefined
                        }
                        disabled={canUpdatesApply && imgActions.activate.enabled}
                      >
                        <Button
                          size="xs"
                          color="teal"
                          leftSection={<IconPower size={14} />}
                          disabled={!canUpdatesApply || !imgActions.activate.enabled || ctx.busy}
                          onClick={() => {
                            setShutdownVMs(false);
                            setActivateOpen(true);
                          }}
                        >
                          Reboot into update…
                        </Button>
                      </Tooltip>

                      <Tooltip
                        label={
                          !canUpdatesApply
                            ? refusal("update hosts")
                            : imgActions.rollback.why || undefined
                        }
                        disabled={canUpdatesApply && imgActions.rollback.enabled}
                      >
                        <Button
                          size="xs"
                          variant="light"
                          color="red"
                          leftSection={<IconReturn size={14} />}
                          disabled={!canUpdatesApply || !imgActions.rollback.enabled || ctx.busy}
                          onClick={() => {
                            setShutdownVMs(false);
                            setRollbackOpen(true);
                          }}
                        >
                          Roll back…
                        </Button>
                      </Tooltip>

                      {imgActions.cancel.enabled && (
                        <Button
                          size="xs"
                          variant="subtle"
                          color="orange"
                          disabled={!canUpdatesApply || imageBusy || ctx.busy}
                          onClick={() => void runImageAction("cancel")}
                        >
                          Cancel
                        </Button>
                      )}
                    </Group>
                  </Card>

                  {/* Slot & Release table */}
                  <Card className="nex-card" padding="md" radius="md">
                    <Text size="xs" fw={700} mb="sm" c="dimmed">
                      Slot &amp; release details
                    </Text>
                    {!effectiveImage ? (
                      <Text size="xs" c="dimmed">
                        This host has not reported its image update state yet.
                      </Text>
                    ) : (
                      <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
                        <Box>
                          <Text size="xs" c="dimmed">
                            Running release
                          </Text>
                          <Group gap={5}>
                            <Text size="xs" ff="monospace" fw={600}>
                              {formatRelease(effectiveImage.booted, false)}
                            </Text>
                            {effectiveImage.booted?.slot && (
                              <Badge size="xs" variant="light" color={hostOnline ? "nexBlue" : "gray"} tt="none">
                                Slot {effectiveImage.booted.slot}
                              </Badge>
                            )}
                          </Group>
                        </Box>
                        <Box>
                          <Text size="xs" c="dimmed">
                            Staged release
                          </Text>
                          <Group gap={5}>
                            <Text size="xs" ff="monospace" fw={600}>
                              {formatRelease(effectiveImage.staged, false)}
                            </Text>
                            {effectiveImage.staged?.slot && (
                              <Badge size="xs" variant="light" color={hostOnline ? "orange" : "gray"} tt="none">
                                Slot {effectiveImage.staged.slot}
                              </Badge>
                            )}
                          </Group>
                        </Box>
                        <Box>
                          <Text size="xs" c="dimmed">
                            Available release
                          </Text>
                          <Text size="xs" ff="monospace" fw={600}>
                            {effectiveImage.available
                              ? formatRelease(effectiveImage.available)
                              : "No newer release"}
                          </Text>
                        </Box>
                        <Box>
                          <Text size="xs" c="dimmed">
                            Previous release
                          </Text>
                          <Text size="xs" ff="monospace" fw={600}>
                            {formatRelease(effectiveImage.previous)}
                          </Text>
                        </Box>
                        <Box>
                          <Text size="xs" c="dimmed">
                            Rollback floor
                          </Text>
                          <Text size="xs" fw={600}>
                            Sequence {effectiveImage.rollback_floor}
                          </Text>
                        </Box>
                        <Box>
                          <Text size="xs" c="dimmed">
                            Secure Boot
                          </Text>
                          {effectiveImage.secure_boot === undefined ? (
                            <Text size="xs" c="dimmed">Not reported</Text>
                          ) : (
                            <StatusBadge
                              size="xs"
                              status={hostOnline && effectiveImage.secure_boot ? "enabled" : "neutral"}
                              label={effectiveImage.secure_boot ? "Enforcing" : "Off"}
                            />
                          )}
                        </Box>
                      </SimpleGrid>
                    )}
                  </Card>

                  {/* Per-host update channel (Core-owned state in /etc/nex/updates.conf) */}
                  <Card className="nex-card" padding="md" radius="md">
                    <Stack gap="sm">
                      <Group justify="space-between" align="center" wrap="wrap">
                        <Group gap="xs">
                          <Text size="sm" fw={700}>
                            Host update channel
                          </Text>
                        </Group>
                        {effectiveImage?.channel && (
                          <Badge
                            size="xs"
                            variant="light"
                            color={!hostOnline ? "gray" : effectiveImage.channel === "dev" ? "violet" : "nexBlue"}
                            c={hostOnline && effectiveImage.channel === "dev" ? "light-dark(var(--mantine-color-violet-7), var(--mantine-color-violet-1))" : undefined}
                            tt="none"
                          >
                            {hostOnline ? "Reported" : "Last reported"}: {channelLabel(effectiveImage.channel)}
                          </Badge>
                        )}
                      </Group>
                      <Text size="xs" c="dimmed">
                        Stored directly on this host as <Code>channel=</Code> in{" "}
                        <Code>/etc/nex/updates.conf</Code>, never in Controller data.
                      </Text>

                      {effectiveImage?.channel ? (
                        <Group gap="sm" align="center" wrap="wrap">
                          <SegmentedControl
                            size="xs"
                            color="nexBlue"
                            value={selectedChannel}
                            onChange={setChannelDraft}
                            disabled={
                              !canUpdatesSource ||
                              !hostOnline ||
                              imageBusy ||
                              followingImage
                            }
                            data={channelChoices(effectiveImage.channel).map((c) => ({ label: c.label, value: c.id }))}
                          />
                          <Button
                            size="xs"
                            variant="light"
                            color="nexBlue"
                            loading={imageBusy}
                            disabled={
                              !canUpdatesSource ||
                              !hostOnline ||
                              followingImage ||
                              selectedChannel === effectiveImage.channel
                            }
                            onClick={() => void handleSaveChannel()}
                          >
                            Apply channel
                          </Button>
                        </Group>
                      ) : <Text size="sm">Host has not reported its update channel.</Text>}
                      {!canUpdatesSource && (
                        <Text size="xs" c="dimmed">
                          {refusal("change update sources")}
                        </Text>
                      )}
                    </Stack>
                  </Card>
                </Stack>
              </Tabs.Panel>

              <Tabs.Panel value="cluster">
                {cluster ? (
                  <ClusterAuthoritySection
                    ctx={ctx}
                    cluster={cluster}
                    report={clusterReport}
                    reportError={clusterReportErr}
                    focusHost={host}
                    onRefresh={() => onRefreshClusterMembers(cluster.id)}
                    onNotify={onNotify}
                    onOpenEvacuation={onOpenEvacuation}
                    onOpenMaintenance={onOpenMaintenance}
                  />
                ) : (
                  <EmptyOrStaleState
                    variant="empty"
                    compact
                    title="Cluster unavailable"
                    description="This host's cluster is not loaded."
                  />
                )}
              </Tabs.Panel>

              <Tabs.Panel value="console" className="host-drawer-console-panel">
                {!hasConsolePermission ? (
                  <InlineAlert
                    tone="error"
                    title="Permission required"
                    icon={<IconNoPermission size={16} aria-hidden="true" />}
                  >
                    <Text size="xs">{refusal("open a host console")}</Text>
                  </InlineAlert>
                ) : (
                  <Suspense
                    fallback={
                      <EmptyOrStaleState
                        variant="loading"
                        compact
                        title="Loading host console…"
                        description="Initializing embedded console session."
                      />
                    }
                  >
                    <LazyHostConsole
                      key={host.id}
                      host={host}
                      popout={buildConsoleHash("host", host.id, host.cluster_id)}
                      open={ctx.openHostConsole}
                      disabled={ctx.unavailable ? "Inventory is unavailable." : hostConsoleBlocker(host)}
                    />
                  </Suspense>
                )}
              </Tabs.Panel>
            </Tabs>
          </Stack>
        ) : null}
      </ResizableDrawer>

      {/* Bond create/edit modal */}
      {host && bondModalMode && (
        <Modal
          opened
          onClose={bondBusy ? () => {} : () => setBondModalMode(null)}
          title={
            bondModalMode === "create"
              ? "Create cluster bond"
              : `Edit bond · ${bondModalMode.bond.name}`
          }
          size="lg"
          centered
          radius="md"
          closeOnClickOutside={!bondBusy}
          closeOnEscape={!bondBusy}
        >
          <form onSubmit={handleBondSubmit}>
            <Stack gap="md">
              <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
                <TextInput
                  label="Bond name"
                  required
                  maxLength={128}
                  value={bondName}
                  onChange={(e) => setBondName(e.currentTarget.value)}
                  disabled={bondBusy}
                />
                <Select
                  label="Bond mode"
                  value={bondMode}
                  onChange={(v) => setBondMode(v || "active-backup")}
                  disabled={bondBusy}
                  data={[
                    { value: "active-backup", label: "Active-backup" },
                    { value: "802.3ad", label: "LACP (802.3ad)" },
                  ]}
                />
              </SimpleGrid>

              {bondMode === "802.3ad" && (
                <InlineAlert tone="warn">
                  <Text size="xs">
                    Configure matching LACP ports on your network switch before applying.
                  </Text>
                </InlineAlert>
              )}

              <Stack gap="xs">
                <Text size="xs" fw={600}>
                  Host interface bindings (select at least 2 physical NICs per included host)
                </Text>
                {clusterManagedHosts.map((h) => {
                  const binding = bondBindings.find((b) => b.host_id === h.id);
                  const choices = h.inventory?.managed?.bond_member_choices || [];
                  const updateBinding = (next: BondBinding) =>
                    setBondBindings((prev) =>
                      prev.map((b) => (b.host_id === h.id ? next : b)),
                    );
                  return (
                    <Card key={h.id} className="nex-card" padding="sm" radius="md">
                      <Stack gap="xs">
                        <Checkbox
                          size="xs"
                          fw={600}
                          checked={Boolean(binding)}
                          disabled={bondBusy || h.connection !== "fresh"}
                          label={h.hostname}
                          onChange={(e) => {
                            const checked = e.currentTarget.checked;
                            setBondBindings((prev) =>
                              checked
                                ? [...prev, { host_id: h.id, mtu: 1500, members: [] }]
                                : prev.filter((b) => b.host_id !== h.id),
                            );
                          }}
                        />
                        {binding && (
                          <Stack gap="xs" pl={24}>
                            {choices.length === 0 ? (
                              <Text size="xs" c="dimmed">
                                Waiting for Nex Core physical interface eligibility checks.
                              </Text>
                            ) : (
                              choices.map((choice) => {
                                const picked = binding.members.some(
                                  (m) =>
                                    m.name === choice.name &&
                                    m.permanent_mac === choice.permanent_mac,
                                );
                                const existing =
                                  bondModalMode !== "create" &&
                                  bondModalMode.bond.bindings.some(
                                    (b) =>
                                      b.host_id === h.id &&
                                      b.members.some(
                                        (m) =>
                                          m.name === choice.name &&
                                          m.permanent_mac === choice.permanent_mac,
                                      ),
                                  );
                                return (
                                  <Checkbox
                                    key={choice.name}
                                    size="xs"
                                    checked={picked}
                                    disabled={
                                      bondBusy ||
                                      !choice.permanent_mac ||
                                      (!choice.eligible && !existing)
                                    }
                                    label={`${choice.name} (${choice.permanent_mac || "no permanent MAC"})${choice.requires_stage ? " · staged management confirm required" : !choice.eligible && !existing ? ` · ${choice.reason || "Unavailable"}` : ""}`}
                                    onChange={(e) => {
                                      const checked = e.currentTarget.checked;
                                      updateBinding({
                                        ...binding,
                                        members: checked
                                          ? [
                                              ...binding.members,
                                              {
                                                name: choice.name,
                                                permanent_mac: choice.permanent_mac!,
                                              },
                                            ]
                                          : binding.members.filter(
                                              (m) => m.name !== choice.name,
                                            ),
                                      });
                                    }}
                                  />
                                );
                              })
                            )}
                            <NumberInput
                              size="xs"
                              label="Link MTU"
                              min={576}
                              max={65535}
                              value={binding.mtu}
                              disabled={bondBusy}
                              onChange={(val) =>
                                updateBinding({
                                  ...binding,
                                  mtu: typeof val === "number" ? val : 1500,
                                })
                              }
                              maw={160}
                            />
                          </Stack>
                        )}
                      </Stack>
                    </Card>
                  );
                })}
              </Stack>

              {bondActionError && (
                <InlineAlert tone="error">
                  <Text size="xs">{bondActionError}</Text>
                </InlineAlert>
              )}

              <Group justify="flex-end" gap="sm">
                <Button
                  type="button"
                  variant="default"
                  disabled={bondBusy}
                  onClick={() => setBondModalMode(null)}
                >
                  Cancel
                </Button>
                <Button type="submit" color="nexBlue" loading={bondBusy}>
                  {bondModalMode === "create" ? "Create bond" : "Apply bond changes"}
                </Button>
              </Group>
            </Stack>
          </form>
        </Modal>
      )}

      {/* Bond delete exact-target ConfirmModal */}
      {host && bondDeleteTarget && (
        <ConfirmModal
          opened
          onClose={() => {
            if (!bondBusy) setBondDeleteTarget(null);
          }}
          onConfirm={() =>
            sendBondMutation(`bonds/${encodeURIComponent(bondDeleteTarget.bond.id)}`, "DELETE", {
              cluster_id: host.cluster_id,
              expected_generation: bondDeleteTarget.bond.generation,
            })
          }
          title={`Remove bond ${bondDeleteTarget.bond.name}?`}
          description={
            <Text size="xs">
              Nex Core checks network, storage, and management dependencies before removing this
              bond.
            </Text>
          }
          targetName={bondDeleteTarget.bond.name}
          targetNoun="bond"
          confirmLabel="Remove bond"
          confirmColor="red"
          busy={bondBusy}
          error={bondActionError || undefined}
        />
      )}

      {/* Activate staged host image modal */}
      {host && activateOpen && (
        <Modal
          opened
          onClose={imageBusy ? () => {} : () => setActivateOpen(false)}
          title={`Reboot ${host.hostname} into staged update?`}
          centered
          radius="md"
          closeOnClickOutside={!imageBusy}
          closeOnEscape={!imageBusy}
        >
          <Stack gap="md">
            <Text size="xs" c="dimmed">
              The host restarts into{" "}
              <strong style={{ color: "var(--nex-text)" }}>
                {formatRelease(effectiveImage?.staged)}
              </strong>
              . It gets three boot tries; if the new release does not pass its health check, Nex
              Core automatically returns to the previous slot.
            </Text>
            <Checkbox
              size="xs"
              checked={shutdownVMs}
              onChange={(e) => setShutdownVMs(e.currentTarget.checked)}
              label="Shut down running guests gracefully first (otherwise the host refuses to reboot while any guest runs)"
              disabled={imageBusy}
            />
            {imageError && (
              <InlineAlert tone="error">
                <Text size="xs">{imageError}</Text>
              </InlineAlert>
            )}
            <Group justify="flex-end" gap="sm">
              <Button variant="default" disabled={imageBusy} onClick={() => setActivateOpen(false)}>
                Cancel
              </Button>
              <Button
                color="teal"
                loading={imageBusy}
                disabled={!imgActions.activate.enabled}
                onClick={() => void runImageAction("activate")}
              >
                Reboot into update
              </Button>
            </Group>
          </Stack>
        </Modal>
      )}

      {/* Roll back host image exact-target ConfirmModal */}
      {host && rollbackOpen && (
        <ConfirmModal
          opened
          onClose={() => {
            if (!imageBusy) setRollbackOpen(false);
          }}
          onConfirm={() => runImageAction("rollback")}
          title={`Roll back ${host.hostname} to previous release?`}
          description={
            <Text size="xs">
              Reboots <strong>{host.hostname}</strong> immediately into{" "}
              <strong>{formatRelease(effectiveImage?.previous)}</strong>.
            </Text>
          }
          targetName={host.hostname || host.id}
          targetNoun="host"
          confirmLabel="Roll back and reboot"
          confirmColor="red"
          busy={imageBusy}
          disabled={!imgActions.rollback.enabled}
          error={imageError || undefined}
        >
          <Checkbox
            size="xs"
            checked={shutdownVMs}
            onChange={(e) => setShutdownVMs(e.currentTarget.checked)}
            label="Shut down running guests gracefully first"
            disabled={imageBusy}
          />
        </ConfirmModal>
      )}

      {/* Host Power modals (exact-target ConfirmModal for forced actions, downtime checkbox modal for graceful) */}
      {host && powerItem && powerItem.forced && (
        <ConfirmModal
          opened
          onClose={() => {
            if (!powerBusy) setPowerModalAction(null);
          }}
          onConfirm={submitPowerAction}
          title={`${powerItem.label} ${host.hostname || host.id}?`}
          description={
            <Text size="xs">
              Nex Core skips workload drain. Running virtual machines and applications will be
              interrupted immediately and unsaved data may be lost.
            </Text>
          }
          targetName={host.hostname || host.id}
          targetNoun="host"
          confirmLabel={powerItem.label}
          confirmColor="red"
          busy={powerBusy}
          disabled={Boolean(powerBlockerText)}
          error={powerError || powerBlockerText || undefined}
        />
      )}

      {host && powerItem && !powerItem.forced && (
        <Modal
          opened
          onClose={powerBusy ? () => {} : () => setPowerModalAction(null)}
          title={`${powerItem.label} ${host.hostname || host.id}?`}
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
              label={`Allow workload downtime on ${host.hostname || host.id} and interruption to application scheduling.`}
            />
            {(powerError || powerBlockerText) && (
              <InlineAlert tone="error">
                <Text size="xs">{powerError || powerBlockerText}</Text>
              </InlineAlert>
            )}
            <Group justify="flex-end" gap="sm">
              <Button
                variant="default"
                disabled={powerBusy}
                onClick={() => setPowerModalAction(null)}
              >
                Cancel
              </Button>
              <Button
                color="nexBlue"
                loading={powerBusy}
                disabled={!powerDowntimeAck || Boolean(powerBlockerText)}
                onClick={() => void submitPowerAction()}
              >
                {powerItem.label}
              </Button>
            </Group>
          </Stack>
        </Modal>
      )}
      {/* Cluster Rename Modal (mounted from Cluster drawer header) */}
      {cluster && (
        <ClusterRenameModal
          opened={renameClusterOpen}
          cluster={cluster}
          master={ctx.data.hosts.find((h) => h.id === cluster.master_host_id)}
          api={ctx.api}
          access={ctx.access}
          data={ctx.data}
          unavailable={ctx.unavailable}
          onReload={ctx.reload}
          onNotify={onNotify}
          onClose={() => setRenameClusterOpen(false)}
        />
      )}
    </>
  );
}
