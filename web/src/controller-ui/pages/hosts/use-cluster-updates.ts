// SPDX-License-Identifier: AGPL-3.0-only
// Nex Core update state and requests for one cluster: each host's own update and the rolling update
// of every host. The Hosts & cluster page, its row menus and the Updates drawer share it.
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ControllerPageProps } from "../..";
import { allows, clusterPlace, refusal } from "../../../access";
import { channelLabel } from "../../../channel";
import type {
  ImageAction,
  Rollout,
  RolloutControl,
  RolloutHost,
  RolloutView,
  RunningVMsPolicy,
} from "../../../cluster-types";
import { unfinished } from "../../../dock";
import { heldRequestID } from "../../../labels";
import type { Cluster, Host, Place } from "../../../types";
import { naturalCompare } from "../workloads/workloads-model";
import {
  activeImageOperationLabel,
  computeImageActions,
  formatRelease,
  hostImageFromInventory,
  resolveTargetRelease,
  summarizeClusterUpdates,
} from "./host-updates";

export type RolloutTask = { id: string; status: string; error?: string };

function parseRefusal(error?: string): { code: string; message: string } | undefined {
  if (!error) return undefined;
  const m = /^([a-z][a-z0-9_]*): (.*)$/s.exec(error);
  return m ? { code: m[1], message: m[2] } : { code: "", message: error };
}

export function rolloutTaskOpen(task: RolloutTask): boolean {
  return (
    unfinished.has(task.status) ||
    (task.status === "needs_attention" && parseRefusal(task.error)?.code === "replica_pending")
  );
}

export type ClusterUpdates = ReturnType<typeof useClusterUpdates>;

export function useClusterUpdates({ ctx, activeCluster, activePlace, scopedHosts, refreshTick, onNotify }: {
  ctx: ControllerPageProps["ctx"];
  activeCluster: Cluster | undefined;
  activePlace: Place | undefined;
  scopedHosts: Host[];
  refreshTick: number;
  onNotify: ControllerPageProps["onNotify"];
}) {
  const { data } = ctx;
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  // The summary includes the same image report as GET hosts/:id/updates.
  const reloadRef = useRef(ctx.reload);
  reloadRef.current = ctx.reload;
  const imageReadPending = useRef(false);
  const [imageWatchUntil, setImageWatchUntil] = useState(0);
  const anyHostImageOpActive = scopedHosts.some(h =>
    !h.revoked && h.connection === "fresh" && activeImageOperationLabel(hostImageFromInventory(h)),
  );
  useEffect(() => {
    if (ctx.unavailable || (!anyHostImageOpActive && imageWatchUntil <= Date.now())) return;
    const timer = window.setInterval(() => {
      // Each reload drops the reads before it, so a slow one has to finish first.
      if (document.visibilityState !== "visible" || imageReadPending.current) return;
      imageReadPending.current = true;
      void reloadRef.current().finally(() => { imageReadPending.current = false; });
      if (!anyHostImageOpActive && Date.now() >= imageWatchUntil) setImageWatchUntil(0);
    }, 3000);
    return () => window.clearInterval(timer);
  }, [ctx.unavailable, anyHostImageOpActive, imageWatchUntil]);

  // Rolling A/B updates
  const canRollout = activeCluster ? allows(ctx.access, "updates.apply", activePlace) : false;
  const canUpdateSource = activeCluster ? allows(ctx.access, "updates.source", activePlace) : false;
  const clusterHostsControllerVM = Boolean(
    activeCluster && data.vms.some((v) => v.protected && v.cluster_id === activeCluster.id),
  );
  const swapWhy =
    clusterHostsControllerVM && !allows(ctx.access, "controller.update", {})
      ? refusal("update the Controller")
      : "";

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [rolloutView, setRolloutView] = useState<RolloutView | undefined>();
  const [rolloutReadError, setRolloutReadError] = useState("");
  const [rolloutTask, setRolloutTask] = useState<RolloutTask | undefined>();
  const [rolloutTaskKind, setRolloutTaskKind] = useState<"check" | "start" | "control" | "">("");
  const [rolloutError, setRolloutError] = useState("");
  const [rolloutBusy, setRolloutBusy] = useState(false);
  const [rolloutTargetInput, setRolloutTargetInput] = useState("");
  const [rolloutPolicy, setRolloutPolicy] = useState<RunningVMsPolicy | undefined>();
  const [rolloutConfirm, setRolloutConfirm] = useState<
    { action: RolloutControl | "start"; host?: RolloutHost } | undefined
  >();
  const [hostUpdateBusy, setHostUpdateBusy] = useState<Record<string, string>>({});
  const [checkingAllHosts, setCheckingAllHosts] = useState(false);
  const [hostUpdateModal, setHostUpdateModal] = useState<{
    host: Host;
    action: "activate" | "rollback";
  } | null>(null);
  const [channelChange, setChannelChange] = useState<{
    hostID: string;
    clusterID: string;
    name: string;
    currentChannel: string;
    baseURL?: string;
    channel: string;
  } | null>(null);
  const [hostShutdownVMs, setHostShutdownVMs] = useState(false);
  const [hostUpdateModalError, setHostUpdateModalError] = useState("");
  const heldRollout = useRef<Record<string, { id: string; signature: string }>>({});
  const heldChannel = useRef({ id: "", signature: "" });
  const heldHostImage = useRef<Record<string, { id: string; signature: string }>>({});

  // Everything shown belongs to one cluster. A request still held keeps its ID, so trying it again is safe.
  const activeID = activeCluster?.id;
  const [shownID, setShownID] = useState(activeID);
  if (activeID !== shownID) {
    setShownID(activeID);
    setDrawerOpen(false);
    setRolloutView(undefined);
    setRolloutReadError("");
    setRolloutTask(undefined);
    setRolloutTaskKind("");
    setRolloutError("");
    setRolloutBusy(false);
    setRolloutTargetInput("");
    setRolloutPolicy(undefined);
    setRolloutConfirm(undefined);
    setHostUpdateModal(null);
    setHostUpdateModalError("");
    setChannelChange(null);
  }
  const activeIDRef = useRef(activeID);
  activeIDRef.current = activeID;

  const refreshRollout = useCallback(async () => {
    if (!activeCluster || !canRollout) return;
    try {
      const next = await apiRef.current<RolloutView>(
        `clusters/${encodeURIComponent(activeCluster.id)}/updates`,
      );
      if (next.cluster_id !== activeIDRef.current) return;
      setRolloutView((current) => {
        const a = current?.rollout;
        const b = next.rollout;
        if (current && a && b && a.id === b.id && Date.parse(b.updated_at) < Date.parse(a.updated_at)) {
          return current;
        }
        return next;
      });
      setRolloutReadError("");
    } catch (err) {
      if (activeCluster.id !== activeIDRef.current) return;
      setRolloutReadError(
        `The cluster master's update record could not be read: ${err instanceof Error ? err.message : String(err)}.`,
      );
    }
  }, [activeCluster?.id, canRollout]);

  const rolloutChange = data.operations
    .filter(op => op.kind === "cluster-update")
    .map(op => op.id + ":" + op.status).join(",");
  const rollout: Rollout | undefined = rolloutView?.rollout;
  const rolloutOpen = Boolean(rolloutTask && rolloutTaskOpen(rolloutTask));
  const rolloutFollowing = rollout?.state === "running" || rolloutOpen;

  useEffect(() => {
    if (!activeCluster || !canRollout || ctx.unavailable) {
      setRolloutView(undefined);
      setRolloutReadError("");
      return;
    }
    void refreshRollout();
  }, [activeCluster?.id, canRollout, ctx.unavailable, refreshTick, rolloutChange, refreshRollout]);

  useEffect(() => {
    if (!activeCluster || !canRollout || ctx.unavailable) return;
    const timer = window.setInterval(
      () => {
        if (document.visibilityState !== "visible") return;
        void refreshRollout();
        if (rolloutFollowing && rolloutTask && rolloutTaskOpen(rolloutTask)) {
          void apiRef.current<RolloutTask[]>("operations")
            .then((list) => {
              const found = list.find((op) => op.id === rolloutTask.id);
              if (found) setRolloutTask((task) => (task?.id === found.id ? found : task));
            })
            .catch(() => {});
        }
      },
      rolloutFollowing ? 3000 : 15000,
    );
    return () => window.clearInterval(timer);
  }, [
    activeCluster?.id,
    canRollout,
    ctx.unavailable,
    rolloutFollowing,
    rolloutTask?.id,
    rolloutTask?.status,
    refreshRollout,
  ]);

  const activeClusterHosts = useMemo(
    () =>
      data.hosts
        .filter((h) => h.cluster_id === activeCluster?.id && !h.revoked)
        .sort(
          (a, b) =>
            Number(b.id === activeCluster?.master_host_id) - Number(a.id === activeCluster?.master_host_id) ||
            naturalCompare(a.hostname || a.id, b.hostname || b.id),
        ),
    [data.hosts, activeCluster],
  );

  const clusterUpdateSummary = useMemo(
    () =>
      summarizeClusterUpdates(
        activeClusterHosts.map((h) => {
          const online =
            !ctx.unavailable &&
            !h.revoked &&
            h.connection === "fresh";
          return {
            name: h.hostname || h.id,
            online,
            image: hostImageFromInventory(h),
          };
        }),
      ),
    [activeClusterHosts, ctx.unavailable],
  );

  const targetRelease = useMemo(
    () => resolveTargetRelease(rolloutTargetInput, clusterUpdateSummary),
    [rolloutTargetInput, clusterUpdateSummary],
  );

  const effectivePolicy: RunningVMsPolicy =
    rolloutPolicy ?? (activeClusterHosts.length >= 2 ? "evacuate" : "refuse");
  const wantedSequence = targetRelease.sequence;
  const wantedReleaseDisplay = targetRelease.label
    ? `${targetRelease.label} (seq ${targetRelease.sequence})`
    : targetRelease.sequence
      ? `seq ${targetRelease.sequence}`
      : "";

  // An answer that arrives after another cluster was selected must not show there as its own.
  const showRolloutAnswer = (
    clusterID: string,
    answer: { task: RolloutTask; kind: "check" | "start" | "control" } | { error: string },
  ) => {
    const current = clusterID === activeIDRef.current;
    if ("error" in answer) {
      if (current) setRolloutError(answer.error);
      else onNotify(answer.error, { tone: "error" });
    } else if (current) {
      setRolloutTask(answer.task);
      setRolloutTaskKind(answer.kind);
    }
    if (current) setRolloutBusy(false);
  };

  const submitRolloutReq = async (mode: "check" | "start") => {
    if (!activeCluster || !wantedSequence) return;
    setRolloutBusy(true);
    setRolloutError("");
    setRolloutConfirm(undefined);
    try {
      const body = {
        sequence: wantedSequence,
        running_vms: effectivePolicy,
        request_id: "",
      };
      body.request_id = heldRequestID(
        (heldRollout.current[activeCluster.id] ??= { id: "", signature: "" }),
        `${activeCluster.id}:${mode}:${JSON.stringify({ sequence: wantedSequence, running_vms: effectivePolicy })}`,
      );
      const path = mode === "check" ? "updates/check" : "updates/rollouts";
      const res = await apiRef.current<{ operation: RolloutTask }>(
        `clusters/${encodeURIComponent(activeCluster.id)}/${path}`,
        "POST",
        body,
      );
      delete heldRollout.current[activeCluster.id];
      showRolloutAnswer(activeCluster.id, { task: res.operation, kind: mode });
      onNotify(
        mode === "check"
          ? `Readiness check requested for ${wantedReleaseDisplay}.`
          : `Rolling cluster update to ${wantedReleaseDisplay} requested.`,
        { tone: "info", operationID: res.operation.id },
      );
      window.setTimeout(() => void refreshRollout(), 2000);
    } catch (err) {
      showRolloutAnswer(activeCluster.id, { error: err instanceof Error ? err.message : String(err) });
    }
  };

  const submitRolloutControl = async (action: RolloutControl, host?: RolloutHost) => {
    if (!activeCluster || !rollout) return;
    setRolloutBusy(true);
    setRolloutError("");
    setRolloutConfirm(undefined);
    try {
      const body: Record<string, unknown> = { action };
      if (host?.host_id) body.host_id = host.host_id;
      body.request_id = heldRequestID(
        (heldRollout.current[activeCluster.id] ??= { id: "", signature: "" }),
        `${activeCluster.id}:${rollout.id}:${JSON.stringify(body)}`,
      );
      const res = await apiRef.current<{ operation: RolloutTask }>(
        `clusters/${encodeURIComponent(activeCluster.id)}/updates/rollouts/${encodeURIComponent(rollout.id)}/control`,
        "POST",
        body,
      );
      delete heldRollout.current[activeCluster.id];
      showRolloutAnswer(activeCluster.id, { task: res.operation, kind: "control" });
      onNotify(`Cluster rollout "${action}" requested.`, {
        tone: "info",
        operationID: res.operation.id,
      });
      window.setTimeout(() => void refreshRollout(), 2000);
    } catch (err) {
      showRolloutAnswer(activeCluster.id, { error: err instanceof Error ? err.message : String(err) });
    }
  };

  const setHostBusy = (hostID: string, kind: string) => {
    setHostUpdateBusy((prev) => {
      if (!kind) {
        if (!(hostID in prev)) return prev;
        const next = { ...prev };
        delete next[hostID];
        return next;
      }
      return { ...prev, [hostID]: kind };
    });
  };

  const channelBlocker = (host: Host): string => {
    if (!canUpdateSource) return refusal("change update sources");
    if (ctx.unavailable) return "Controller inventory is unavailable.";
    if (host.connection !== "fresh") return "Host is offline or not reporting.";
    if (!hostImageFromInventory(host)?.channel) return "Host has not reported its update channel.";
    if (hostUpdateBusy[host.id] || ctx.busy) return "An update operation is already in progress.";
    return "";
  };

  // Settings replace the whole source. Omitting a custom server would reset it to the default.
  const channelHost = channelChange && activeClusterHosts.find((h) => h.id === channelChange.hostID);
  const source = channelHost && hostImageFromInventory(channelHost);
  const channelWhy = !channelChange || !channelHost || channelChange.clusterID !== activeID
    ? "Host is no longer in this cluster."
    : channelBlocker(channelHost) ||
      (source?.channel !== channelChange.currentChannel || source.base_url !== channelChange.baseURL
        ? "The update source changed. Cancel and review the new settings."
        : "");

  const handleHostChannelChange = async () => {
    if (!channelChange || !channelHost || channelWhy) return;
    const host = channelHost;
    const { channel, baseURL } = channelChange;
    setHostBusy(host.id, "channel");
    try {
      const body: Record<string, unknown> = { channel };
      if (baseURL) body.base_url = baseURL;
      body.request_id = heldRequestID(
        heldChannel.current,
        `${host.id}:settings:${JSON.stringify(body)}`,
      );
      const res = await apiRef.current<{ operation: RolloutTask }>(
        `hosts/${encodeURIComponent(host.id)}/updates/settings`,
        "POST",
        body,
      );
      heldChannel.current = { id: "", signature: "" };
      onNotify(
        `Update channel change to ${channelLabel(channel)} requested on ${channelChange.name}.`,
        { tone: "info", operationID: res.operation.id },
      );
      setImageWatchUntil(Date.now() + 18000);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err), { tone: "error" });
    } finally {
      setHostBusy(host.id, "");
    }
  };

  const runHostImageAction = async (
    host: Host,
    action: ImageAction,
    opts?: { shutdownVMs?: boolean; fromModal?: boolean },
  ) => {
    if (!allows(ctx.access, "updates.apply", clusterPlace(data, host.cluster_id))) return;
    const startedOn = activeID;
    setHostBusy(host.id, action);
    if (opts?.fromModal) setHostUpdateModalError("");
    try {
      const img = hostImageFromInventory(host);
      const body: Record<string, unknown> = {};
      if (action === "apply") {
        if (img?.available?.sequence) body.sequence = img.available.sequence;
        body.activate = "stage_only";
        body.running_vms = "refuse";
      } else if (action === "activate" || action === "rollback") {
        body.running_vms = opts?.shutdownVMs ? "shutdown" : "refuse";
      }
      const slot = heldHostImage.current[host.id] ?? { id: "", signature: "" };
      heldHostImage.current[host.id] = slot;
      body.request_id = heldRequestID(slot, `${host.id}:${action}:${JSON.stringify(body)}`);
      const res = await apiRef.current<{ operation: RolloutTask }>(
        `hosts/${encodeURIComponent(host.id)}/updates/${action}`,
        "POST",
        body,
      );
      heldHostImage.current[host.id] = { id: "", signature: "" };
      if (opts?.fromModal && startedOn === activeIDRef.current) setHostUpdateModal(null);
      const hostLabel = host.hostname || host.id;
      const notice =
        action === "check"
          ? `Checking for Nex Core updates on ${hostLabel}.`
          : action === "apply"
            ? `Downloading and staging ${img?.available ? formatRelease(img.available, false) : "update"} on ${hostLabel}.`
            : action === "activate"
              ? `Rebooting ${hostLabel} into staged update.`
              : action === "rollback"
                ? `Rolling ${hostLabel} back to previous release.`
                : `Cancelling update on ${hostLabel}.`;
      onNotify(notice, { tone: "info", operationID: res.operation.id });
      setImageWatchUntil(Date.now() + 18000);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (opts?.fromModal && startedOn === activeIDRef.current) {
        setHostUpdateModalError(msg);
      } else {
        onNotify(msg, { tone: "error" });
      }
    } finally {
      setHostBusy(host.id, "");
    }
  };

  const handleCheckAllHosts = async () => {
    const eligible = activeClusterHosts.filter((h) => {
      if (!allows(ctx.access, "updates.apply", clusterPlace(data, h.cluster_id))) return false;
      const img = hostImageFromInventory(h);
      const hFresh =
        !ctx.unavailable &&
        !h.revoked &&
        h.connection === "fresh";
      return computeImageActions(img, hFresh ? "fresh" : "stale").check.enabled && !hostUpdateBusy[h.id];
    });
    if (eligible.length === 0) {
      onNotify("No online idle hosts are ready to check for updates right now.", { tone: "warning" });
      return;
    }
    setCheckingAllHosts(true);
    for (const h of eligible) setHostBusy(h.id, "check");
    try {
      const results = await Promise.allSettled(
        eligible.map(async (h) => {
          const slot = heldHostImage.current[h.id] ?? { id: "", signature: "" };
          heldHostImage.current[h.id] = slot;
          const request_id = heldRequestID(slot, `${h.id}:check:{}`);
          await apiRef.current<{ operation: RolloutTask }>(
            `hosts/${encodeURIComponent(h.id)}/updates/check`,
            "POST",
            { request_id },
          );
          heldHostImage.current[h.id] = { id: "", signature: "" };
          return h.id;
        }),
      );
      const okIDs: string[] = [];
      const failedHosts: string[] = [];
      let firstError = "";
      results.forEach((r, idx) => {
        const h = eligible[idx];
        if (r.status === "fulfilled") {
          okIDs.push(h.id);
        } else {
          failedHosts.push(h.hostname || h.id);
          if (!firstError) {
            firstError = r.reason instanceof Error ? r.reason.message : String(r.reason);
          }
        }
      });
      if (okIDs.length > 0) {
        onNotify(
          failedHosts.length > 0
            ? `Checking for updates on ${okIDs.length} of ${results.length} hosts (failed: ${failedHosts.join(", ")}).`
            : `Checking for Nex Core updates on ${okIDs.length} ${okIDs.length === 1 ? "host" : "hosts"}.`,
          { tone: failedHosts.length > 0 ? "warning" : "info" },
        );
        setImageWatchUntil(Date.now() + 18000);
      } else {
        onNotify(
          `Update check failed for ${failedHosts.join(", ")}: ${firstError || "request failed"}`,
          { tone: "error" },
        );
      }
    } finally {
      for (const h of eligible) setHostBusy(h.id, "");
      setCheckingAllHosts(false);
    }
  };

  const openHostUpdateModal = (host: Host, action: "activate" | "rollback") => {
    setHostShutdownVMs(false);
    setHostUpdateModalError("");
    setHostUpdateModal({ host, action });
  };

  return {
    drawerOpen,
    setDrawerOpen,
    canRollout,
    swapWhy,
    activeClusterHosts,
    rolloutView,
    rollout,
    rolloutReadError,
    rolloutTask,
    rolloutTaskKind,
    rolloutError,
    rolloutBusy,
    rolloutTargetInput,
    setRolloutTargetInput,
    setRolloutPolicy,
    effectivePolicy,
    rolloutConfirm,
    setRolloutConfirm,
    refreshRollout,
    submitRolloutReq,
    submitRolloutControl,
    clusterUpdateSummary,
    targetRelease,
    wantedReleaseDisplay,
    hostUpdateBusy,
    runHostImageAction,
    checkingAllHosts,
    handleCheckAllHosts,
    hostUpdateModal,
    setHostUpdateModal,
    openHostUpdateModal,
    hostShutdownVMs,
    setHostShutdownVMs,
    hostUpdateModalError,
    channelBlocker,
    channelWhy,
    channelChange,
    setChannelChange,
    handleHostChannelChange,
  };
}
