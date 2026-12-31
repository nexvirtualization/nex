// SPDX-License-Identifier: AGPL-3.0-only
// The restore modal (restore as new and replace), plus pure Core backup/restore helpers shared
// across the Backups page modules.
import { useEffect, useMemo, useRef, useState } from "react";
import { Badge, Box, Button, Loader, Modal, NativeSelect, Text, TextInput } from "@mantine/core";
import {
  IconArrowLeft,
  IconArrowRight,
  IconHosts,
  IconProtected,
  IconRefresh,
  IconReplace,
  IconRestore,
  IconRestoreNew,
} from "../../../icons";
import { ConfirmModal, InlineAlert } from "../..";
import {
  Glyph,
  HoldButton,
  ReadyChecks,
  RestoreAdvisories,
  reducedMotion,
  StorageTiles,
  Tiles,
  Timeline,
  type RestoreCheck,
  type TileOption,
} from "./RestoreParts";
import "./RestoreModal.css";
import { allows, clusterPlace, refusal, type Access } from "../../../access";
import { heldFor, sendHeld } from "../../../backup-held";
import {
  backupOpID,
  pointProblem,
  recoveryPointKey,
  repositoryHealth,
  restoreTestView,
  rid,
  type RestoreNetworkMap,
  type RestorePreview,
  type BackupFilesPage,
  type BackupPolicy,
  type BackupRecoveryPoint,
  type BackupRepository,
  type BackupRun,
} from "../../../backup-types";
import { relativeTime } from "../../../labels";
import { ruleSummary } from "../../../snapshot-policy-model";
import type { ClusterSnapshot } from "../../../vm-snapshots-model";
import type { API, Cluster, Data, Host, Operation } from "../../../types";
import { hostDownReason } from "../../../vm-state";
import type { ToastMessage } from "../../page-types";
import {
  errorMessage,
  formatBytes,
  formatDate,
  formatRate as formatRateBase,
  formatTimeLeft as formatEta,
} from "../../format";

export type ManagedVM = Data["vms"][number];
export type ManagedStorage = Data["storage"][number];

export type BackupManifestDisk = {
  target: string;
  filename: string;
  format?: string;
  size?: number;
  sha256?: string;
};

export type BackupManifestFirmware = {
  kind?: string;
  filename: string;
  size?: number;
  sha256?: string;
};

export type BackupManifestSpec = {
  guest_os?: string;
  cpu?: { count: number };
  memory?: { size_mib: number };
  boot?: { firmware: string };
  // In the order of the manifest's own disks.
  disks?: { size_gib: number }[];
};

export type BackupManifestDoc = {
  version?: number;
  recovery_point_id?: string;
  repository_id?: string;
  cluster_id?: string;
  source_vm_id?: string;
  source_vm_name?: string;
  captured_at?: string;
  consistency?: string;
  spec_sha256?: string;
  disk_identity_sha256?: string;
  captured_spec?: BackupManifestSpec;
  disks?: BackupManifestDisk[];
  firmware?: BackupManifestFirmware[];
  cbt?: {
    checkpoint?: string;
    parent_id?: string;
    root_id?: string;
    depth?: number;
  };
  complete?: boolean;
};

export type OrphanGroup = {
  vm_id: string;
  vm_name?: string;
  app_id?: string;
  app_name?: string;
  recovery_points: number;
  protected_points: number;
  size_bytes: number;
  size_unknown_points?: number;
  oldest: string;
  newest: string;
  in_use?: boolean;
};

export type OrphanQuery = {
  repository_id: string;
  groups: OrphanGroup[];
  warnings?: string[];
};

export type CleanupRecord = {
  status: "running" | "succeeded" | "failed";
  error?: string;
  points: {
    recovery_point_id: string;
    vm_id: string;
    app_id?: string;
    status: string;
    reason?: string;
  }[];
};

export type CleanupPoll =
  | { record: CleanupRecord }
  | { refusal: string }
  | { stalled: CleanupRecord };

// fetch rejects with a TypeError, worded by the browser, when no reply arrives.
const requestError = (err: unknown) =>
  err instanceof TypeError ? "Could not reach the Controller. Check your connection and try again." : errorMessage(err);

export { errorMessage, formatBytes, formatDate, formatEta };

export function formatRate(bps?: number): string {
  return !bps || !Number.isFinite(bps) || bps <= 0 ? "" : formatRateBase(bps, "");
}

export function manifestPathForPoint(point: Pick<BackupRecoveryPoint, "path">): string {
  return `${point.path}/manifest.json`;
}

// Mirror Core's storage usability rules.
export function storageObservationFresh(observedAt?: string): boolean {
  const checked = observedAt ? new Date(observedAt).valueOf() : NaN;
  return Number.isFinite(checked) && checked <= Date.now() && Date.now() - checked <= 30_000;
}

function storageServesData(status?: string): boolean {
  return status === "healthy" || status === "degraded";
}

function isSharedStorageProfile(s: ManagedStorage): boolean {
  return s.kind === "nfs" || s.kind === "smb" || s.source?.iscsi?.mode === "shared_lvm";
}

// masterReporting is false while the cluster master is offline: a member's access to shared
// storage is reported through the master, so its last report stands, and the host checks the
// storage again when it restores.
export function storageUsableForRestore(s: ManagedStorage, hostID?: string, masterReporting = true): boolean {
  if (!hostID || s.tombstone) return false;
  const prov = s.capabilities?.thin === true || s.capabilities?.thick === true;
  if (!prov) return false;
  if (s.kind === "zfs" && s.zfs_provisioned) {
    const access = s.zfs_host_access?.find((item) => item.host_id === hostID);
    return (
      s.status === "succeeded" &&
      s.capabilities?.vm_disk === true &&
      Boolean(
        access &&
          access.readable &&
          access.writable &&
          !access.error &&
          storageObservationFresh(access.observed_at),
      )
    );
  }
  const base =
    s.status === "succeeded" &&
    s.access?.readable === true &&
    s.access?.writable === true &&
    storageServesData(s.access?.status) &&
    s.capabilities?.vm_disk === true;
  if (!base) return false;
  if (!isSharedStorageProfile(s)) return s.host_id === hostID;
  if (s.host_id === hostID) {
    const eligible = s.capabilities?.eligible_host_ids;
    return !eligible || eligible.includes(hostID);
  }
  return (
    s.member_access?.some((access) => {
      if (access.host_id !== hostID) return false;
      if (access.repository_id !== s.id || access.generation !== s.generation || !access.identity) {
        return false;
      }
      if (access.error || (masterReporting && !storageObservationFresh(access.observed_at))) return false;
      return access.readable && access.writable && access.qemu_writable && access.locking;
    }) === true
  );
}

export function pickDefaultRestoreStorage(choices: ManagedStorage[]): string {
  if (!choices.length) return "";
  return (choices.find((s) => s.kind !== "smb") ?? choices[0]).id;
}

const twoDigits = (n: number) => String(n).padStart(2, "0");

export function scheduleSummary(rule: BackupPolicy["rule"]): string {
  if (rule.frequency === "hourly") {
    return `Every ${rule.every_hours === 1 ? "hour" : `${rule.every_hours ?? 6} hours`} at :${twoDigits(rule.minute)}`;
  }
  if (rule.frequency === "monthly") {
    return `Monthly on day ${rule.month_day ?? 1} at ${twoDigits(rule.hour)}:${twoDigits(rule.minute)}`;
  }
  return ruleSummary(rule);
}

export function retentionSummary(r: BackupPolicy["retention"]): string {
  return [
    r.keep_latest > 0 ? `Newest ${r.keep_latest} per VM` : "",
    r.keep_days ? `${r.keep_days} days` : "",
  ]
    .filter(Boolean)
    .join(" · ");
}

export function policyNextRun(
  p: Pick<BackupPolicy, "paused" | "enabled" | "next_dispatch_at" | "time_zone">,
): string {
  if (p.paused || !p.enabled || !p.next_dispatch_at || p.next_dispatch_at.startsWith("0001-")) {
    return "-";
  }
  try {
    return new Date(p.next_dispatch_at).toLocaleString(undefined, { timeZone: p.time_zone });
  } catch {
    return formatDate(p.next_dispatch_at);
  }
}

export function untilTime(iso: string, now = Date.now()): string {
  const minutes = Math.round((Date.parse(iso) - now) / 60000);
  if (!Number.isFinite(minutes)) return "-";
  return minutes < 1
    ? "Due now"
    : minutes < 60
      ? `in ${minutes} min`
      : minutes < 2880
        ? `in ${Math.round(minutes / 60)} h`
        : `in ${Math.round(minutes / 1440)} d`;
}

const FAILED_RUN_STATUSES = new Set(["failed", "missed", "needs_attention"]);

export function jobVMResults(
  policyID: string,
  runs: BackupRun[] | null,
): Map<string, { last: BackupRun; lastSuccess?: BackupRun }> {
  const results = new Map<string, { last: BackupRun; lastSuccess?: BackupRun }>();
  for (const run of runs || []) {
    const target = run.vm_id || run.app_id;
    if (!target || run.policy_id !== policyID) continue;
    const cur = results.get(target);
    const last = !cur || run.updated_at > cur.last.updated_at ? run : cur.last;
    const lastSuccess =
      run.status === "succeeded" &&
      (!cur?.lastSuccess || run.updated_at > cur.lastSuccess.updated_at)
        ? run
        : cur?.lastSuccess;
    results.set(target, { last, lastSuccess });
  }
  return results;
}

export function failedTargets(
  policy: { id: string; vm_ids: string[]; apps?: BackupPolicy["apps"] },
  runs: BackupRun[] | null,
): string[] {
  const results = jobVMResults(policy.id, runs);
  const targets = [...(policy.vm_ids || []), ...(policy.apps ?? []).map((a) => a.app_id)];
  return targets.filter((id) => FAILED_RUN_STATUSES.has(results.get(id)?.last.status ?? ""));
}

export function orphanConfirmation(
  points: number,
  protectedPoints: number,
  includeProtected: boolean,
): string {
  return `delete ${points} ${points === 1 ? "backup" : "backups"}${includeProtected ? ` including ${protectedPoints} protected` : ""}`;
}

export async function pollCleanup(
  api: API,
  base: string,
  id: string,
): Promise<CleanupPoll | null> {
  const op = (await api<Operation[]>("operations")).find((o) => o.id === id);
  if (!op) throw new Error("Core has not reported this cleanup yet.");
  if (op.status === "queued" || op.status === "dispatched") return null;
  const record = await api<CleanupRecord>(`${base}/orphan-cleanups/${encodeURIComponent(id)}`).catch(
    (e) => {
      if (op.status === "failed") return null;
      throw e;
    },
  );
  if (!record) return { refusal: op.error || "Core refused the cleanup." };
  return record.status === "running" &&
    (op.status === "failed" || op.status === "needs_attention")
    ? { stalled: record }
    : { record };
}

export function repositoryHostAccess(
  repo: BackupRepository,
  hosts: Host[],
  masterHostID: string,
): {
  hostID: string;
  hostname: string;
  status: "online" | "offline" | "pending" | "unknown";
  label: string;
  detail: string;
}[] {
  const clusterHosts = hosts.filter((h) => h.cluster_id === repo.cluster_id && !h.revoked);
  return clusterHosts.map((host) => {
    const hostname = host.hostname || host.id;
    if (host.connection !== "fresh") {
      return {
        hostID: host.id,
        hostname,
        status: "unknown",
        label: "Unknown",
        detail: "Host is not reporting current access.",
      };
    }
    const health = repositoryHealth(repo);
    if (host.id === masterHostID) {
      const access = repo.access;
      if (health === "unknown") {
        return {
          hostID: host.id,
          hostname,
          status: "unknown",
          label: "Unknown",
          detail: `Last report: ${formatDate(access?.observed_at)}`,
        };
      }
      // A repository that takes no new backups, such as a full one, still serves restores.
      if (access?.readable && !access.writable && health === "online") {
        return {
          hostID: host.id,
          hostname,
          status: "online",
          label: "Restores only",
          detail: access.error || formatDate(access.observed_at),
        };
      }
      if (access?.status === "failed" || (access?.status === "ok" && (!access.readable || !access.writable))) {
        return {
          hostID: host.id,
          hostname,
          status: "offline",
          label: "No access",
          detail: access.error || formatDate(access.observed_at),
        };
      }
      if (access?.status === "ok") {
        return {
          hostID: host.id,
          hostname,
          status: "online",
          label: "Accessible",
          detail: formatDate(access.observed_at),
        };
      }
      return {
        hostID: host.id,
        hostname,
        status: "unknown",
        label: "Unknown",
        detail: formatDate(access?.observed_at),
      };
    }
    const member = repo.member_access?.find((a) => a.host_id === host.id);
    if (!member) {
      return {
        hostID: host.id,
        hostname,
        status: "unknown",
        label: "Unknown",
        detail: "No access report from host.",
      };
    }
    if (health === "unknown") {
      return {
        hostID: host.id,
        hostname,
        status: "unknown",
        label: "Unknown",
        detail: `Last report: ${formatDate(member.observed_at)}`,
      };
    }
    if (member.repository_id !== repo.id) {
      return {
        hostID: host.id,
        hostname,
        status: "pending",
        label: "Pending",
        detail: formatDate(member.observed_at),
      };
    }
    if (member.readable && !member.writable) {
      return {
        hostID: host.id,
        hostname,
        status: "online",
        label: "Restores only",
        detail: member.error || formatDate(member.observed_at),
      };
    }
    if (member.error) {
      return {
        hostID: host.id,
        hostname,
        status: "offline",
        label: "Error",
        detail: member.error,
      };
    }
    if (member.readable && member.writable) {
      return {
        hostID: host.id,
        hostname,
        status: "online",
        label: "Accessible",
        detail: formatDate(member.observed_at),
      };
    }
    return {
      hostID: host.id,
      hostname,
      status: "offline",
      label: "No access",
      detail: formatDate(member.observed_at),
    };
  });
}


type RestoreMode = "new" | "replace";

export type RestoreModalProps = {
  opened: boolean;
  onClose: () => void;
  api: API;
  cluster: Cluster;
  data: Data;
  access: Access;
  point: BackupRecoveryPoint | null;
  repos: BackupRepository[];
  busy: boolean;
  unavailable: boolean;
  verifyPreset?: boolean;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
  onCompleted: () => Promise<void>;
};

function defaultRestoreName(point: BackupRecoveryPoint, verifyPreset: boolean): string {
  if (!verifyPreset) return point.source_vm_name || "";
  const base = (point.source_vm_name || "restored").replace(/\s+/g, "-").slice(0, 40);
  return `${base}-verify`;
}

// The modal asks one thing per step: how the VM comes back, where it lives, then a review.
const LAST_STEP = 2;

export function RestoreModal({
  opened,
  onClose,
  api,
  cluster,
  data,
  access,
  point,
  repos,
  busy,
  unavailable,
  verifyPreset = false,
  onNotify,
  onCompleted,
}: RestoreModalProps) {
  const apiRef = useRef(api);
  apiRef.current = api;

  const place = useMemo(() => clusterPlace(data, cluster.id), [data, cluster.id]);
  const canRestoreNew = allows(access, "restore.new", place);
  const canRestoreOverwrite = allows(access, "restore.overwrite", place);
  const canReadFiles = allows(access, "backup.configure", place);

  const clusterVMs = useMemo(
    () => data.vms.filter((v) => v.cluster_id === cluster.id),
    [data.vms, cluster.id],
  );
  const clusterHosts = useMemo(
    () => data.hosts.filter((h) => h.cluster_id === cluster.id && !h.revoked),
    [data.hosts, cluster.id],
  );
  const clusterStorage = useMemo(
    () => data.storage.filter((s) => s.cluster_id === cluster.id && !s.tombstone),
    [data.storage, cluster.id],
  );
  const masterReporting = clusterHosts.some((h) => h.id === cluster.master_host_id && h.connection === "fresh");
  const originalVM = useMemo(
    () => (point ? clusterVMs.find((v) => v.id === point.source_vm_id) : undefined),
    [point, clusterVMs],
  );


  const [mode, setMode] = useState<RestoreMode>("new");
  const [restoreName, setRestoreName] = useState("");
  const [typing, setTyping] = useState(false);
  const [pickedHost, setRestoreHost] = useState("");
  const [restoreStorage, setRestoreStorage] = useState("");
  const [restoreVMID, setRestoreVMID] = useState("");
  const [requestID, setRequestID] = useState("");
  const [networkMap, setNetworkMap] = useState<RestoreNetworkMap>({});
  const automaticStorage = useRef(true);
  const [manifest, setManifest] = useState<BackupManifestDoc | null>(null);
  const [manifestLoading, setManifestLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [step, setStep] = useState(0);
  // Core accepted the request: the modal shows that for a moment, then closes itself.
  const [sent, setSent] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const moved = useRef(false);
  // The replace deletes the VM's snapshots, so the review lists them and the request names them.
  const [replaceReview, setReplaceReview] = useState<{ name: string; target: string; snapshots: ClusterSnapshot[] } | null>(null);
  const [reviewing, setReviewing] = useState(false);
  // A replace runs on the VM's own host; only a restore as new picks one.
  const restoreHost = mode === "replace" ? originalVM?.host_id ?? "" : pickedHost;
  const replaceTarget = JSON.stringify([originalVM?.id, originalVM?.name, originalVM?.host_id, restoreStorage, requestID, networkMap]);

  const held = heldFor(cluster.id);
  const heldKey = point ? `${mode}-${recoveryPointKey(point)}` : "";
  const isUncertain = Boolean(heldKey && held.bodies[heldKey]);

  // Reset form state when modal opens for a point.
  useEffect(() => {
    if (!opened || !point) return;
    setError("");
    setReplaceReview(null);
    setSent(false);
    const pendingKey = Object.keys(held.drafts).find(
      (k) => k === `new-${recoveryPointKey(point)}` || k === `replace-${recoveryPointKey(point)}`,
    );
    const draft = pendingKey ? held.drafts[pendingKey] : undefined;
    const initialMode: RestoreMode =
      pendingKey?.startsWith("replace-") ? "replace" : "new";
    setMode(initialMode);
    // A restore whose reply was lost reopens on the review, where it can only be retried.
    setStep(pendingKey && held.bodies[pendingKey] ? LAST_STEP : 0);
    setTyping(false);
    setRestoreName(draft?.name ?? defaultRestoreName(point, verifyPreset));
    const defaultHost =
      draft?.host ??
      originalVM?.host_id ??
      clusterHosts.find((h) => h.connection === "fresh")?.id ??
      cluster.master_host_id ??
      "";
    setRestoreHost(defaultHost);
    const usable = clusterStorage.filter((s) => storageUsableForRestore(s, defaultHost, masterReporting));
    setRestoreStorage(draft?.storage ?? pickDefaultRestoreStorage(usable));
    const sourceIsUUID = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i.test(point.source_vm_id);
    setRestoreVMID(draft?.vmID ?? (sourceIsUUID ? point.source_vm_id.toLowerCase() : crypto.randomUUID()));
    setRequestID((pendingKey && held.bodies[pendingKey]?.request_id) || rid("bres"));
    setNetworkMap(draft?.networkMap ?? {});
    automaticStorage.current = true;
    setReview(null);
  }, [opened, point?.id, point?.repository_id, cluster.id, verifyPreset]);

  useEffect(() => {
    if (!sent || !opened) return;
    const timer = window.setTimeout(onClose, reducedMotion() ? 700 : 1900);
    return () => window.clearTimeout(timer);
  }, [sent, opened]);

  // Moving between steps puts focus on the new question, so it is read out.
  useEffect(() => {
    if (moved.current) heading.current?.focus();
  }, [step]);

  // Only operators allowed to browse files see individual disk sizes.
  useEffect(() => {
    if (!opened || !point || !canReadFiles) {
      setManifest(null);
      setManifestLoading(false);
      return;
    }
    const controller = new AbortController();
    setManifestLoading(true);
    setManifest(null);
    const query = new URLSearchParams({
      path: manifestPathForPoint(point),
      read: "1",
    });
    const path = `clusters/${encodeURIComponent(cluster.id)}/backup-repositories/${encodeURIComponent(point.repository_id)}/files?${query}`;
    void apiRef
      .current<BackupFilesPage>(path, "GET", undefined, undefined, undefined, controller.signal)
      .then((reply) => {
        if (controller.signal.aborted) return;
        if (reply.content) setManifest(JSON.parse(reply.content) as BackupManifestDoc);
      })
      .catch(() => {
        if (!controller.signal.aborted) setManifest(null);
      })
      .finally(() => {
        if (!controller.signal.aborted) setManifestLoading(false);
      });
    return () => controller.abort();
  }, [opened, point?.id, point?.repository_id, cluster.id, canReadFiles]);

  const storageOptions = useMemo(
    () => clusterStorage.filter((s) => storageUsableForRestore(s, restoreHost, masterReporting)),
    [clusterStorage, restoreHost, masterReporting],
  );

  const selectedHost = clusterHosts.find((h) => h.id === restoreHost);
  const selectedStorage = storageOptions.find((s) => s.id === restoreStorage);
  const repo = repos.find((r) => r.id === point?.repository_id);
  const repoHealthState = repo ? repositoryHealth(repo) : "unknown";

  // Use the same request for the preview and submission. An earlier reply must
  // never enable a restore after the operator has changed the destination.
  const request = useMemo(() => ({
    request_id: requestID,
    repository_id: point?.repository_id,
    recovery_point_id: point?.id,
    storage_id: restoreStorage || undefined,
    ...(Object.keys(networkMap).length ? { network_map: networkMap } : {}),
    ...(mode === "replace"
      ? { original_vm_id: point?.source_vm_id }
      : { new_vm_id: restoreVMID, new_vm_name: restoreName.trim() }),
  }), [requestID, point?.repository_id, point?.id, point?.source_vm_id, restoreStorage, networkMap, mode, restoreVMID, restoreName]);
  const [review, setReview] = useState<{ request: typeof request; host: string; preview?: RestorePreview; error?: string } | null>(null);
  const current = review?.request === request && review.host === restoreHost;
  const preview = isUncertain ? held.drafts[heldKey]?.preview : current ? review?.preview : undefined;
  const previewError = current ? review?.error : "";
  const [attempt, setAttempt] = useState(0);
  const retryPreview = () => setAttempt((n) => n + 1);
  // Preview reads the repository. Wait for the operator to pause or leave the field.
  useEffect(() => {
    if (!typing) return;
    const timer = window.setTimeout(() => setTyping(false), 400);
    return () => window.clearTimeout(timer);
  }, [typing, restoreName]);
  const canPreview = !typing && opened && !!point && !pointProblem(point) && !!requestID && !sent && !isUncertain &&
    canRestoreNew && (mode === "new" || canRestoreOverwrite) && selectedHost?.connection === "fresh";
  useEffect(() => {
    if (!canPreview) return;
    setReview((last) => (last?.error ? null : last));
    const controller = new AbortController();
    const path = `clusters/${encodeURIComponent(cluster.id)}/backup-restore/preview`;
    void apiRef.current<RestorePreview>(path, "POST", { ...request, host_id: restoreHost }, undefined, undefined, controller.signal)
      .then((result) => {
        if (controller.signal.aborted) return;
        const suggested = result.suggested_storage_id;
        if (automaticStorage.current && suggested && storageOptions.some((s) => s.id === suggested)) {
          setRestoreStorage(suggested);
        }
        setReview({ request, host: restoreHost, preview: result });
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        setReview({ request, host: restoreHost, error: requestError(err) });
      });
    return () => controller.abort();
  }, [cluster.id, canPreview, request, restoreHost, attempt, originalVM?.state]);

  const storageIssue = useMemo(() => {
    if (!point || isUncertain || !restoreHost) return "";
    if (!selectedHost || selectedHost.connection !== "fresh") return "";
    if (!storageOptions.length) {
      return mode === "replace"
        ? "No storage is ready for VM disks on this host. Register storage here."
        : "No storage is ready for VM disks. Select another host or register storage here.";
    }
    if (!restoreStorage) return "Select destination storage.";
    if (!storageOptions.some((s) => s.id === restoreStorage)) {
      return "Selected storage is not VM-ready on this host. Choose another destination.";
    }
    return "";
  }, [point, isUncertain, restoreHost, selectedHost, storageOptions, restoreStorage, mode]);

  const storageNoteFor = (s?: ManagedStorage) =>
    s?.source?.iscsi?.mode === "shared_lvm"
      ? "Shared iSCSI holds only thick disks. Nex Core checks this before writing."
      : "";
  const storageNote = storageNoteFor(selectedStorage);

  const compatibilityChecks = useMemo(() => {
    const checks: RestoreCheck[] = [];
    if (repo) {
      checks.push({
        label: "Backup repository",
        tone: repoHealthState === "online" ? "ok" : repoHealthState === "offline" ? "bad" : "warn",
        detail:
          repoHealthState === "online"
            ? `${repo.name} is online on cluster master.`
            : repoHealthState === "offline"
              ? `${repo.name} is offline: ${repo.health?.error || "restore will fail until reachable."}`
              : `${repo.name} health is unknown; Core will verify access during restore.`,
      });
    }
    if (selectedHost) {
      checks.push({
        label: "Target host",
        tone: selectedHost.connection === "fresh" ? "ok" : "bad",
        detail:
          selectedHost.connection === "fresh"
            ? `${selectedHost.hostname} is online and reporting.`
            : hostDownReason(selectedHost),
      });
    } else {
      checks.push({
        label: "Target host",
        tone: "warn",
        detail: "Choose an online host in this cluster.",
      });
    }
    if (selectedStorage) {
      const modes = [
        selectedStorage.capabilities?.thin ? "thin" : "",
        selectedStorage.capabilities?.thick ? "thick" : "",
      ]
        .filter(Boolean)
        .join(" / ");
      checks.push({
        label: "Destination storage",
        tone: storageNote ? "warn" : "ok",
        detail: `${selectedStorage.name} (${modes || "VM disk"} supported)${storageNote ? `: ${storageNote}` : "."}`,
      });
    } else {
      checks.push({
        label: "Destination storage",
        tone: storageIssue ? "bad" : "warn",
        detail: storageIssue || "Select storage for the VM disks.",
      });
    }
    if (mode === "replace") {
      if (!originalVM) {
        checks.push({
          label: "Original VM",
          tone: "bad",
          detail: "Original VM is not in this cluster; use Restore as new.",
        });
      } else {
        const srcHost = data.hosts.find((h) => h.id === originalVM.host_id);
        const fresh =
          originalVM.freshness === "fresh" &&
          Boolean(srcHost && !srcHost.revoked && srcHost.connection === "fresh");
        checks.push({
          label: "Original VM state",
          tone: fresh && originalVM.state === "shut off" ? "ok" : "bad",
          detail: !fresh
            ? "The original VM's state is unknown. Wait for its host to report again."
            : originalVM.state === "shut off"
              ? `${originalVM.name} is shut off and eligible for disk replacement.`
              : `${originalVM.name} is currently ${originalVM.state}; shut it off before replacing.`,
        });
      }
    }
    return checks;
  }, [repo, repoHealthState, selectedHost, selectedStorage, storageNote, storageIssue, mode, originalVM, data.hosts]);

  // What stops the restore, and the step that can fix it (-1: none of them can).
  const [blocker, blockerStep] = useMemo((): [string, number] => {
    if (!point) return ["Select a restore point.", -1];
    if (!canRestoreNew) return [refusal("restore backups"), -1];
    if (mode === "replace" && !canRestoreOverwrite) {
      return [refusal("restore over an existing VM"), 0];
    }
    if (busy) return ["Another task is already in progress.", -1];
    if (isUncertain) return ["", -1];
    if (pointProblem(point)) return [pointProblem(point), -1];
    if (unavailable) return ["Controller inventory could not be loaded.", -1];
    if (mode === "replace") {
      if (!originalVM) return ["Original VM unavailable; use Restore as new.", 0];
      const srcHost = data.hosts.find((h) => h.id === originalVM.host_id);
      if (
        originalVM.freshness !== "fresh" ||
        !srcHost ||
        srcHost.revoked ||
        srcHost.connection !== "fresh"
      ) {
        return ["The original VM's state is unknown. Wait for its host to report again.", 0];
      }
      if (originalVM.state !== "shut off") {
        return ["Shut down the original VM before replacing it.", 0];
      }
    }
    if (!restoreHost) return ["Select a target host.", 1];
    if (!selectedHost) return ["Selected host is not available in this cluster.", 1];
    if (selectedHost.connection !== "fresh") {
      return [`${hostDownReason(selectedHost)} Select another host or wait for it to report again.`, 1];
    }
    if (storageIssue) return [storageIssue, 1];
    if (!preview) return [previewError || "Checking the restore…", LAST_STEP];
    return ["", -1];
  }, [
    point,
    canRestoreNew,
    mode,
    canRestoreOverwrite,
    busy,
    isUncertain,
    unavailable,
    preview,
    previewError,
    originalVM,
    data.hosts,
    restoreHost,
    selectedHost,
    storageIssue,
  ]);

  const handleModeChange = (val: string) => {
    if (isUncertain || (val !== "new" && val !== "replace")) return;
    setMode(val);
    setNetworkMap({});
    automaticStorage.current = true;
    setError("");
    // A replace uses the VM's own host; keep the storage only if that host can use it.
    const host = val === "replace" ? originalVM?.host_id ?? "" : pickedHost;
    const choices = clusterStorage.filter((s) => storageUsableForRestore(s, host, masterReporting));
    if (!choices.some((s) => s.id === restoreStorage)) {
      setRestoreStorage(pickDefaultRestoreStorage(choices));
    }
  };

  const handleHostChange = (hostID: string) => {
    setRestoreHost(hostID);
    setNetworkMap({});
    automaticStorage.current = true;
    const choices = clusterStorage.filter((s) => storageUsableForRestore(s, hostID, masterReporting));
    setRestoreStorage(pickDefaultRestoreStorage(choices));
  };

  const goTo = (next: number) => {
    moved.current = true;
    setError("");
    setTyping(false);
    if (previewError) retryPreview();
    setStep(next);
  };

  const executeRestore = async () => {
    if (!point || blocker || (mode === "replace" && !isUncertain && replaceReview?.target !== replaceTarget)) return;
    const key = `${mode}-${recoveryPointKey(point)}`;
    setSubmitting(true);
    setError("");
    try {
      held.drafts[key] = {
        name: restoreName,
        host: restoreHost,
        storage: restoreStorage,
        vmID: restoreVMID,
        networkMap,
        preview,
      };
      held.points[key] = point;
      const path = `clusters/${encodeURIComponent(cluster.id)}/${mode === "replace" ? "backup-restore-replace" : "backup-restore"}`;
      const outcome = await sendHeld(
        held,
        key,
        mode === "replace" ? "brep" : "bres",
        () => ({
          ...request,
          ...(mode === "replace"
            ? {
                confirm_replace: true,
                snapshot_ids: replaceReview?.snapshots.map((snap) => snap.id) ?? [],
              }
            : { host_id: restoreHost }),
        }),
        (body) => apiRef.current<{ operation?: { id?: string }; id?: string }>(path, "POST", body),
      );
      if ("error" in outcome) {
        if (outcome.definitive) {
          delete held.drafts[key];
          delete held.points[key];
        }
        setError(requestError(outcome.error));
        return;
      }
      delete held.drafts[key];
      delete held.points[key];
      setReplaceReview(null);
      const opID = backupOpID(outcome.reply);
      const targetLabel =
        mode === "replace"
          ? originalVM?.name || point.source_vm_name || point.source_vm_id
          : preview?.name || restoreName.trim() || point.source_vm_name;
      onNotify(
        `${targetLabel}: ${mode === "replace" ? "replace restore" : "restore as new"} requested`,
        {
          tone: "info",
          operationID: opID || undefined,
          action: opID ? { label: "View in Activity", href: "#/activity" } : undefined,
        },
      );
      setSent(true);
      await onCompleted();
    } finally {
      setSubmitting(false);
    }
  };

  const openReplaceReview = async () => {
    if (!originalVM) return;
    setReviewing(true);
    setError("");
    try {
      const snapshots =
        (await apiRef.current<ClusterSnapshot[] | null>(`vms/${encodeURIComponent(originalVM.id)}/snapshots`)) ?? [];
      if (snapshots.length > 32) {
        setError(`${originalVM.name} has ${snapshots.length} snapshots. Delete all but 32, then replace.`);
        return;
      }
      setReplaceReview({ name: originalVM.name, target: replaceTarget, snapshots });
    } catch (e) {
      setError(`Could not read the VM's snapshots: ${requestError(e)}`);
    } finally {
      setReviewing(false);
    }
  };

  if (!point) return null;

  const locked = submitting || isUncertain;
  const instant = reducedMotion();
  const sourceName = point.source_vm_name || point.source_vm_id;
  const targetName = preview?.name || (mode === "replace" ? originalVM?.name : restoreName.trim()) || sourceName;
  const disks = manifest?.disks ?? [];
  const diskBytes = (manifest?.captured_spec?.disks ?? []).reduce((sum, d) => sum + d.size_gib * 1024 ** 3, 0);
  const questions = new Map<string, RestorePreview["adapters"][number]["network"]>();
  // Keep the network controls mounted while Core checks the latest answer.
  const adapters = preview?.adapters ?? (review?.host === restoreHost ? review.preview?.adapters : null) ?? [];
  for (const { network, match } of adapters) {
    if (network.choices?.length || match === "unmatched") questions.set(network.id, network);
  }

  const modeOptions: TileOption[] = [
    {
      value: "new",
      title: "Restore as new VM",
      detail: "Keeps the recorded ID and MAC addresses when available. Existing VMs stay untouched.",
      icon: <IconRestoreNew size={38} aria-hidden="true" />,
      disabled: !canRestoreNew,
    },
    // A test restore never overwrites a VM.
    ...(verifyPreset
      ? []
      : [{
          value: "replace",
          title: "Replace original VM (overwrite disks)",
          detail: !originalVM
            ? "Unavailable: original VM is no longer in this cluster."
            : !canRestoreOverwrite
              ? refusal("restore over an existing VM")
              : `Replaces the disks and settings of ${originalVM.name}. Shut it off first and confirm its exact name.`,
          icon: <IconReplace size={38} aria-hidden="true" />,
          danger: true,
          disabled: !originalVM || !canRestoreOverwrite,
        }]),
  ];

  const hostOptions: TileOption[] = clusterHosts.map((h) => {
    const vms = clusterVMs.filter((v) => v.host_id === h.id).length;
    return {
      value: h.id,
      title: h.hostname || h.id,
      detail: h.connection !== "fresh" ? "Stale or offline" : h.id === originalVM?.host_id ? "Previous host" : `${vms} ${vms === 1 ? "VM" : "VMs"}`,
      online: h.connection === "fresh",
      disabled: h.connection !== "fresh",
    };
  });

  const verification = restoreTestView(point);
  const unchecked = preview?.advisories?.find((a) => a.code === "chain_unchecked");
  const checking = canPreview && !preview;
  // Core refused or never answered: what passed here says nothing about the restore, so only problems stay.
  const checks: RestoreCheck[] = previewError ? [
    { label: "Restore check", tone: "bad", detail: previewError },
    ...compatibilityChecks.filter((c) => c.tone !== "ok"),
  ] : [
    {
      label: "Backup contents",
      pending: checking,
      tone: preview && !unchecked ? "ok" : "warn",
      detail: checking
        ? "Checking the backup's files…"
        : !preview
          ? "Not checked yet."
          : unchecked
            ? unchecked.message
            : manifest
              ? `${disks.length} ${disks.length === 1 ? "disk" : "disks"}, ${point.consistency}.`
              : "The backup's files are all there.",
    },
    ...compatibilityChecks,
    ...(canReadFiles ? [{
      label: "Test restore",
      tone: verification.status === "verified" ? "ok" as const : verification.status === "failed" ? "warn" as const : "info" as const,
      detail: verification.detail,
    }] : []),
  ];

  return (
    <>
      <Modal
        opened={opened}
        onClose={locked && !sent ? () => {} : onClose}
        size={840}
        yOffset="6dvh"
        radius="lg"
        padding={0}
        title={verifyPreset ? "Test restore" : "Restore VM from backup"}
        closeButtonProps={{ "aria-label": "Close", disabled: locked && !sent }}
        closeOnClickOutside={!locked || sent}
        closeOnEscape={!locked || sent}
        classNames={{ content: "rw-root", header: "rw-head", title: "rw-title", body: "rw-body" }}
      >
        <div className="rw-point">
          <div>
            <p>
              {sourceName}, captured {formatDate(point.captured_at)} ({relativeTime(point.captured_at)}) in{" "}
              {repo?.name || point.repository_id}
            </p>
            <div className="rw-badges">
              <Badge size="xs" variant="light" color="nexBlue">
                {point.backup_type === "incremental" ? "Incremental (CBT)" : "Full"}
              </Badge>
              <Badge size="xs" variant="light" color="gray">
                {point.consistency}
              </Badge>
              {point.size_bytes ? (
                <Badge size="xs" variant="light" color="teal">
                  {formatBytes(point.size_bytes)} backup
                </Badge>
              ) : null}
            </div>
          </div>
          <ol className="rw-steps" aria-hidden="true">
            {[0, 1, 2].map((i) => <li key={i} data-on={i <= step || undefined} />)}
          </ol>
        </div>

        <Timeline
          capturedAt={point.captured_at}
          replace={mode === "replace"}
          original={originalVM?.name}
          copy={targetName}
          copyNote={preview?.mode === "copy" ? "copy, stopped" : "restored, stopped"}
          sent={sent}
        />

        {sent ? (
          <div className="rw-sent" role="status">
            <Glyph tone="ok" size={72} />
            <h3>Restore requested</h3>
            <p>
              Nex Core is {mode === "replace" ? "replacing the disks of" : "restoring"} {targetName} on{" "}
              {selectedHost?.hostname || restoreHost}. Follow it in Activity.
            </p>
          </div>
        ) : (
          <>
            <div className="rw-stage" key={step}>
              <h3 ref={heading} tabIndex={-1}>
                <span className="rw-sr">Step {step + 1} of {LAST_STEP + 1}. </span>
                {step === 0
                  ? "How do you want it back?"
                  : step === 1
                    ? mode === "replace" ? "Where do the disks go?" : "Where should it live?"
                    : verifyPreset ? "Ready to test this backup?" : "Ready to restore?"}
              </h3>

              {step === 0 && (
                <>
                  {verifyPreset && (
                    <InlineAlert
                      tone="info"
                      icon={<IconProtected size={16} />}
                      title="This test restores the VM"
                    >
                      Nex Core checks the backup and leaves the VM stopped. The VM can reclaim its ID
                      and rejoin matching policies. Review autostart and network settings before restoring.
                    </InlineAlert>
                  )}
                  <Tiles
                    label="Restore mode"
                    className="rw-modes"
                    value={mode}
                    disabled={locked}
                    onChange={handleModeChange}
                    options={modeOptions}
                  />
                  {mode === "new" ? (
                    <TextInput
                      maw={420}
                      label="Restored VM name"
                      placeholder={sourceName}
                      maxLength={100}
                      value={restoreName}
                      disabled={locked}
                      onChange={(e) => {
                        setTyping(true);
                        setRestoreName(e.currentTarget.value);
                      }}
                      onBlur={() => setTyping(false)}
                      description="Leave blank to use the name in the backup."
                    />
                  ) : originalVM ? (
                    <InlineAlert tone="error" title="Destructive overwrite restore">
                      Replacing <strong>{originalVM.name}</strong> overwrites its disks and settings with this backup
                      from {formatDate(point.captured_at)}. Any changes made after that capture will be
                      lost. You will be asked to type the exact VM name to confirm.
                    </InlineAlert>
                  ) : null}
                  {preview && (
                    <Text size="sm" aria-live="polite">
                      {preview.mode === "foreign" ? "From another cluster" :
                        preview.mode === "copy" ? "Restores a copy" :
                        preview.mode === "replace" ? "Replaces the original VM" : "Restores the original VM"}
                      {" · "}{preview.name} · {preview.original_id ? "Keeps its ID" : "Gets a new ID"}
                    </Text>
                  )}
                </>
              )}

              {step === 1 && (
                <div className="rw-where">
                  <div>
                    <h4>{mode === "replace" ? "Host" : "Target host"}</h4>
                    {mode === "replace" ? (
                      <p className="rw-locked">
                        <IconHosts size={16} aria-hidden="true" />
                        <strong>{selectedHost?.hostname || restoreHost}</strong>
                        A replace runs on the VM's own host.
                      </p>
                    ) : (
                      <Tiles
                        label="Target host"
                        value={restoreHost}
                        disabled={locked}
                        onChange={handleHostChange}
                        options={hostOptions}
                      />
                    )}
                  </div>
                  <div>
                    <h4>Destination VM storage</h4>
                    <StorageTiles
                      label="Destination VM storage"
                      value={restoreStorage}
                      disabled={locked}
                      onChange={(id) => {
                        automaticStorage.current = false;
                        setRestoreStorage(id);
                      }}
                      options={storageOptions.map((s) => {
                        const own = s.zfs_host_access?.find((a) => a.host_id === restoreHost);
                        return {
                          value: s.id,
                          name: s.name,
                          kind: (s.kind || "local").toUpperCase(),
                          shared: Boolean(s.capabilities?.shared),
                          free: own?.available_bytes ?? s.access?.available_bytes,
                          total: own?.total_bytes ?? s.access?.total_bytes,
                          note: storageNoteFor(s),
                        };
                      })}
                      incoming={diskBytes || (point.size_bytes ?? 0)}
                      error={storageIssue || undefined}
                      description="Nex Core checks that this storage can hold the backed-up disks before writing."
                    />
                  </div>
                </div>
              )}

              {step === LAST_STEP && (
                <>
                  {isUncertain && (
                    <InlineAlert tone="warn" title="Not sure the restore started">
                      The reply to the last restore request was lost. Retrying is safe and never starts a
                      second restore, or check Activity.
                    </InlineAlert>
                  )}
                  <div className="rw-review">
                    <div>
                      <h4>Checks</h4>
                      <ReadyChecks checks={checks} />
                    </div>
                    <div>
                      <h4>What comes back</h4>
                      <div className="rw-map">
                        <p>
                          <code>vm</code>
                          <span>{targetName}</span>
                          <span className="rw-map-to">on {selectedHost?.hostname || restoreHost}</span>
                        </p>
                        {preview && <p className="rw-map-note">{preview.original_id ? "Recorded ID" : "New ID"} · {preview.vm_id}</p>}
                        {manifestLoading ? (
                          <p>
                            <Loader size="xs" color="nexBlue" />
                            <span>Reading disk details…</span>
                          </p>
                        ) : disks.length > 0 ? (
                          disks.map((d, i) => (
                            <p key={d.target}>
                              <code>{d.target}</code>
                              <span>{manifest?.captured_spec?.disks?.[i] ? `${manifest.captured_spec.disks[i].size_gib} GiB` : ""}</span>
                              <span className="rw-map-to">to {selectedStorage?.name || "storage"}</span>
                            </p>
                          ))
                        ) : (
                          <p className="rw-map-note">
                            All disks go to {selectedStorage?.name || "the selected storage"}.
                          </p>
                        )}
                        {preview?.adapters?.map(({ recorded, target_name, target_mac, match }, i) => (
                          <p key={i}>
                            <code>{target_mac || recorded.mac}</code>
                            <span>{recorded.model}{recorded.mtu ? ` · MTU ${recorded.mtu}` : ""}</span>
                            <span className="rw-map-to">{match === "unavailable" ? "Left out" : target_name || "Left out"}</span>
                            {target_mac && target_mac !== recorded.mac && <span>Recorded MAC · {recorded.mac}</span>}
                          </p>
                        ))}
                        {preview?.media_id && <p>Disc · {data.media.find((m) => m.id === preview.media_id)?.name || preview.media_id}</p>}
                        {preview?.drivers_media_id && <p>Driver disc · {data.media.find((m) => m.id === preview.drivers_media_id)?.name || preview.drivers_media_id}</p>}
                        {preview?.devices?.length ? <p>Devices · {preview.devices.join(", ")}</p> : null}
                        {preview?.policies?.length ? (
                          <p>Recorded policies · {preview.policies.join(", ")}. The VM rejoins matching policies where allowed.</p>
                        ) : null}
                        <p className="rw-map-note">
                          {manifest?.captured_spec?.cpu
                            ? `${manifest.captured_spec.cpu.count} vCPU · ${manifest.captured_spec.memory?.size_mib ?? "?"} MiB RAM. `
                            : ""}
                          The VM comes back <strong>stopped</strong>. Check the disks and adapters before starting it.
                          {preview && (preview.autostart ? " Autostart is on. The VM can start when the host restarts." : " Autostart is off.")}
                        </p>
                      </div>
                    </div>
                  </div>

                  {Array.from(questions.values(), (network) => {
                    const choice = networkMap[network.id];
                    return (
                      <NativeSelect
                        key={network.id}
                        label={`Network ${network.name || network.id} from the backup`}
                        disabled={locked || reviewing}
                        value={choice && "network_id" in choice ? choice.network_id : ""}
                        data={[
                          { value: "", label: "Leave out these adapters" },
                          ...(network.choices ?? []).map(({ id, name }) => ({ value: id, label: name })),
                        ]}
                        onChange={(event) => {
                          const id = event.currentTarget.value;
                          setNetworkMap((prev) => ({ ...prev, [network.id]: id ? { network_id: id } : { skip: true } }));
                        }}
                      />
                    );
                  })}
                  {preview && preview.source_cluster_id !== cluster.id && (
                    <InlineAlert tone="warn" title={`From another cluster · ${preview.source_cluster_id}`}>
                      {preview.latest_backup_at && `Last backup on that cluster · ${formatDate(preview.latest_backup_at)}. `}
                      Check that the other VM is off before starting this one.
                    </InlineAlert>
                  )}
                  <RestoreAdvisories items={preview?.advisories} />
                  {error && <InlineAlert tone="error">{error}</InlineAlert>}

                  <div className="rw-go">
                    {isUncertain ? (
                      <Button
                        size="md"
                        leftSection={<IconRestore size={18} />}
                        loading={submitting}
                        disabled={Boolean(blocker) || submitting}
                        onClick={() => void executeRestore()}
                      >
                        Retry restore
                      </Button>
                    ) : mode === "replace" ? (
                      <Button
                        size="md"
                        color="red"
                        leftSection={<IconRestore size={18} />}
                        loading={submitting || reviewing}
                        disabled={Boolean(blocker) || submitting || reviewing}
                        onClick={() => void openReplaceReview()}
                      >
                        Replace original VM…
                      </Button>
                    ) : (
                      <>
                        <HoldButton
                          disabled={Boolean(blocker)}
                          busy={submitting}
                          instant={instant}
                          onDone={() => void executeRestore()}
                        >
                          {instant
                            ? verifyPreset ? "Start test restore" : "Restore as new"
                            : verifyPreset ? "Hold to start test restore" : "Hold to restore"}
                        </HoldButton>
                        {!instant && (
                          <Button
                            variant="subtle"
                            size="compact-sm"
                            disabled={Boolean(blocker) || submitting}
                            onClick={() => void executeRestore()}
                          >
                            Restore without holding
                          </Button>
                        )}
                      </>
                    )}
                    <p>
                      {isUncertain
                        ? ""
                        : mode === "replace"
                          ? "You type the VM's exact name to confirm."
                          : "Nothing changes until you start the restore."}
                    </p>
                  </div>
                </>
              )}
            </div>

            <footer className="rw-foot" data-last={step === LAST_STEP || undefined}>
              <p role="status">{blocker && blockerStep <= step ? blocker : ""}</p>
              {previewError && blocker === previewError && blockerStep <= step && (
                <Button variant="light" leftSection={<IconRefresh size={16} />} onClick={retryPreview}>Check again</Button>
              )}
              {step === 0 || isUncertain ? (
                <Button variant="default" onClick={onClose} disabled={locked}>
                  Cancel
                </Button>
              ) : (
                <Button
                  variant="default"
                  leftSection={<IconArrowLeft size={16} />}
                  onClick={() => goTo(step - 1)}
                  disabled={locked}
                >
                  Back
                </Button>
              )}
              {step < LAST_STEP && (
                <Button
                  rightSection={<IconArrowRight size={16} />}
                  disabled={blockerStep === step}
                  onClick={() => goTo(step + 1)}
                >
                  Continue
                </Button>
              )}
            </footer>
          </>
        )}
      </Modal>

      <ConfirmModal
        opened={Boolean(replaceReview)}
        onClose={() => setReplaceReview(null)}
        onConfirm={executeRestore}
        title={`Replace ${replaceReview?.name || "VM"} from backup?`}
        description={
          <>
            This replaces the disks and settings of <strong>{replaceReview?.name}</strong> with the recovery point
            captured on {formatDate(point.captured_at)}. Changes written since then are permanently
            lost.
          </>
        }
        targetName={replaceReview?.name || ""}
        targetNoun="original VM"
        confirmLabel="Replace original VM"
        confirmColor="red"
        busy={submitting}
        disabled={Boolean(blocker) || replaceReview?.target !== replaceTarget}
        error={replaceReview && replaceReview.target !== replaceTarget ? "The VM or its placement changed. Review the restore again." : error}
      >
        {replaceReview && replaceReview.snapshots.length === 0 && (
          <Text size="sm">This VM has no snapshots.</Text>
        )}
        {replaceReview && replaceReview.snapshots.length > 0 && (
          <Box>
            <Text size="sm" fw={600}>
              These snapshots will be deleted ({replaceReview.snapshots.length}):
            </Text>
            <Box component="ul" my={4} pl="md">
              {replaceReview.snapshots.map((snap) => (
                <Text component="li" size="sm" key={snap.id}>
                  {snap.name} · {formatDate(snap.created_at)}
                </Text>
              ))}
            </Box>
          </Box>
        )}
      </ConfirmModal>
    </>
  );
}
