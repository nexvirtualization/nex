// SPDX-License-Identifier: AGPL-3.0-only
// Activity page: Live Tasks with transfer/backup/migration/convergence meters,
// Audit History with cursor pagination, and Guided VM Recovery.
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ActionIcon,
  Anchor,
  Badge,
  Box,
  Button,
  Card,
  Checkbox,
  Code,
  Divider,
  Group,
  Loader,
  Modal,
  Paper,
  Progress,
  Radio,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Stepper,
  Table,
  Tabs,
  Text,
  TextInput,
  Title,
  Tooltip,
  UnstyledButton,
} from "@mantine/core";
import {
  IconAccount,
  IconActivity,
  IconClose,
  IconHosts,
  IconIso,
  IconLogs,
  IconMigrate,
  IconProtected,
  IconRecovery,
  IconRefresh,
  IconSearch,
  IconSettings,
  IconShow,
  IconSite,
  IconStop,
  IconUpload,
  IconWarning,
} from "../../../icons";
import {
  ConfirmModal,
  EmptyOrStaleState,
  InlineAlert,
  KpiCard,
  StatusBadge,
  statusTone,
  type ControllerPageProps,
} from "../..";
import { allows, clusterPlace, refusal } from "../../../access";
import {
  backupCreationKinds,
  backupOutcome,
  backupPhaseTimes,
  backupProgressLabel,
  backupRunKinds,
  progressPercent,
  type BackupProgress,
} from "../../../backup-types";
import { convergenceLive } from "../../../cluster-convergence";
import { unfinished } from "../../../dock";
import {
  errorMessage,
  formatBytes as formatBytesBase,
  formatDate,
  formatNetworkRate,
  formatTimeLeft,
} from "../../format";
import { diskMigrationCards, freshRate } from "../../task-notifications-model";
import { ADOPTED_OUTCOME_PREFIX, scheduledBackupClusters, useLiveBackupProgress } from "../../useLiveBackupProgress";
import { readPaginationMeta } from "../../../inventory-data";
import { draftCluster, reopenDraft } from "../../../vm-draft";
import {
  auditLabel,
  capitalize,
  crossSiteStageLabel,
  detachedDiskNote,
  heldRequestID,
  migrationStageLabel,
  relativeTime,
  statusLabel,
  taskLabel,
  taskTitle,
  taskTarget,
} from "../../../labels";
import type {
  API,
  Audit,
  Cluster,
  ClusterConvergence,
  Data,
  Host,
  ISODownloadProgress,
  Operation,
  RecoveryChoice,
  RecoveryDiscovery,
  RecoveryJob,
  RecoveryJobVM,
  RecoveryPlan,
  RecoveryPreflight,
  RecoveryPreflightVM,
  RecoveryReport,
  RecoveryRepository,
  RecoveryVM,
} from "../../../types";
import { emptyRecord, recoveryStorage, usableRecord, usableStorageIDs } from "./recovery-model";

type ActivityTab = "tasks" | "audit" | "recovery";

const noClusters: string[] = [];
type TaskFilter = "All" | "Active" | "Succeeded" | "Failed";
type RecoveryStep = "storage" | "vms" | "review" | "progress";

type RecoveryChoices = {
  hostIDs: Record<string, string>;
  networkMap: Record<string, string>;
  allowUnrecorded: string[];
  settlements: Record<string, "pivoted" | "not_pivoted">;
  start: boolean;
};

type MigrationRecord = NonNullable<
  NonNullable<NonNullable<Host["inventory"]>["managed"]>["cluster_vm_migrations"]
>[number];

type CrossSiteRecord = NonNullable<
  NonNullable<NonNullable<Host["inventory"]>["managed"]>["cluster_vm_cross_site"]
>[number];

const ACTIVITY_PAGE_SIZE = 50;
const MEMORY_NOTE =
  "Recovery cannot bring back the memory of a VM that was running; check the guest's data after it starts.";

const NO_CHOICES: RecoveryChoices = {
  hostIDs: {},
  networkMap: {},
  allowUnrecorded: [],
  settlements: {},
  start: true,
};

const CONVERGENCE_PHASES: Record<ClusterConvergence["phase"], string> = {
  storage: "Storage",
  networks: "Networks",
  media: "Shared ISOs",
  complete: "Complete",
};

const TASK_PROGRESS_TEXT: Record<string, string> = {
  queued: "Waiting to be sent",
  pending: "Running on the host",
  running: "Running on the host",
  dispatched: "Waiting for the host's result",
};

const RECORD_TEXT: Record<RecoveryRepository["record"], string> = {
  ok: "Recovery record found",
  stale: "Stale record",
  missing: "No record",
  corrupt: "Damaged record",
  incompatible: "Incompatible record",
  unreachable: "Not reachable",
};

const RECOVERY_VM_TEXT: Record<RecoveryVM["status"], string> = {
  ready: "Ready",
  blocked: "Blocked",
  unknown: "Unknown",
  recovered: "Already here",
};

const STAGE_TEXT: Record<RecoveryJobVM["stage"], string> = {
  pending: "Waiting",
  "ownership-recorded": "Ownership recorded",
  imported: "Imported, stopped",
  starting: "Starting",
  started: "Started",
  "left-stopped": "Left stopped",
  failed: "Failed",
  cancelled: "Cancelled",
};

const LAST_KNOWN_TEXT = "Last observation only; current activity is unknown until the host reports again.";

const formatBytes = (bytes: number) => formatBytesBase(bytes, "0 B");

function formatTransferSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  return bytes >= 1024 ** 3 ? formatBytes(bytes) : `${(bytes / 1024 ** 2).toFixed(1)} MiB`;
}

function formatRate(bytesPerSecond?: number): string {
  if (!bytesPerSecond || !Number.isFinite(bytesPerSecond) || bytesPerSecond <= 0) return "";
  return `${formatBytes(bytesPerSecond)}/s`;
}

function humanizeEventSource(source: string): { label: string; full: string; isHash: boolean } {
  const trimmed = source.trim();
  if (/^(?:sha256:)?[0-9a-f]{24,}$/i.test(trimmed)) {
    return { label: `${trimmed.slice(0, 10)}…${trimmed.slice(-6)}`, full: trimmed, isHash: true };
  }
  if (/\b[0-9a-f]{24,}\b/i.test(trimmed)) {
    const label = trimmed.replace(/\b([0-9a-f]{8})[0-9a-f]{10,}([0-9a-f]{6})\b/gi, "$1…$2");
    return { label, full: trimmed, isHash: true };
  }
  return { label: source, full: source, isHash: false };
}

function auditTarget(entry: Audit, data: Data): { target: string; check?: string } {
  const [hostID, check] = entry.resource_id.split("/");
  const target =
    data.hosts.find((h) => h.id === hostID)?.hostname ||
    data.vms.find((v) => v.id === entry.resource_id)?.name ||
    data.clusters.find((c) => c.id === entry.resource_id)?.name ||
    data.sites.find((s) => s.id === entry.resource_id)?.name ||
    entry.resource_id;
  return { target, check };
}

function normalizeTab(raw: string | null): ActivityTab {
  if (raw === "audit") return "audit";
  if (raw === "recovery") return "recovery";
  return "tasks";
}

function selectableVM(vm: RecoveryVM): boolean {
  return vm.status === "ready" || vm.status === "recovered";
}

function stillSelectable(ids: string[], vms: RecoveryVM[]): string[] {
  return ids.filter((id) => vms.some((vm) => vm.vm_id === id && selectableVM(vm)));
}

function buildRecoveryPlan(
  storageIDs: string[],
  vmIDs: string[],
  vms: RecoveryVM[],
  choices: RecoveryChoices,
): RecoveryPlan {
  const picked = new Set(vmIDs);
  const networkIDs = new Set(
    vms
      .filter((vm) => picked.has(vm.vm_id))
      .flatMap((vm) => (vm.networks || []).map((network) => network.id)),
  );
  const plan: RecoveryPlan = {
    storage_ids: storageIDs,
    vms: vmIDs.map((vm_id) =>
      choices.hostIDs[vm_id] ? { vm_id, host_id: choices.hostIDs[vm_id] } : { vm_id },
    ),
    start: choices.start,
  };
  const networkMap = Object.entries(choices.networkMap).filter(([id]) => networkIDs.has(id));
  if (networkMap.length) plan.network_map = Object.fromEntries(networkMap);
  const allow = choices.allowUnrecorded.filter((id) => picked.has(id));
  if (allow.length) plan.allow_unrecorded_volumes = allow;
  const settled = Object.entries(choices.settlements).filter(([id]) => picked.has(id));
  if (settled.length) plan.snapshot_settlements = Object.fromEntries(settled);
  return plan;
}

function buildRecoveryBody(
  plan: RecoveryPlan,
  preflight: RecoveryPreflight,
  confirmation: string,
  acknowledged: boolean,
) {
  const confirmed = preflight.confirmation_required && acknowledged;
  return {
    confirmation,
    ...plan,
    hosts_powered_off: confirmed,
    powered_off_hosts: confirmed ? [...preflight.powered_off_hosts].sort() : [],
  };
}

function reviewReady(preflight: RecoveryPreflight | null): boolean {
  return Boolean(
    preflight?.ready && preflight.vms.length > 0 && preflight.vms.every((vm) => vm.ready),
  );
}

function jobSummary(job: RecoveryJob): string {
  const count = (stages: RecoveryJobVM["stage"][]) =>
    job.vms.filter((vm) => stages.includes(vm.stage)).length;
  const recovered = count(["imported", "started", "left-stopped"]);
  const failed = count(["failed"]);
  const cancelled = count(["cancelled"]);
  const parts = [
    `${recovered} of ${job.vms.length} VM${job.vms.length === 1 ? "" : "s"} recovered${job.state === "running" ? " so far" : ""}`,
  ];
  if (failed) parts.push(`${failed} failed`);
  if (cancelled) parts.push(`${cancelled} cancelled`);
  return parts.join(", ");
}

function unansweredError(err: unknown): boolean {
  return err instanceof Error && "status" in err && (err as { status?: number }).status === 504;
}

function readHeld(key: string): { id: string; signature: string } {
  try {
    const stored = JSON.parse(sessionStorage.getItem(key) || "null") as {
      id?: unknown;
      signature?: unknown;
    } | null;
    if (typeof stored?.id === "string" && typeof stored?.signature === "string") {
      return { id: stored.id, signature: stored.signature };
    }
  } catch {
    // Ignore storage unavailability.
  }
  return { id: "", signature: "" };
}

function writeHeld(key: string, held: { id: string; signature: string }): void {
  try {
    if (held.id) sessionStorage.setItem(key, JSON.stringify(held));
    else sessionStorage.removeItem(key);
  } catch {
    // Ignore storage unavailability.
  }
}

type GuidedRecoveryPanelProps = {
  api: API;
  cluster: Cluster;
  data: Data;
  canReadConfig: boolean;
  canRecover: boolean;
  onNotify: ControllerPageProps["onNotify"];
  onNavigate: ControllerPageProps["onNavigate"];
};

function GuidedRecoveryPanel({
  api,
  cluster,
  data,
  canReadConfig,
  canRecover,
  onNotify,
  onNavigate,
}: GuidedRecoveryPanelProps) {
  const apiRef = useRef(api);
  apiRef.current = api;

  const base = `clusters/${encodeURIComponent(cluster.id)}/recovery`;
  const reqStorageKey = `nex.recovery.${cluster.id}.request`;
  const cancelStorageKey = `nex.recovery.${cluster.id}.cancel`;
  const heldRecoveryRef = useRef(readHeld(reqStorageKey));
  const heldCancelRef = useRef(readHeld(cancelStorageKey));

  const [report, setReport] = useState<RecoveryReport | null>(null);
  const [loadError, setLoadError] = useState("");
  const [silent, setSilent] = useState(false);
  const [step, setStep] = useState<RecoveryStep>("storage");
  const [repositories, setRepositories] = useState<RecoveryRepository[] | null>(null);
  const [vms, setVMs] = useState<RecoveryVM[]>([]);
  const [storageIDs, setStorageIDs] = useState<string[]>([]);
  const [selectedVMIDs, setSelectedVMIDs] = useState<string[]>([]);
  const [choices, setChoices] = useState<RecoveryChoices>(NO_CHOICES);
  const [finding, setFinding] = useState(false);
  const [findError, setFindError] = useState("");
  const [preflight, setPreflight] = useState<RecoveryPreflight | null>(null);
  const [preflightError, setPreflightError] = useState("");
  const [checking, setChecking] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [hostsOffAck, setHostsOffAck] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState("");
  const [pendingID, setPendingID] = useState("");
  const [pendingOp, setPendingOp] = useState<Operation | null>(null);
  const [cancelBusy, setCancelBusy] = useState(false);
  const [cancelError, setCancelError] = useState("");
  const scopeReads = useRef<AbortController | null>(null);
  const prevConfirmOpenRef = useRef(false);

  useEffect(() => {
    const reads = new AbortController();
    scopeReads.current = reads;
    return () => {
      reads.abort();
      scopeReads.current = null;
    };
  }, []);

  const loadReport = useCallback(async () => {
    const signal = scopeReads.current?.signal;
    if (!canReadConfig || !signal) return undefined;
    try {
      const next = await apiRef.current<RecoveryReport>(base, "GET", undefined, undefined, undefined, signal);
      if (signal.aborted) return undefined;
      setReport(next);
      setLoadError("");
      setSilent(false);
      return next;
    } catch (err) {
      if (signal.aborted) return undefined;
      setLoadError(errorMessage(err));
      if (unansweredError(err)) setSilent(true);
      return undefined;
    }
  }, [base, canReadConfig]);

  const discover = useCallback(
    async (ids: string[]) => {
      const signal = scopeReads.current?.signal;
      if (!canRecover || !signal) return undefined;
      setFinding(true);
      setFindError("");
      try {
        const res = await apiRef.current<{ discovery: RecoveryDiscovery }>(
          `${base}/discover`,
          "POST",
          ids.length ? { storage_ids: ids } : {},
          undefined,
          undefined,
          signal,
        );
        if (signal.aborted) return undefined;
        if (ids.length) setVMs(res.discovery.vms || []);
        else setRepositories(res.discovery.repositories || []);
        return res.discovery;
      } catch (err) {
        if (signal.aborted) return undefined;
        setFindError(errorMessage(err));
        if (unansweredError(err)) setSilent(true);
        return undefined;
      } finally {
        if (!signal.aborted) setFinding(false);
      }
    },
    [base, canRecover],
  );

  // Initial load on cluster mount.
  useEffect(() => {
    let active = true;
    void loadReport().then((next) => {
      if (!active || !next) return;
      if (next.recovery) {
        setStep("progress");
      } else if (canRecover) {
        setStep("storage");
        void discover([]).then((found) => {
          if (active && found) {
            setStorageIDs(usableStorageIDs(found.repositories || []));
          }
        });
      }
    });
    return () => {
      active = false;
    };
  }, [loadReport, discover, canRecover]);

  const job = useMemo(() => {
    const rec = report?.recovery || null;
    return !pendingID || rec?.id === pendingID ? rec : null;
  }, [report?.recovery, pendingID]);

  const refusalText = useMemo(() => {
    if (job || !pendingOp) return "";
    if (["failed", "cancelled", "needs_attention"].includes(pendingOp.status)) {
      return (
        pendingOp.error ||
        "Nex Core could not start recovery. Check Tasks before trying again."
      );
    }
    return "";
  }, [job, pendingOp]);

  const waiting =
    step === "progress" &&
    !refusalText &&
    (job?.state === "running" || (pendingID !== "" && job?.id !== pendingID));

  // Poll recovery progress while active.
  useEffect(() => {
    if (!waiting) return;
    const timer = window.setInterval(() => {
      if (document.visibilityState !== "visible") return;
      void loadReport();
      if (pendingOp && !job) {
        void apiRef
          .current<Operation[]>("operations")
          .then((ops) => {
            const match = ops.find((op) => op.id === pendingOp.id);
            if (match) setPendingOp(match);
          })
          .catch((err) => setLoadError(errorMessage(err)));
      }
    }, 3000);
    return () => window.clearInterval(timer);
  }, [waiting, loadReport, pendingOp, job]);

  const plan = useMemo(
    () => buildRecoveryPlan(storageIDs, selectedVMIDs, vms, choices),
    [storageIDs, selectedVMIDs, vms, choices],
  );
  const planKey = useMemo(() => JSON.stringify(plan), [plan]);

  // Run Core preflight whenever entering review or changing plan choices.
  useEffect(() => {
    setPreflight(null);
    if (step !== "review" || !canRecover) return;
    const reads = new AbortController();
    setChecking(true);
    setPreflightError("");
    void apiRef
      .current<{ preflight: RecoveryPreflight }>(`${base}/preflight`, "POST", plan, undefined, undefined, reads.signal)
      .then((res) => {
        if (!reads.signal.aborted) setPreflight(res.preflight);
      })
      .catch((err) => {
        if (!reads.signal.aborted) setPreflightError(errorMessage(err));
      })
      .finally(() => {
        if (!reads.signal.aborted) setChecking(false);
      });
    return () => reads.abort();
  }, [step, planKey, base, canRecover]);

  // Reset the acknowledgement only when the dialog opens.
  useEffect(() => {
    if (confirmOpen && !prevConfirmOpenRef.current) {
      setHostsOffAck(false);
      setSubmitError("");
    }
    prevConfirmOpenRef.current = confirmOpen;
  }, [confirmOpen]);

  const offHostsKey = (preflight?.powered_off_hosts || []).join("\n");
  useEffect(() => {
    setHostsOffAck(false);
  }, [offHostsKey]);

  const masterAway = silent || (report !== null && report.connection !== "fresh");

  if (!canReadConfig) {
    return (
      <EmptyOrStaleState
        variant="stale"
        title="Configuration read permission required"
        description={refusal("view recovery state for this cluster")}
      />
    );
  }

  const openStorageStep = async () => {
    setStep("storage");
    if (repositories) return;
    const found = await discover([]);
    if (found) {
      setStorageIDs(usableStorageIDs(found.repositories || []));
    }
  };

  const handleFindVMs = async () => {
    const found = await discover(storageIDs);
    if (!found) return;
    setSelectedVMIDs((found.vms || []).filter((v) => v.status === "ready").map((v) => v.vm_id));
    setStep("vms");
  };

  const handleCheckAgain = async () => {
    const found = await discover(storageIDs);
    if (found) {
      setSelectedVMIDs((cur) => stillSelectable(cur, found.vms || []));
    }
  };

  const handleRetryFailed = async (ids: string[]) => {
    const retained = job?.plan?.storage_ids || storageIDs;
    const retryIDs = ids.length ? ids : selectedVMIDs;
    setPendingOp(null);
    setPendingID("");
    setStorageIDs(retained);
    setChoices(NO_CHOICES);
    const found = await discover(retained);
    setSelectedVMIDs(stillSelectable(retryIDs, found?.vms || []));
    setStep("vms");
  };

  const handleConfirmSubmit = async () => {
    if (!canOpenConfirm || !preflight || submitting || (preflight.confirmation_required && !hostsOffAck)) return;
    const body = buildRecoveryBody(plan, preflight, cluster.name, hostsOffAck);
    const request_id = heldRequestID(heldRecoveryRef.current, JSON.stringify(body));
    writeHeld(reqStorageKey, heldRecoveryRef.current);
    setSubmitting(true);
    setSubmitError("");
    try {
      const accepted = await apiRef.current<{ operation: Operation }>(base, "POST", {
        request_id,
        ...body,
      });
      setPendingOp(accepted.operation);
      heldRecoveryRef.current = { id: "", signature: "" };
      writeHeld(reqStorageKey, heldRecoveryRef.current);
      setPendingID(request_id);
      setConfirmOpen(false);
      setStep("progress");
      onNotify(`VM recovery requested on ${cluster.name}.`, {
        operationID: accepted.operation?.id,
      });
      await loadReport();
    } catch (err) {
      setSubmitError(
        `${errorMessage(err)} Submitting again is safe; it never starts a second recovery.`,
      );
    } finally {
      setSubmitting(false);
    }
  };

  const handleCancelJob = async (current: RecoveryJob) => {
    setCancelBusy(true);
    setCancelError("");
    try {
      const request_id = heldRequestID(heldCancelRef.current, current.id);
      writeHeld(cancelStorageKey, heldCancelRef.current);
      await apiRef.current(`${base}/cancel`, "POST", {
        request_id,
        recovery_id: current.id,
      });
      heldCancelRef.current = { id: "", signature: "" };
      writeHeld(cancelStorageKey, heldCancelRef.current);
      onNotify("Recovery cancellation requested.");
    } catch (err) {
      setCancelError(errorMessage(err));
    } finally {
      setCancelBusy(false);
      await loadReport();
    }
  };

  const stepIndex =
    step === "storage" ? 0 : step === "vms" ? 1 : step === "review" ? 2 : 3;

  // A host of this cluster can share the name of the one to confirm.
  const offHosts = (preflight?.powered_off_hosts || []).map((name) =>
    preflight?.same_name_hosts?.includes(name) ? `another installation named ${name}` : name,
  );
  const canOpenConfirm = step === "review" && !masterAway && canReadConfig && canRecover &&
    reviewReady(preflight) && !checking && !preflightError;
  const masterHost = data.hosts.find((h) => h.id === cluster.master_host_id);

  return (
    <Stack gap="md">
      {loadError && !masterAway && (
        <EmptyOrStaleState
          variant="error"
          compact
          title="Could not ask the cluster master about recovery"
          description={loadError}
          actionLabel="Try again"
          onAction={() => void loadReport()}
        />
      )}

      {masterAway ? (
        <EmptyOrStaleState
          variant="stale"
          title="Cluster master is not answering"
          description="Guided recovery runs on the cluster master. Promote a surviving member first from Hosts & cluster, then continue recovery on the new master."
          actionLabel="Open Hosts & cluster"
          onAction={() => onNavigate("hosts", { cluster: cluster.id })}
        />
      ) : !report && !loadError ? (
        <EmptyOrStaleState
          variant="loading"
          compact
          title="Asking the cluster master about recovery…"
        />
      ) : (
        <Card className="nex-card" radius="md" padding="md">
          <Stack gap="md">
            <Group justify="space-between" align="center" wrap="wrap" gap="sm">
              <Box>
                <Text size="sm" fw={700}>
                  Guided VM recovery · {cluster.name}
                </Text>
                <Text size="xs" c="dimmed">
                  Cluster master: {masterHost?.hostname || cluster.master_host_id || "Unknown"} ·
                  Core owns discovery, validation, and recovery execution.
                </Text>
              </Box>
              <Button
                size="xs"
                variant="light"
                color="nexBlue"
                leftSection={<IconRefresh size={14} />}
                onClick={() => void loadReport()}
              >
                Refresh status
              </Button>
            </Group>

            <Box style={{ overflowX: "auto", maxWidth: "100%" }}>
              <Stepper
                active={stepIndex}
                size="xs"
                color="nexBlue"
                styles={{ steps: { flexWrap: "wrap", rowGap: 10 } }}
              >
                <Stepper.Step label="Storage" description="Pick repositories" />
                <Stepper.Step label="VMs" description="Choose VMs" />
                <Stepper.Step label="Review" description="Host checks" />
                <Stepper.Step label="Progress" description="Live recovery" />
              </Stepper>
            </Box>

            {!canRecover && step !== "progress" && (
              <InlineAlert tone="warn">
                {refusal("recover VMs on this cluster")}
              </InlineAlert>
            )}

            {/* Step 1: Storage */}
            {step === "storage" && canRecover && (
              <Stack gap="sm">
                <Text size="xs" c="dimmed">
                  Recovery uses the data already on your storage. It never formats storage
                  and cannot bring back the memory of a VM that was running. Applications are
                  recreated from Backups.
                </Text>
                <Text size="xs" c="dimmed">
                  A VM whose disks were inside a machine that is gone, or on the system storage of
                  a host that was erased, cannot be recovered here. Restore it from Backups.
                </Text>
                {findError && (
                  <InlineAlert tone="error">{findError}</InlineAlert>
                )}
                {repositories === null ? (
                  !findError && (
                    <EmptyOrStaleState
                      variant="loading"
                      compact
                      title="Looking for storage with a recovery record…"
                    />
                  )
                ) : repositories.length === 0 ? (
                  <EmptyOrStaleState
                    variant="empty"
                    compact
                    title="No storage with a recovery record"
                    description="Register the storage that holds your VMs first (Storage → Import existing data), then return here."
                    actionLabel="Open Storage"
                    onAction={() => onNavigate("storage", { cluster: cluster.id })}
                  />
                ) : (
                  <>
                    <Stack gap="xs">
                      {recoveryStorage(repositories).map((storage) => {
                        const hostsID = `recovery-storage-${storage.id}`;
                        return (
                          <Paper
                            key={storage.id}
                            p="sm"
                            radius="md"
                            className="nex-subtle-box"
                          >
                            <Checkbox
                              checked={storageIDs.includes(storage.id)}
                              disabled={storage.usableHosts === 0}
                              aria-describedby={hostsID}
                              onChange={() =>
                                setStorageIDs((cur) =>
                                  cur.includes(storage.id)
                                    ? cur.filter((id) => id !== storage.id)
                                    : [...cur, storage.id],
                                )
                              }
                              label={
                                <Group gap="xs" wrap="wrap">
                                  <Text size="sm" fw={600}>
                                    {storage.name}
                                  </Text>
                                  <Badge size="xs" variant="light" color="gray">
                                    {storage.kind}
                                  </Badge>
                                </Group>
                              }
                            />
                            <Stack id={hostsID} gap="xs" pl={32} mt={4}>
                              {storage.hosts.length > 1 && (
                                <Text size="xs" c="dimmed">
                                  {`${storage.usableHosts ? "Selecting it includes every host below. " : ""}${storage.usableHosts} of ${storage.hosts.length} hosts can be used now.`}
                                </Text>
                              )}
                              {storage.hosts.map((repo) => (
                                <Group
                                  key={`${repo.id}/${repo.host_id ?? ""}`}
                                  justify="space-between"
                                  align="flex-start"
                                  wrap="wrap"
                                  gap="xs"
                                >
                                  <Stack gap={2}>
                                    <Group gap="xs" wrap="wrap">
                                      {(repo.host_name || repo.host_id) && (
                                        <Text size="xs">
                                          On {repo.host_name || repo.host_id}
                                        </Text>
                                      )}
                                      {usableRecord(repo) && (
                                        <Text size="xs" c="dimmed">
                                          {`${repo.vms} to recover · ${repo.recorded_vms} in the record`}
                                        </Text>
                                      )}
                                    </Group>
                                    {repo.detail && (
                                      <Text size="xs" c={usableRecord(repo) ? "dimmed" : "red"}>
                                        {repo.detail}
                                      </Text>
                                    )}
                                    {(repo.written_at || repo.source_cluster_id) && (
                                      <Text size="11px" c="dimmed">
                                        {repo.written_at
                                          ? `Record written ${formatDate(repo.written_at)}`
                                          : ""}
                                        {repo.written_at && repo.source_cluster_id ? " · " : ""}
                                        {repo.source_cluster_id
                                          ? `Cluster ${repo.source_cluster_id}`
                                          : ""}
                                      </Text>
                                    )}
                                  </Stack>
                                  <StatusBadge
                                    status={emptyRecord(repo) ? "neutral" : repo.record}
                                    label={
                                      repo.own_record
                                        ? "This cluster's own record"
                                        : emptyRecord(repo)
                                          ? "Nothing to recover"
                                          : RECORD_TEXT[repo.record]
                                    }
                                    size="xs"
                                  />
                                </Group>
                              ))}
                            </Stack>
                          </Paper>
                        );
                      })}
                    </Stack>
                    <Group justify="flex-end">
                      <Button
                        size="xs"
                        color="nexBlue"
                        loading={finding}
                        disabled={storageIDs.length === 0}
                        onClick={() => void handleFindVMs()}
                      >
                        Find VMs
                      </Button>
                    </Group>
                  </>
                )}
              </Stack>
            )}

            {/* Step 2: Select VMs */}
            {step === "vms" && (
              <Stack gap="sm">
                {findError && (
                  <InlineAlert tone="error">{findError}</InlineAlert>
                )}
                {vms.length === 0 ? (
                  <EmptyOrStaleState
                    variant="empty"
                    compact
                    title="No recoverable VMs found"
                    description="No recoverable VMs were found on the selected storage."
                  />
                ) : (
                  <Table.ScrollContainer minWidth={560}>
                    <Table className="nex-table" highlightOnHover verticalSpacing="xs">
                      <Table.Thead>
                        <Table.Tr>
                          <Table.Th w={36}>Select</Table.Th>
                          <Table.Th>VM</Table.Th>
                          <Table.Th>Former host</Table.Th>
                          <Table.Th>Status</Table.Th>
                          <Table.Th>Details</Table.Th>
                        </Table.Tr>
                      </Table.Thead>
                      <Table.Tbody>
                        {vms.map((vm) => (
                          <Table.Tr key={vm.vm_id}>
                            <Table.Td>
                              <Checkbox
                                aria-label={`Recover ${vm.name}`}
                                disabled={!selectableVM(vm)}
                                checked={selectedVMIDs.includes(vm.vm_id)}
                                onChange={() =>
                                  setSelectedVMIDs((cur) =>
                                    cur.includes(vm.vm_id)
                                      ? cur.filter((id) => id !== vm.vm_id)
                                      : [...cur, vm.vm_id],
                                  )
                                }
                              />
                            </Table.Td>
                            <Table.Td>
                              <Text size="xs" fw={600}>
                                {vm.name}
                              </Text>
                            </Table.Td>
                            <Table.Td>
                              <Text size="xs" ff="monospace">
                                {vm.former_host || "Unknown"}
                              </Text>
                            </Table.Td>
                            <Table.Td>
                              <StatusBadge
                                status={vm.status === "recovered" ? "in_progress" : vm.status}
                                label={RECOVERY_VM_TEXT[vm.status]}
                                size="xs"
                              />
                            </Table.Td>
                            <Table.Td>
                              <Stack gap={2}>
                                {vm.status === "recovered" && (
                                  <Text size="xs" c="dimmed">
                                    Already in this cluster and stopped; recovering it only starts
                                    it.
                                  </Text>
                                )}
                                {(vm.blockers || []).map((blocker) => (
                                  <Text key={blocker} size="xs" c="red">
                                    {blocker}
                                  </Text>
                                ))}
                                {vm.next_action && (
                                  <Text size="xs" c="dimmed">
                                    {vm.next_action}
                                  </Text>
                                )}
                              </Stack>
                            </Table.Td>
                          </Table.Tr>
                        ))}
                      </Table.Tbody>
                    </Table>
                  </Table.ScrollContainer>
                )}

                {vms.some((vm) => vm.owner_host_id) && (
                  <InlineAlert tone="warn">
                    These VMs belong to hosts of this cluster that are not answering. Power those
                    hosts off first so a VM cannot run twice.
                  </InlineAlert>
                )}

                <Group justify="space-between" wrap="wrap">
                  <Button size="xs" variant="default" disabled={finding} onClick={() => setStep("storage")}>
                    Back
                  </Button>
                  <Group gap="xs">
                    <Button
                      size="xs"
                      variant="light"
                      color="nexBlue"
                      loading={finding}
                      onClick={() => void handleCheckAgain()}
                    >
                      Check again
                    </Button>
                    <Button
                      size="xs"
                      color="nexBlue"
                      disabled={finding || selectedVMIDs.length === 0}
                      onClick={() => {
                        setPreflight(null);
                        setSubmitError("");
                        setStep("review");
                      }}
                    >
                      Review plan
                    </Button>
                  </Group>
                </Group>
              </Stack>
            )}

            {/* Step 3: Core Preflight Review */}
            {step === "review" && (
              <Stack gap="sm">
                {preflightError && (
                  <InlineAlert tone="error">{preflightError}</InlineAlert>
                )}
                {!preflight && !preflightError && (
                  <EmptyOrStaleState
                    variant="loading"
                    compact
                    title="Asking Nex Core to check the recovery plan…"
                  />
                )}
                {preflight && (
                  <Stack gap="xs">
                    {preflight.vms.map((vm: RecoveryPreflightVM) => {
                      const found = vms.find((item) => item.vm_id === vm.vm_id);
                      const failedChecks = (vm.checks || []).filter((c) => c.status !== "passed");
                      const hostChoices: RecoveryChoice[] = vm.host_choices || [];
                      return (
                        <Paper
                          key={vm.vm_id}
                          p="sm"
                          radius="md"
                          className="nex-subtle-box"
                        >
                          <Stack gap="xs">
                            <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                              <Group gap="xs">
                                <Text size="sm" fw={600}>
                                  {vm.name}
                                </Text>
                                {found?.former_host && (
                                  <Text size="xs" c="dimmed">
                                    {`was on ${found.former_host}${found.former_host_same_machine ? " (this machine, before it was reinstalled)" : ""}`}
                                  </Text>
                                )}
                              </Group>
                              <StatusBadge
                                status={vm.ready ? "ready" : "blocked"}
                                label={vm.ready ? "Ready" : "Blocked"}
                                size="xs"
                              />
                            </Group>

                            <Group gap="sm" align="center" wrap="wrap">
                              <Text
                                component={hostChoices.length > 1 ? "label" : "span"}
                                htmlFor={hostChoices.length > 1 ? `recovery-host-${vm.vm_id}` : undefined}
                                size="xs"
                                c="dimmed"
                              >
                                Recover onto:
                              </Text>
                              {hostChoices.length > 1 ? (
                                <Select
                                  id={`recovery-host-${vm.vm_id}`}
                                  size="xs"
                                  aria-label={`Target host for ${vm.name}`}
                                  data={hostChoices.map((h) => ({ value: h.id, label: h.name }))}
                                  value={choices.hostIDs[vm.vm_id] || vm.host_id || null}
                                  onChange={(val) => {
                                    if (!val) return;
                                    setChoices((cur) => ({
                                      ...cur,
                                      hostIDs: { ...cur.hostIDs, [vm.vm_id]: val },
                                    }));
                                  }}
                                />
                              ) : (
                                <Text size="xs" fw={600}>
                                  {vm.host_name || vm.host_id || "No host chosen"}
                                </Text>
                              )}
                            </Group>

                            {(vm.networks || []).length > 0 && (
                              <Stack gap={6}>
                                {(vm.networks || []).map((net) => {
                                  const netChoices = net.choices || [];
                                  const current = choices.networkMap[net.id] || net.mapped_to || "";
                                  return (
                                    <Group key={net.id} gap="xs" align="center" wrap="wrap">
                                      <Text
                                        component="label"
                                        htmlFor={`recovery-net-${vm.vm_id}-${net.id}`}
                                        size="xs"
                                        c="dimmed"
                                      >
                                        Network <Code fz="xs">{net.name}</Code> →
                                      </Text>
                                      <Select
                                        id={`recovery-net-${vm.vm_id}-${net.id}`}
                                        size="xs"
                                        placeholder="Choose a network"
                                        aria-label={`Network for ${net.name}`}
                                        data={netChoices.map((c) => ({ value: c.id, label: c.name }))}
                                        value={current || null}
                                        onChange={(val) => {
                                          if (!val) return;
                                          setChoices((cur) => ({
                                            ...cur,
                                            networkMap: { ...cur.networkMap, [net.id]: val },
                                          }));
                                        }}
                                      />
                                    </Group>
                                  );
                                })}
                              </Stack>
                            )}

                            {(found?.unrecorded_volumes || []).length > 0 && (
                              <Checkbox
                                size="xs"
                                checked={choices.allowUnrecorded.includes(vm.vm_id)}
                                onChange={() =>
                                  setChoices((cur) => ({
                                    ...cur,
                                    allowUnrecorded: cur.allowUnrecorded.includes(vm.vm_id)
                                      ? cur.allowUnrecorded.filter((v) => v !== vm.vm_id)
                                      : [...cur.allowUnrecorded, vm.vm_id],
                                  }))
                                }
                                label={`Leave unrecorded volumes where they are: ${found!.unrecorded_volumes!.join(", ")}`}
                              />
                            )}

                            {found?.needs_snapshot_settlement && (
                              <Radio.Group
                                size="xs"
                                label="A snapshot delete was in progress when the host was lost"
                                value={choices.settlements[vm.vm_id] || ""}
                                onChange={(val) => {
                                  if (val !== "pivoted" && val !== "not_pivoted") return;
                                  setChoices((cur) => ({
                                    ...cur,
                                    settlements: { ...cur.settlements, [vm.vm_id]: val },
                                  }));
                                }}
                              >
                                <Stack gap={4} mt={4}>
                                  <Radio value="pivoted" label="The snapshot delete had finished" />
                                  <Radio
                                    value="not_pivoted"
                                    label="The snapshot delete had not finished"
                                  />
                                </Stack>
                              </Radio.Group>
                            )}

                            {failedChecks.map((check) => (
                              <Text
                                key={check.name}
                                size="xs"
                                c={check.status === "warning" ? "orange" : "red"}
                              >
                                {check.name}
                                {check.detail ? `: ${check.detail}` : ""}
                              </Text>
                            ))}

                            {(vm.blockers || []).map((blocker) => (
                              <Text key={blocker} size="xs" c="red">
                                {blocker}
                              </Text>
                            ))}
                          </Stack>
                        </Paper>
                      );
                    })}

                    <Checkbox
                      size="xs"
                      checked={choices.start}
                      onChange={(e) => {
                        const checked = e.currentTarget.checked;
                        setChoices((cur) => ({ ...cur, start: checked }));
                      }}
                      label="Start VMs after recovery"
                    />

                    {preflight.confirmation_required && (
                      <InlineAlert tone="warn" title="Confirm original hosts are powered off">
                        <Text size="xs">
                          Nex never powers a host off automatically.{" "}
                          {offHosts.length > 0
                            ? `Power off ${offHosts.join(", ")} yourself and keep ${offHosts.length === 1 ? "it" : "them"} off: if one is still running, a VM could run twice.`
                            : "Ensure the original hosts of these VMs are powered off before recovering."}
                        </Text>
                      </InlineAlert>
                    )}

                    <Text size="xs" c="dimmed">
                      Recovery uses the data already on your storage and does not format it.{" "}
                      {MEMORY_NOTE}
                    </Text>
                  </Stack>
                )}

                <Group justify="space-between" wrap="wrap">
                  <Button
                    size="xs"
                    variant="default"
                    disabled={submitting}
                    onClick={() => setStep("vms")}
                  >
                    Back
                  </Button>
                  <Button
                    size="xs"
                    color="nexBlue"
                    loading={checking}
                    disabled={!canOpenConfirm}
                    onClick={() => setConfirmOpen(true)}
                  >
                    Recover VMs…
                  </Button>
                </Group>
              </Stack>
            )}

            {/* Step 4: Progress */}
            {step === "progress" && (
              <Stack gap="sm">
                {!job && refusalText ? (
                  <Stack gap="sm">
                    <InlineAlert tone="error">{refusalText}</InlineAlert>
                    <Group>
                      <Button
                        size="xs"
                        color="nexBlue"
                        disabled={!canRecover}
                        onClick={() => void handleRetryFailed([])}
                      >
                        Try again
                      </Button>
                    </Group>
                  </Stack>
                ) : !job ? (
                  <EmptyOrStaleState
                    variant={waiting ? "loading" : "empty"}
                    compact
                    title={
                      waiting
                        ? "Waiting for Nex Core to report recovery progress…"
                        : "Nex Core reports no active recovery"
                    }
                    actionLabel={!waiting && canRecover ? "Start a new recovery" : undefined}
                    onAction={!waiting && canRecover ? () => void openStorageStep() : undefined}
                  />
                ) : (
                  <>
                    <Group justify="space-between" align="center" wrap="wrap">
                      <Text size="sm" fw={700}>
                        {jobSummary(job)}
                      </Text>
                      <StatusBadge status={job.state} size="xs" />
                    </Group>

                    {job.error && (
                      <InlineAlert tone="error">{job.error}</InlineAlert>
                    )}

                    <Table.ScrollContainer minWidth={420}>
                      <Table className="nex-table" verticalSpacing="xs">
                        <Table.Thead>
                          <Table.Tr>
                            <Table.Th>VM</Table.Th>
                            <Table.Th>Stage</Table.Th>
                            <Table.Th>Detail</Table.Th>
                          </Table.Tr>
                        </Table.Thead>
                        <Table.Tbody>
                          {job.vms.map((vm) => (
                            <Table.Tr key={vm.vm_id}>
                              <Table.Td>
                                <Text size="xs" fw={600}>
                                  {vm.name}
                                </Text>
                              </Table.Td>
                              <Table.Td>
                                <StatusBadge
                                  status={
                                    vm.stage === "started" || vm.stage === "imported"
                                      ? "succeeded"
                                      : vm.stage === "starting" || vm.stage === "ownership-recorded"
                                        ? "in_progress"
                                        : vm.stage === "left-stopped"
                                          ? "warning"
                                          : vm.stage === "failed"
                                            ? "failed"
                                            : "pending"
                                  }
                                  label={STAGE_TEXT[vm.stage] || vm.stage}
                                  size="xs"
                                />
                              </Table.Td>
                              <Table.Td>
                                <Text size="xs" c={vm.error ? "red" : "dimmed"}>
                                  {vm.error || "-"}
                                </Text>
                              </Table.Td>
                            </Table.Tr>
                          ))}
                        </Table.Tbody>
                      </Table>
                    </Table.ScrollContainer>

                    {cancelError && (
                      <InlineAlert tone="error">{cancelError}</InlineAlert>
                    )}

                    {job.state === "running" &&
                      (job.cancellable ? (
                        <Group>
                          <Button
                            size="xs"
                            color="red"
                            variant="light"
                            loading={cancelBusy}
                            disabled={!canRecover}
                            onClick={() => void handleCancelJob(job)}
                          >
                            Cancel recovery
                          </Button>
                        </Group>
                      ) : (
                        <Text size="xs" c="dimmed">
                          {job.cancel_requested
                            ? "Cancelling. VMs already begun finish; recovered VMs stay as they are."
                            : "Every VM left is already being recovered, so this recovery can no longer be cancelled."}
                        </Text>
                      ))}

                    {job.state !== "running" && (
                      <Stack gap="xs">
                        <Group gap="xs">
                          {job.vms.some((vm) => vm.stage === "failed") && (
                            <Button
                              size="xs"
                              color="nexBlue"
                              disabled={!canRecover}
                              onClick={() =>
                                void handleRetryFailed(
                                  job.vms
                                    .filter((vm) => vm.stage === "failed")
                                    .map((vm) => vm.vm_id),
                                )
                              }
                            >
                              Try failed VMs again
                            </Button>
                          )}
                          <Button
                            size="xs"
                            variant="default"
                            disabled={!canRecover}
                            onClick={() => {
                              setPendingOp(null);
                              setPendingID("");
                              void openStorageStep();
                            }}
                          >
                            Recover other VMs
                          </Button>
                        </Group>
                        <Text size="xs" c="dimmed">
                          {MEMORY_NOTE}
                        </Text>
                      </Stack>
                    )}
                  </>
                )}
              </Stack>
            )}
          </Stack>
        </Card>
      )}

      <ConfirmModal
        opened={confirmOpen}
        onClose={() => setConfirmOpen(false)}
        onConfirm={handleConfirmSubmit}
        title={`Recover ${selectedVMIDs.length} VM${selectedVMIDs.length === 1 ? "" : "s"} onto ${cluster.name}?`}
        description="Nex Core will record ownership on the storage and register the selected VMs on this cluster."
        targetName={cluster.name}
        targetNoun="cluster"
        confirmLabel="Recover VMs"
        confirmColor="nexBlue"
        busy={submitting}
        disabled={!canOpenConfirm || Boolean(preflight?.confirmation_required && !hostsOffAck)}
        error={submitError}
      >
        {preflight?.confirmation_required && (
          <InlineAlert tone="warn" title="Powered-off host confirmation required">
            <Stack gap="xs">
              <Text size="xs">
                {offHosts.length > 0
                  ? `Confirm that ${offHosts.join(", ")} ${offHosts.length === 1 ? "is" : "are"} powered off and will stay off while recovery runs.`
                  : "Confirm that the original hosts of these VMs are powered off."}
              </Text>
              <Checkbox
                size="xs"
                checked={hostsOffAck}
                onChange={(e) => setHostsOffAck(e.currentTarget.checked)}
                label={
                  offHosts.length > 0
                    ? `I confirm these hosts are powered off: ${offHosts.join(", ")}`
                    : "I confirm the original hosts of these VMs are powered off"
                }
              />
            </Stack>
          </InlineAlert>
        )}
      </ConfirmModal>
    </Stack>
  );
}

function StopBackup({ api, host, runID, title }: { api: API; host: Host; runID: string; title: string }) {
  const [opened, setOpened] = useState(false);
  const [error, setError] = useState("");
  const [accepted, setAccepted] = useState(false);

  async function stop() {
    setError("");
    try {
      await api(`hosts/${encodeURIComponent(host.id)}/backup-runs/${encodeURIComponent(runID)}/cancel`, "POST", {});
      setAccepted(true);
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  if (accepted) return <Text size="sm" role="status">Stopping…</Text>;
  return (
    <>
      <Button size="xs" variant="white" c="red.9" leftSection={<IconStop size={14} aria-hidden />}
        aria-label={`Stop backup · ${title}`} onClick={() => { setError(""); setOpened(true); }}>
        Stop
      </Button>
      <ConfirmModal
        opened={opened}
        onClose={() => setOpened(false)}
        onConfirm={stop}
        title="Stop this backup?"
        targetName={runID}
        requireTypedConfirmation={false}
        confirmLabel="Stop backup"
        cancelLabel="Keep running"
        error={error}
        description={<>
          <strong>{title}</strong> on {host.hostname || host.id}
          <Text size="xs" mb="sm" style={{ overflowWrap: "anywhere" }}>Run {runID}</Text>
          Only this run will stop. Other backups, completed recovery points and future schedules stay unchanged.
        </>}
      />
    </>
  );
}

export function ActivityPage({
  ctx,
  clusterID,
  onSelectCluster,
  searchQuery,
  routeParams,
  onNavigate,
  onNotify,
  conditions,
  onClearConditions,
}: ControllerPageProps) {
  const { data, upload, unavailable, busy, sseVersion = 0 } = ctx;
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  const activeTab = normalizeTab(routeParams.get("tab"));
  const highlightItem = routeParams.get("item") || "";

  const [taskFilter, setTaskFilter] = useState<TaskFilter>("All");
  const [localTaskQuery, setLocalTaskQuery] = useState("");
  const [olderOps, setOlderOps] = useState<Operation[]>([]);
  const [loadingOlderOps, setLoadingOlderOps] = useState(false);
  const [opsPagedHasMore, setOpsPagedHasMore] = useState<boolean | null>(null);
  const [opsPagedCursor, setOpsPagedCursor] = useState<string | null>(null);
  const [selectedOp, setSelectedOp] = useState<Operation | null>(null);
  const lastHighlightRef = useRef("");
  const [missingItem, setMissingItem] = useState("");

  // Audit state (fetched on-demand when Audit tab is active; refreshed on sseVersion).
  const [liveAudit, setLiveAudit] = useState<Audit[] | null>(null);
  const [olderAudit, setOlderAudit] = useState<Audit[]>([]);
  const [loadingAudit, setLoadingAudit] = useState(false);
  const [loadingOlderAudit, setLoadingOlderAudit] = useState(false);
  const [auditError, setAuditError] = useState("");
  const [auditLatestHasMore, setAuditLatestHasMore] = useState<boolean | null>(null);
  const [auditLatestCursor, setAuditLatestCursor] = useState<string | null>(null);
  const [auditPagedHasMore, setAuditPagedHasMore] = useState<boolean | null>(null);
  const [auditPagedCursor, setAuditPagedCursor] = useState<string | null>(null);
  const [auditFilterText, setAuditFilterText] = useState("");

  const scopedHosts = useMemo(
    () =>
      clusterID && clusterID !== "*"
        ? data.hosts.filter((h) => h.cluster_id === clusterID)
        : data.hosts,
    [data.hosts, clusterID],
  );
  const scopedHostIDs = useMemo(() => new Set(scopedHosts.map((h) => h.id)), [scopedHosts]);

  const allOperations = useMemo(() => {
    const merged = olderOps.length
      ? [
          ...data.operations,
          ...olderOps.filter((o) => !data.operations.some((cur) => cur.id === o.id)),
        ]
      : data.operations;
    const scoped = !clusterID || clusterID === "*" ? merged : merged.filter((o) => scopedHostIDs.has(o.host_id));
    return scoped.map(backupOutcome);
  }, [data.operations, olderOps, clusterID, scopedHostIDs]);

  // Open detail modal automatically when navigating to a specific highlighted task item.
  useEffect(() => {
    if (!highlightItem || highlightItem === lastHighlightRef.current) return;
    const match = allOperations.find((o) => o.id === highlightItem);
    if (match) {
      lastHighlightRef.current = highlightItem;
      setSelectedOp(match);
    }
  }, [highlightItem, allOperations]);

  // Only the newest tasks are loaded, so a link to an older one asks for it by ID.
  useEffect(() => {
    if (!highlightItem || highlightItem === lastHighlightRef.current) return;
    let active = true;
    setMissingItem("");
    apiRef.current<Operation[]>(`operations?id=${encodeURIComponent(highlightItem)}`)
      .then((rows) => {
        if (!active || highlightItem === lastHighlightRef.current) return;
        const match = rows.find((o) => o.id === highlightItem);
        if (match) {
          lastHighlightRef.current = highlightItem;
          setSelectedOp(match);
        } else setMissingItem(highlightItem);
      })
      .catch((err) => {
        if (active) onNotify(`Could not open the task: ${errorMessage(err)}`, { tone: "error" });
      });
    return () => {
      active = false;
    };
  }, [highlightItem]);

  // Keep open modal in sync with live operation updates.
  const liveSelectedOp = useMemo(
    () => (selectedOp ? allOperations.find((o) => o.id === selectedOp.id) ?? backupOutcome(selectedOp) : null),
    [selectedOp, allOperations],
  );
  const retryDraftCluster = liveSelectedOp?.kind === "vm-create" && liveSelectedOp.status === "failed"
    ? draftCluster(liveSelectedOp.id, ctx.session.username)
    : "";
  const canRetryDraft = data.clusters.some((c) => c.id === retryDraftCluster) &&
    allows(ctx.access, "vm.create", clusterPlace(data, retryDraftCluster));

  // Live transfer & convergence signals from host inventory.
  const activeIsoDownloads = useMemo(() => {
    const items: { host: Host; download: ISODownloadProgress; mediaName: string }[] = [];
    for (const host of scopedHosts) {
      if (unavailable || host.revoked || host.connection !== "fresh") continue;
      for (const dl of host.inventory?.managed?.iso_downloads || []) {
        const mediaName =
          data.media.find((m) => m.operation_id === dl.operation_id)?.name || "ISO download";
        items.push({ host, download: dl, mediaName });
      }
    }
    return items;
  }, [scopedHosts, unavailable, data.media]);

  const activeMigrations = useMemo(() => {
    const items: { host: Host; move: MigrationRecord; vmName: string }[] = [];
    for (const host of scopedHosts) {
      if (unavailable || host.revoked || host.connection !== "fresh") continue;
      for (const move of host.inventory?.managed?.cluster_vm_migrations || []) {
        const vmName = data.vms.find((v) => v.id === move.vm_id)?.name || move.vm_id;
        items.push({ host, move, vmName });
      }
    }
    return items;
  }, [scopedHosts, unavailable, data.vms]);

  const activeCrossSiteMoves = useMemo(() => {
    const items: { host: Host; move: CrossSiteRecord; vmName: string }[] = [];
    for (const host of scopedHosts) {
      if (unavailable || host.revoked || host.connection !== "fresh") continue;
      for (const move of host.inventory?.managed?.cluster_vm_cross_site || []) {
        if (move.committed && move.stage === "committed") continue;
        const vmName = data.vms.find((v) => v.id === move.vm_id)?.name || move.vm_id;
        items.push({ host, move, vmName });
      }
    }
    return items;
  }, [scopedHosts, unavailable, data.vms]);

  const convergences = useMemo(
    () =>
      scopedHosts.flatMap((host) => {
        const progress = host.inventory?.managed?.cluster_convergence;
        return progress ? [{ host, progress }] : [];
      }),
    [scopedHosts],
  );

  const runningConvergences = useMemo(
    () =>
      convergences.filter(
        ({ host, progress }) => convergenceLive(host, unavailable) && progress.status === "running",
      ),
    [convergences, unavailable],
  );

  const scheduledClusters = useMemo(
    () => (activeTab === "tasks" ? scheduledBackupClusters(ctx, scopedHosts) : noClusters),
    [activeTab, ctx, scopedHosts],
  );

  const { forOperation: backupProgressFor, clusterForOperation: backupClusterFor, scheduled, unlisted } = useLiveBackupProgress(
    ctx.api, allOperations, scopedHosts, scheduledClusters,
  );

  // An unfinished task a host has taken on is only last known while that host is not reporting.
  const lastKnown = (op: Operation) => {
    const host = data.hosts.find(h => h.id === op.host_id);
    return unfinished.has(op.status) && op.status !== "queued" && !(host && convergenceLive(host, unavailable));
  };

  function backupCard(id: string, hostID: string, title: string, progress: BackupProgress, kind?: string, sampleClusterID?: string) {
    const targetHostID = progress.cancel_host_id || hostID;
    const host = targetHostID
      ? scopedHosts.find(h => h.id === targetHostID && (!sampleClusterID || h.cluster_id === sampleClusterID))
      : undefined;
    const live = targetHostID
      ? !!host && convergenceLive(host, unavailable)
      : !unavailable && !!sampleClusterID && scopedHosts.some(h => h.cluster_id === sampleClusterID && convergenceLive(h, unavailable));
    const canStop = live && !!progress.cancel_host_id && !!host && !progress.cancelling && (!kind || backupCreationKinds.has(kind))
      && allows(ctx.access, "backup.cancel", clusterPlace(data, host.cluster_id));
    return {
      id, hostID: host?.id || hostID, title, live, stopHost: canStop ? host : undefined,
      phaseText: backupProgressLabel(progress),
      progress: { ...progress, bytes_per_second: freshRate(progress.bytes_per_second, progress.observed_at, Date.now()) },
    };
  }

  const activeTransfers = [
    ...allOperations.flatMap(op => {
      const progress = backupProgressFor(op);
      const opClusterID = scopedHosts.find(h => h.id === op.host_id)?.cluster_id
        || data.hosts.find(h => h.id === op.host_id)?.cluster_id
        || backupClusterFor(op);
      return progress ? [backupCard(op.id, op.host_id, taskLabel(op, data.vms), progress, op.kind, opClusterID)] : [];
    }),
    ...scheduled.map(({ run, progress, clusterID: sampleClusterID }) => {
      const name = data.vms.find(vm => vm.id === run.vm_id)?.name || run.vm_id || run.app_id || run.operation_id;
      const runClusterID = sampleClusterID || (run as { cluster_id?: string }).cluster_id;
      return backupCard(run.operation_id, run.host_id || "", `Scheduled backup · ${name}`, progress, undefined, runClusterID);
    }),
    ...unlisted.map(({ clusterID: sampleClusterID, progress }) =>
      backupCard(progress.operation_id, "", `Backup · ${progress.operation_id}`, progress, undefined, sampleClusterID)),
    ...diskMigrationCards(scopedHosts, allOperations, data.vms, unavailable, Date.now()),
  ];

  const activeOpsCount = new Set([
    ...allOperations.filter(o => unfinished.has(o.status)).map(o => o.id),
    ...activeTransfers.map(transfer => transfer.id),
  ]).size;
  const failedOpsCount = useMemo(
    () =>
      allOperations.filter((o) => o.status === "failed" || o.status === "needs_attention").length,
    [allOperations],
  );
  const succeededOpsCount = useMemo(
    () => allOperations.filter((o) => o.status === "succeeded").length,
    [allOperations],
  );
  const activeUploadCount = upload?.state === "uploading" ? 1 : 0;
  const totalActiveCount = activeOpsCount + activeUploadCount + runningConvergences.length;

  // Operations pagination metadata.
  const initialOpsMeta = readPaginationMeta(data.operations);
  const oldestOp = allOperations[allOperations.length - 1];
  const fallbackOpsCursor = oldestOp?.created_at ? `${oldestOp.created_at}|${oldestOp.id}` : "";
  const effectiveOpsCursor = opsPagedCursor ?? initialOpsMeta?.nextCursor ?? fallbackOpsCursor;
  const opsServerHasMore =
    opsPagedHasMore !== null
      ? opsPagedHasMore
      : initialOpsMeta?.hasMore !== undefined
        ? initialOpsMeta.hasMore
        : data.operations.length >= ACTIVITY_PAGE_SIZE;

  const loadOlderTasks = async () => {
    if (loadingOlderOps || !opsServerHasMore) return;
    if (!effectiveOpsCursor) {
      setOpsPagedHasMore(false);
      return;
    }
    setLoadingOlderOps(true);
    try {
      const page = await apiRef.current<Operation[]>(
        `operations?limit=${ACTIVITY_PAGE_SIZE}&before=${encodeURIComponent(effectiveOpsCursor)}`,
      );
      const rows = Array.isArray(page) ? page : [];
      const meta = readPaginationMeta(page);
      if (meta?.hasMore !== undefined) {
        setOpsPagedHasMore(meta.hasMore);
        setOpsPagedCursor(meta.nextCursor ?? "");
      } else {
        setOpsPagedHasMore(rows.length >= ACTIVITY_PAGE_SIZE);
        const last = rows[rows.length - 1];
        setOpsPagedCursor(last?.created_at ? `${last.created_at}|${last.id}` : "");
      }
      if (rows.length) {
        setOlderOps((prev) => {
          const seen = new Set(prev.map((o) => o.id));
          return [...prev, ...rows.filter((o) => !seen.has(o.id))];
        });
      }
    } catch (err) {
      onNotify(`Could not load older tasks: ${errorMessage(err)}`, { tone: "error" });
    } finally {
      setLoadingOlderOps(false);
    }
  };

  const [auditReloadNonce, setAuditReloadNonce] = useState(0);
  const loadAudit = useCallback(() => {
    setAuditError("");
    setAuditReloadNonce((n) => n + 1);
  }, []);

  // While Audit is open, SSE updates trigger a refresh through apiRef.
  useEffect(() => {
    if (activeTab !== "audit") return;
    let active = true;
    const abort = new AbortController();
    const fetchLatest = () => {
      if (!active || document.visibilityState !== "visible") return;
      setLoadingAudit((prev) => prev || liveAudit === null);
      void apiRef
        .current<Audit[]>(
          `audit?limit=${ACTIVITY_PAGE_SIZE}`,
          "GET",
          undefined,
          undefined,
          undefined,
          abort.signal,
        )
        .then((rows) => {
          if (!active) return;
          const list = Array.isArray(rows) ? rows : [];
          setLiveAudit(list);
          setAuditError("");
          const meta = readPaginationMeta(rows);
          if (meta?.hasMore !== undefined) {
            setAuditLatestHasMore(meta.hasMore);
            setAuditLatestCursor(meta.nextCursor ?? "");
          } else {
            setAuditLatestHasMore(list.length >= ACTIVITY_PAGE_SIZE);
            setAuditLatestCursor(list.length ? String(list[list.length - 1].id) : "");
          }
        })
        .catch((err) => {
          if (!active || abort.signal.aborted) return;
          setAuditError(errorMessage(err));
        })
        .finally(() => {
          if (active) setLoadingAudit(false);
        });
    };

    fetchLatest();
    const timer = window.setInterval(fetchLatest, 30_000);
    document.addEventListener("visibilitychange", fetchLatest);
    return () => {
      active = false;
      abort.abort();
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", fetchLatest);
    };
  }, [activeTab, sseVersion, auditReloadNonce]);

  const allAuditEntries = useMemo(() => {
    const base = liveAudit ?? data.audit;
    if (!olderAudit.length) return base;
    const seen = new Set(base.map((e) => e.id));
    return [...base, ...olderAudit.filter((e) => !seen.has(e.id))];
  }, [liveAudit, data.audit, olderAudit]);

  const auditMeta = readPaginationMeta(liveAudit ?? data.audit);
  const oldestAudit = allAuditEntries[allAuditEntries.length - 1];
  const fallbackAuditCursor = oldestAudit?.id ? String(oldestAudit.id) : "";
  const effectiveAuditCursor =
    auditPagedCursor ?? auditLatestCursor ?? auditMeta?.nextCursor ?? fallbackAuditCursor;
  const auditServerHasMore =
    auditPagedHasMore !== null
      ? auditPagedHasMore
      : auditLatestHasMore !== null
        ? auditLatestHasMore
        : auditMeta?.hasMore !== undefined
          ? auditMeta.hasMore
          : allAuditEntries.length >= ACTIVITY_PAGE_SIZE;

  const loadOlderAudit = async () => {
    if (loadingOlderAudit || !auditServerHasMore) return;
    if (!effectiveAuditCursor) {
      setAuditPagedHasMore(false);
      return;
    }
    setLoadingOlderAudit(true);
    try {
      const page = await apiRef.current<Audit[]>(
        `audit?limit=${ACTIVITY_PAGE_SIZE}&before=${encodeURIComponent(effectiveAuditCursor)}`,
      );
      const rows = Array.isArray(page) ? page : [];
      const meta = readPaginationMeta(page);
      if (meta?.hasMore !== undefined) {
        setAuditPagedHasMore(meta.hasMore);
        setAuditPagedCursor(meta.nextCursor ?? "");
      } else {
        setAuditPagedHasMore(rows.length >= ACTIVITY_PAGE_SIZE);
        setAuditPagedCursor(rows.length ? String(rows[rows.length - 1].id) : "");
      }
      if (rows.length) {
        setOlderAudit((prev) => {
          const seen = new Set(prev.map((e) => e.id));
          return [...prev, ...rows.filter((e) => !seen.has(e.id))];
        });
      }
    } catch (err) {
      onNotify(`Could not load older audit events: ${errorMessage(err)}`, { tone: "error" });
    } finally {
      setLoadingOlderAudit(false);
    }
  };

  const hostName = useCallback(
    (id: string) => data.hosts.find((h) => h.id === id)?.hostname || id,
    [data.hosts],
  );

  const combinedTaskQuery = `${searchQuery} ${localTaskQuery}`.trim().toLowerCase();
  const filteredOperations = useMemo(() => {
    return allOperations.filter((op) => {
      const matchesState =
        taskFilter === "All" ||
        (taskFilter === "Active"
          ? unfinished.has(op.status)
          : taskFilter === "Succeeded"
            ? op.status === "succeeded"
            : op.status === "failed" || op.status === "needs_attention");
      if (!matchesState) return false;
      if (!combinedTaskQuery) return true;
      const label = taskLabel(op, data.vms).toLowerCase();
      const target = taskTarget(op, data.vms, hostName).toLowerCase();
      return (
        label.includes(combinedTaskQuery) ||
        target.includes(combinedTaskQuery) ||
        op.actor.toLowerCase().includes(combinedTaskQuery) ||
        op.kind.toLowerCase().includes(combinedTaskQuery) ||
        op.status.toLowerCase().includes(combinedTaskQuery) ||
        op.id.toLowerCase().includes(combinedTaskQuery) ||
        (op.error || "").toLowerCase().includes(combinedTaskQuery)
      );
    });
  }, [allOperations, taskFilter, combinedTaskQuery, data.vms, hostName]);

  const combinedAuditQuery = `${searchQuery} ${auditFilterText}`.trim().toLowerCase();
  const filteredAudit = useMemo(() => {
    if (!combinedAuditQuery) return allAuditEntries;
    return allAuditEntries.filter((entry) => {
      const { target, check } = auditTarget(entry, data);
      return (
        auditLabel(entry.action).toLowerCase().includes(combinedAuditQuery) ||
        entry.action.toLowerCase().includes(combinedAuditQuery) ||
        entry.actor.toLowerCase().includes(combinedAuditQuery) ||
        target.toLowerCase().includes(combinedAuditQuery) ||
        entry.resource_id.toLowerCase().includes(combinedAuditQuery) ||
        (check || "").toLowerCase().includes(combinedAuditQuery) ||
        (entry.detail || "").toLowerCase().includes(combinedAuditQuery)
      );
    });
  }, [allAuditEntries, data, combinedAuditQuery]);

  const hasLiveProgressCards =
    Boolean(upload) ||
    activeIsoDownloads.length > 0 ||
    activeMigrations.length > 0 ||
    activeCrossSiteMoves.length > 0 ||
    activeTransfers.length > 0 ||
    convergences.length > 0;

  const selectedRecoveryCluster = !clusterID || clusterID === "*"
    ? data.clusters[0]
    : data.clusters.find((c) => c.id === clusterID);

  return (
    <Stack gap="md">
      <Group justify="space-between" align="flex-start" wrap="wrap" gap="sm">
        <Box>
          <Title order={3} fz={20} fw={700} lh={1.2}>
            Activity &amp; settings
          </Title>
          <Text size="xs" mt={3} c="dimmed">
            Live host operations, transfer &amp; convergence meters, audit history, and guided VM
            recovery
          </Text>
        </Box>

        <Group gap="xs" wrap="wrap">
          <Badge variant="light" color="nexBlue" size="md" radius="md">
            {totalActiveCount} active
          </Badge>
          <Button
            size="xs"
            variant="light"
            color="nexBlue"
            leftSection={<IconSettings size={14} />}
            onClick={() => onNavigate("settings")}
          >
            Controller settings
          </Button>
          <Button
            size="xs"
            variant="default"
            loading={busy}
            leftSection={<IconRefresh size={14} />}
            onClick={() => void ctx.reload()}
          >
            Refresh
          </Button>
        </Group>
      </Group>

      {/* 4-up KPI Strip */}
      <SimpleGrid cols={{ base: 1, xs: 2, lg: 4 }} spacing="md">
        <KpiCard
          label="Active tasks"
          value={totalActiveCount}
          badge="LIVE"
          badgeColor="nexBlue"
          caption={
            totalActiveCount > 0
              ? `${activeOpsCount} ops · ${activeUploadCount} upload · ${runningConvergences.length} cluster sync`
              : "No tasks currently running"
          }
          onClick={() => {
            setTaskFilter("Active");
            onNavigate("activity", { tab: "tasks" });
          }}
        />
        <KpiCard
          label="Failed / attention"
          value={failedOpsCount}
          badge="ALERTS"
          badgeColor={failedOpsCount > 0 ? "pastelCoral" : "nexBlue"}
          deltaTone={failedOpsCount > 0 ? "negative" : "neutral"}
          caption={
            failedOpsCount > 0
              ? `${conditions.length} active condition${conditions.length === 1 ? "" : "s"}`
              : "All recent tasks healthy"
          }
          onClick={() => {
            setTaskFilter("Failed");
            onNavigate("activity", { tab: "tasks" });
          }}
        />
        <KpiCard
          label="Completed tasks"
          value={succeededOpsCount}
          badge="HISTORY"
          badgeColor="pastelMint"
          caption={`Out of ${allOperations.length} loaded task${allOperations.length === 1 ? "" : "s"}`}
          onClick={() => {
            setTaskFilter("Succeeded");
            onNavigate("activity", { tab: "tasks" });
          }}
        />
        <KpiCard
          label="Audit events"
          value={`${allAuditEntries.length}${auditServerHasMore && liveAudit !== null ? "+" : ""}`}
          badge="AUDIT"
          badgeColor="indigo"
          caption={liveAudit !== null ? "Recorded changes & health events" : "Open Audit log to load"}
          onClick={() => onNavigate("activity", { tab: "audit" })}
        />
      </SimpleGrid>

      <Tabs
        keepMounted={false}
        value={activeTab}
        onChange={(val) => {
          if (val === "tasks" || val === "audit" || val === "recovery") {
            onNavigate("activity", { tab: val });
          }
        }}
        variant="pills"
        color="nexBlue"
        radius="md"
      >
        <Tabs.List
          w="fit-content"
          maw="100%"
          p={4}
          mb="md"
          style={{
            gap: 4,
            backgroundColor: "var(--nex-surface)",
            border: "1px solid var(--nex-border)",
            borderRadius: "var(--mantine-radius-md)",
          }}
        >
          <Tabs.Tab value="tasks" leftSection={<IconActivity size={14} />}>
            Live tasks &amp; history
          </Tabs.Tab>
          <Tabs.Tab value="audit" leftSection={<IconLogs size={14} />}>
            Audit log
          </Tabs.Tab>
          <Tabs.Tab value="recovery" leftSection={<IconRecovery size={14} />}>
            Guided VM recovery
          </Tabs.Tab>
        </Tabs.List>

        <Tabs.Panel value="tasks">
          <Stack gap="md">
            {highlightItem && missingItem === highlightItem && (
              <InlineAlert tone="info">This task no longer exists, or you do not have access to it.</InlineAlert>
            )}
            {/* Live Transfer & Convergence Progress Cards */}
            {hasLiveProgressCards && (
              <SimpleGrid cols={{ base: 1, md: 2 }} spacing="md">
                {upload && (
                  <Card className="nex-card" radius="md" padding="md">
                    <Stack gap="xs">
                      <Group justify="space-between" align="flex-start" wrap="nowrap">
                        <Group gap="xs" wrap="nowrap">
                          <IconUpload size={28} />
                          <Box style={{ minWidth: 0 }}>
                            <Text size="sm" fw={700} truncate>
                              ISO upload · {upload.name}
                            </Text>
                            <Text size="xs" c="dimmed">
                              Browser to Controller · by {upload.actor}
                            </Text>
                          </Box>
                        </Group>
                        <StatusBadge status={upload.state} size="xs" />
                      </Group>

                      <Progress
                        value={upload.percent}
                        color={upload.state === "failed" ? "red" : "nexBlue"}
                        animated={upload.state === "uploading"}
                        striped={upload.state === "uploading"}
                        radius="md"
                        size="sm"
                        aria-label={`Upload progress for ${upload.name}`}
                      />

                      <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                        <Text size="xs" ff="monospace" c="dimmed">
                          {upload.percent}% ·{" "}
                          {upload.state === "uploading"
                            ? formatRate(upload.rate) || formatBytes(upload.loaded)
                            : formatBytes(upload.total)}
                        </Text>
                        {upload.state === "uploading" && (
                          <Button
                            size="compact-xs"
                            variant="light"
                            color="red"
                            leftSection={<IconClose size={12} />}
                            onClick={ctx.onCancelUpload}
                          >
                            Cancel upload
                          </Button>
                        )}
                      </Group>
                      {upload.message && (
                        <Text size="xs" c={upload.state === "failed" ? "red" : "dimmed"}>
                          {upload.message}
                        </Text>
                      )}
                    </Stack>
                  </Card>
                )}

                {activeIsoDownloads.map(({ host, download, mediaName }) => {
                  const pct = download.total_bytes
                    ? Math.min(100, (100 * download.received_bytes) / download.total_bytes)
                    : undefined;
                  const eta =
                    download.total_bytes && download.bytes_per_second
                      ? formatTimeLeft(
                          (download.total_bytes - download.received_bytes) /
                            download.bytes_per_second,
                        )
                      : "";
                  return (
                    <Card
                      key={`iso-${host.id}-${download.operation_id}`}
                      className="nex-card"
                      radius="md"
                      padding="md"
                    >
                      <Stack gap="xs">
                        <Group justify="space-between" align="flex-start" wrap="nowrap">
                          <Group gap="xs" wrap="nowrap">
                            <IconIso size={28} />
                            <Box style={{ minWidth: 0 }}>
                              <Text size="sm" fw={700} truncate>
                                ISO download · {mediaName}
                              </Text>
                              <Text size="xs" c="dimmed">
                                Host {host.hostname || host.id}
                              </Text>
                            </Box>
                          </Group>
                          <StatusBadge status="downloading" size="xs" />
                        </Group>
                        {pct !== undefined ? (
                          <Progress
                            value={pct}
                            color="nexBlue"
                            animated
                            striped
                            radius="md"
                            size="sm"
                            aria-label={`ISO download progress for ${mediaName}`}
                          />
                        ) : (
                          <Group
                            gap="xs"
                            role="status"
                            aria-label={`ISO download in progress for ${mediaName}`}
                          >
                            <Loader size="xs" color="nexBlue" />
                            <Text size="xs" c="dimmed">
                              In progress
                            </Text>
                          </Group>
                        )}
                        <Group justify="space-between" wrap="wrap" gap="xs">
                          <Text size="xs" ff="monospace" c="dimmed">
                            {download.total_bytes && pct !== undefined
                              ? `${Math.floor(pct)}% · ${formatTransferSize(download.received_bytes)} / ${formatTransferSize(download.total_bytes)}`
                              : formatTransferSize(download.received_bytes)}
                          </Text>
                          <Text size="xs" ff="monospace" c="dimmed">
                            {[formatRate(download.bytes_per_second), eta].filter(Boolean).join(" · ")}
                          </Text>
                        </Group>
                      </Stack>
                    </Card>
                  );
                })}

                {activeMigrations.map(({ host, move, vmName }) => {
                  const stageText = capitalize(migrationStageLabel(move.stage));
                  const source = hostName(move.source_host_id);
                  const target = hostName(move.target_host_id);
                  let pct: number | undefined;
                  let detail = stageText;
                  if (move.stage === "migrating" && move.progress) {
                    const done = Math.max(
                      0,
                      move.progress.total_bytes - move.progress.remaining_bytes,
                    );
                    pct = move.progress.total_bytes
                      ? Math.min(100, (100 * done) / move.progress.total_bytes)
                      : undefined;
                    const age = Date.now() - Date.parse(move.progress.observed_at);
                    const rate =
                      age >= 0 && age < 30_000 ? formatRate(move.progress.bytes_per_second) : "";
                    detail = [
                      "Copying memory",
                      pct !== undefined ? `${Math.floor(pct)}%` : "",
                      `${formatTransferSize(done)} / ${formatTransferSize(move.progress.total_bytes)}`,
                      rate,
                    ]
                      .filter(Boolean)
                      .join(" · ");
                  } else if (move.stage === "copy-disks" && move.progress?.total_bytes) {
                    pct = Math.min(
                      100,
                      (100 * move.progress.processed_bytes) / move.progress.total_bytes,
                    );
                    detail = `Copying disks · ${Math.floor(pct)}% · ${formatTransferSize(move.progress.processed_bytes)} / ${formatTransferSize(move.progress.total_bytes)}`;
                  }
                  return (
                    <Card
                      key={`mig-${host.id}-${move.operation_id}`}
                      className="nex-card"
                      radius="md"
                      padding="md"
                    >
                      <Stack gap="xs">
                        <Group justify="space-between" align="flex-start" wrap="nowrap">
                          <Group gap="xs" wrap="nowrap">
                            <IconMigrate size={28} />
                            <Box style={{ minWidth: 0 }}>
                              <Text size="sm" fw={700} truncate>
                                {move.live ? "Live migration" : "VM migration"} · {vmName}
                              </Text>
                              <Text size="xs" c="dimmed">
                                {source} → {target}
                              </Text>
                            </Box>
                          </Group>
                          <StatusBadge
                            status={move.stage === "abort-target" ? "failed" : "migrating"}
                            size="xs"
                          />
                        </Group>
                        {pct !== undefined ? (
                          <Progress
                            value={pct}
                            color={move.stage === "abort-target" ? "red" : "nexBlue"}
                            animated
                            striped
                            radius="md"
                            size="sm"
                            aria-label={`${move.live ? "Live migration" : "VM migration"} progress for ${vmName}`}
                          />
                        ) : (
                          <Group
                            gap="xs"
                            role="status"
                            aria-label={`${move.live ? "Live migration" : "VM migration"} in progress for ${vmName}`}
                          >
                            <Loader
                              size="xs"
                              color={move.stage === "abort-target" ? "red" : "nexBlue"}
                            />
                            <Text size="xs" c="dimmed">
                              In progress
                            </Text>
                          </Group>
                        )}
                        <Text size="xs" c="dimmed">
                          {detail}
                        </Text>
                      </Stack>
                    </Card>
                  );
                })}

                {activeCrossSiteMoves.map(({ host, move, vmName }) => {
                  const pct =
                    move.total_bytes && move.bytes !== undefined
                      ? Math.min(100, (100 * move.bytes) / move.total_bytes)
                      : undefined;
                  const rate = formatRate(move.bytes_per_second);
                  return (
                    <Card
                      key={`xsite-${host.id}-${move.transfer_id}`}
                      className="nex-card"
                      radius="md"
                      padding="md"
                    >
                      <Stack gap="xs">
                        <Group justify="space-between" align="flex-start" wrap="nowrap">
                          <Group gap="xs" wrap="nowrap">
                            <IconSite size={28} />
                            <Box style={{ minWidth: 0 }}>
                              <Text size="sm" fw={700} truncate>
                                Cross-site move · {vmName}
                              </Text>
                              <Text size="xs" c="dimmed">
                                {capitalize(crossSiteStageLabel(move.stage))}
                              </Text>
                            </Box>
                          </Group>
                          <StatusBadge
                            status={move.needs_attention || move.error ? "needs_attention" : "migrating"}
                            size="xs"
                          />
                        </Group>
                        {pct !== undefined ? (
                          <Progress
                            value={pct}
                            color={move.error ? "red" : "indigo"}
                            animated
                            striped
                            radius="md"
                            size="sm"
                            aria-label={`Cross-site move progress for ${vmName}`}
                          />
                        ) : (
                          <Group
                            gap="xs"
                            role="status"
                            aria-label={`Cross-site move in progress for ${vmName}`}
                          >
                            <Loader size="xs" color={move.error ? "red" : "indigo"} />
                            <Text size="xs" c="dimmed">
                              In progress
                            </Text>
                          </Group>
                        )}
                        <Group justify="space-between" wrap="wrap" gap="xs">
                          <Text size="xs" ff="monospace" c="dimmed">
                            {move.total_bytes && move.bytes !== undefined && pct !== undefined
                              ? `${Math.floor(pct)}% · ${formatTransferSize(move.bytes)} / ${formatTransferSize(move.total_bytes)}`
                              : capitalize(crossSiteStageLabel(move.stage))}
                          </Text>
                          {rate && (
                            <Text size="xs" ff="monospace" c="dimmed">
                              {rate}
                            </Text>
                          )}
                        </Group>
                        {move.error && (
                          <Text size="xs" c="red">
                            {move.error}
                          </Text>
                        )}
                      </Stack>
                    </Card>
                  );
                })}

                {activeTransfers.map(transfer => {
                  const { id, hostID, title, live, phaseText, progress } = transfer;
                  const stopHost = "stopHost" in transfer && transfer.stopHost;
                  const pct = progressPercent(progress);
                  const disk = "vm_id" in progress;
                  const times = live && !disk && backupPhaseTimes(progress);
                  const rate = live ? formatRate(progress.bytes_per_second) : "";
                  const network = progress.phase === "download" || progress.phase === "upload";
                  return (
                    <Card key={`transfer-${id}`} className="nex-card nex-transfer" radius="md" padding="md" data-live={live}>
                      {pct !== undefined && (
                        <div
                          className="nex-transfer-fill"
                          role="progressbar"
                          aria-label={`Progress for ${title}`}
                          aria-valuenow={pct}
                          style={{ width: `${pct}%` }}
                        />
                      )}
                      <Stack gap="md">
                        <Group justify="space-between" wrap="nowrap">
                          <Group className="nex-transfer-caption" gap="sm" wrap="nowrap" style={{ minWidth: 0 }}>
                            {disk ? <IconMigrate size={36} /> : <IconProtected size={36} />}
                            <Box style={{ minWidth: 0 }}>
                              <Text fw={800} fz="clamp(1rem, 5cqi, 1.2rem)" truncate title={title}>
                                {title}
                              </Text>
                              <Text size="sm" style={{ overflowWrap: "anywhere" }}>
                                {phaseText} · <span style={{ display: "inline-block", maxWidth: "100%" }}>{hostID ? hostName(hostID) : "Host unknown"}</span>
                              </Text>
                            </Box>
                          </Group>
                          {pct !== undefined ? (
                            <Text fw={800} fz="clamp(1.5rem, 9cqi, 2.5rem)" lh={1}>{pct}%</Text>
                          ) : (
                            <Group gap="xs" role="status" aria-label={`In progress for ${title}`}>
                              {live && <Loader size="xs" color="cyan" />}
                              <Text size="xs">{live ? "In progress" : "Waiting for host report"}</Text>
                            </Group>
                          )}
                        </Group>
                        <Group justify="space-between" gap="xs">
                          <Text size="sm" ff="monospace">
                            {progress.total_bytes || progress.done_bytes > 0 ? (
                              <>
                                {formatTransferSize(progress.done_bytes)}
                                {progress.total_bytes ? ` / ${formatTransferSize(progress.total_bytes)}` : ""}
                              </>
                            ) : null}
                          </Text>
                          {rate && (
                            <Text size="sm" fw={700} ff="monospace">
                              {rate}{network && ` · ${formatNetworkRate(progress.bytes_per_second)}`}
                            </Text>
                          )}
                          {!live && <StatusBadge status="unknown" label="State unknown" size="xs" />}
                        </Group>
                        {(times || stopHost) && (
                          <Group gap="xs" justify="flex-end">
                            {times && <Text size="xs" flex={1}>{times}</Text>}
                            {stopHost && <StopBackup key={progress.operation_id} api={ctx.api} host={stopHost} runID={progress.operation_id} title={title} />}
                          </Group>
                        )}
                        {!live && (
                          <Text size="xs" c="orange">
                            {LAST_KNOWN_TEXT}
                          </Text>
                        )}
                      </Stack>
                    </Card>
                  );
                })}

                {convergences.map(({ host, progress }) => {
                  const live = convergenceLive(host, unavailable);
                  const phase = CONVERGENCE_PHASES[progress.phase] || progress.phase;
                  const measured = progress.total_items > 0;
                  const pct = measured
                    ? Math.min(100, (100 * progress.completed_items) / progress.total_items)
                    : undefined;
                  return (
                    <Card
                      key={`conv-${host.id}-${progress.operation_id}`}
                      className="nex-card"
                      radius="md"
                      padding="md"
                    >
                      <Stack gap="xs">
                        <Group justify="space-between" align="flex-start" wrap="nowrap">
                          <Group gap="xs" wrap="nowrap">
                            <IconHosts size={28} />
                            <Box style={{ minWidth: 0 }}>
                              <Text size="sm" fw={700} truncate>
                                Cluster sync · {host.hostname || host.id}
                              </Text>
                              <Text size="xs" c="dimmed">
                                Phase: {phase}
                                {progress.current_item ? ` · ${progress.current_item}` : ""}
                              </Text>
                            </Box>
                          </Group>
                          <StatusBadge
                            status={!live && progress.status === "running" ? "unknown" : progress.status}
                            label={
                              !live && progress.status === "running"
                                ? "State unknown"
                                : statusLabel(progress.status)
                            }
                            size="xs"
                          />
                        </Group>

                        {progress.status === "running" &&
                          (pct !== undefined ? (
                            <Progress
                              value={pct}
                              color={live ? "nexBlue" : "gray"}
                              animated={live}
                              striped={live}
                              radius="md"
                              size="sm"
                              aria-label={`${phase} cluster sync progress for ${host.hostname || host.id}`}
                            />
                          ) : (
                            <Group
                              gap="xs"
                              role="status"
                              aria-label={`${phase} cluster sync in progress for ${host.hostname || host.id}`}
                            >
                              {live && <Loader size="xs" color="nexBlue" />}
                              <Text size="xs" c="dimmed">
                                {live
                                  ? "In progress (total items not yet reported)"
                                  : "Waiting for host report"}
                              </Text>
                            </Group>
                          ))}

                        <Group justify="space-between" wrap="wrap" gap="xs">
                          <Text size="xs" c="dimmed">
                            {measured
                              ? `${progress.completed_items} of ${progress.total_items} items in this phase`
                              : "Item total not yet reported"}
                          </Text>
                          <Text size="xs" c="dimmed">
                            Observed {relativeTime(progress.observed_at)}
                          </Text>
                        </Group>
                        {!live && (
                          <Text size="xs" c="orange">
                            {LAST_KNOWN_TEXT}
                          </Text>
                        )}
                        {progress.phase === "media" && (
                          <Text size="xs" c="dimmed">
                            Shared ISOs are adopted from shared storage, not copied.
                          </Text>
                        )}
                        {progress.error && (
                          <Text size="xs" c={progress.status === "failed" ? "red" : "dimmed"}>
                            {progress.error}
                          </Text>
                        )}
                      </Stack>
                    </Card>
                  );
                })}
              </SimpleGrid>
            )}

            {/* Filter Toolbar */}
            <Group justify="space-between" align="center" wrap="wrap" gap="sm">
              <SegmentedControl
                size="xs"
                radius="md"
                color="nexBlue"
                value={taskFilter}
                onChange={(val) => setTaskFilter(val as TaskFilter)}
                data={["All", "Active", "Succeeded", "Failed"]}
              />

              <Group gap="xs" wrap="wrap">
                <Text component="label" htmlFor="activity-task-filter" size="xs" c="dimmed">
                  Search
                </Text>
                <TextInput
                  id="activity-task-filter"
                  size="xs"
                  placeholder="Filter tasks, targets, actors…"
                  aria-label="Filter tasks"
                  leftSection={<IconSearch size={14} aria-hidden="true" />}
                  rightSection={
                    localTaskQuery ? (
                      <ActionIcon
                        size="xs"
                        variant="subtle"
                        color="gray"
                        aria-label="Clear task filter"
                        onClick={() => setLocalTaskQuery("")}
                      >
                        <IconClose size={12} aria-hidden="true" />
                      </ActionIcon>
                    ) : null
                  }
                  value={localTaskQuery}
                  onChange={(e) => setLocalTaskQuery(e.currentTarget.value)}
                  w={240}
                  maw="100%"
                />
                <Text size="xs" fw={500} c="dimmed">
                  Showing {filteredOperations.length} of {allOperations.length}
                  {opsServerHasMore ? "+" : ""}
                </Text>
              </Group>
            </Group>

            {/* Operations Table */}
            <Card className="nex-card" radius="md" padding="md">
              {filteredOperations.length === 0 ? (
                <EmptyOrStaleState
                  variant="empty"
                  compact
                  title={
                    taskFilter !== "All" || combinedTaskQuery
                      ? "No matching tasks in loaded history"
                      : "No tasks recorded yet"
                  }
                  description={
                    opsServerHasMore
                      ? "Older tasks are available on the server."
                      : "Host inventory refreshes and cluster operations appear here."
                  }
                  actionLabel={opsServerHasMore ? "Load older tasks" : undefined}
                  onAction={opsServerHasMore ? () => void loadOlderTasks() : undefined}
                  busy={loadingOlderOps}
                />
              ) : (
                <Stack gap="sm">
                  <Table.ScrollContainer minWidth={680}>
                    <Table className="nex-table" highlightOnHover verticalSpacing="sm">
                      <Table.Thead>
                        <Table.Tr>
                          <Table.Th>Operation</Table.Th>
                          <Table.Th>Target</Table.Th>
                          <Table.Th>Actor</Table.Th>
                          <Table.Th>Status</Table.Th>
                          <Table.Th>Updated</Table.Th>
                          <Table.Th>Progress / Detail</Table.Th>
                        </Table.Tr>
                      </Table.Thead>
                      <Table.Tbody>
                        {filteredOperations.map((op) => {
                          const label = taskLabel(op, data.vms);
                          const target = taskTarget(op, data.vms, hostName);
                          const isRunning = unfinished.has(op.status);
                          const isLastKnown = lastKnown(op);
                          const isStalled =
                            backupRunKinds[op.kind] &&
                            op.status === "failed" &&
                            Boolean(op.error?.startsWith("Stalled:"));
                          const badgeLabel = isStalled
                            ? "Stalled"
                            : isLastKnown
                              ? "State unknown"
                              : isRunning
                                ? "Running"
                                : statusLabel(op.status);
                          const badgeStatus = isLastKnown ? "unknown" : isRunning ? "in_progress" : op.status;
                          const reobserved =
                            op.request_id === `${ADOPTED_OUTCOME_PREFIX}${op.host_id}:${op.id}`;
                          const isHighlighted = highlightItem === op.id;
                          const transfer = activeTransfers.find(t => t.id === op.id);
                          const isCoreActor = op.actor === "Nex Core" || op.actor === "system";

                          return (
                            <Table.Tr
                              key={op.id}
                              id={`task-${op.id}`}
                              style={{
                                cursor: "pointer",
                                backgroundColor: isHighlighted
                                  ? "var(--nex-surface-subtle)"
                                  : undefined,
                              }}
                              onClick={() => setSelectedOp(op)}
                            >
                              <Table.Td>
                                <UnstyledButton
                                  type="button"
                                  className="mantine-focus-auto"
                                  aria-label={`Inspect task ${label}`}
                                  style={{ textAlign: "left", width: "100%", borderRadius: 4 }}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    setSelectedOp(op);
                                  }}
                                >
                                  <Group gap={6} wrap="nowrap">
                                    <Text size="xs" fw={600}>
                                      {label}
                                    </Text>
                                    {isHighlighted && (
                                      <Badge size="xs" variant="light" color="nexBlue">
                                        Selected
                                      </Badge>
                                    )}
                                  </Group>
                                  <Text size="11px" ff="monospace" c="dimmed">
                                    {op.kind}
                                  </Text>
                                </UnstyledButton>
                              </Table.Td>
                              <Table.Td>
                                <Text size="xs" fw={500} ff="monospace">
                                  {target}
                                </Text>
                              </Table.Td>
                              <Table.Td>
                                <Group gap={5} wrap="nowrap">
                                  {isCoreActor ? (
                                    <IconHosts
                                      size={14}
                                      aria-hidden="true"
                                    />
                                  ) : (
                                    <IconAccount
                                      size={14}
                                      aria-hidden="true"
                                    />
                                  )}
                                  <Text size="xs" style={{ whiteSpace: "nowrap" }}>
                                    {op.actor}
                                  </Text>
                                </Group>
                              </Table.Td>
                              <Table.Td>
                                <StatusBadge
                                  status={badgeStatus}
                                  label={badgeLabel}
                                  size="xs"
                                  variant={isRunning || op.status === "succeeded" || op.status === "failed" ? "filled" : "light"}
                                />
                              </Table.Td>
                              <Table.Td>
                                <Tooltip label={formatDate(op.updated_at)} withArrow>
                                  <Text size="xs" c="dimmed" style={{ whiteSpace: "nowrap" }}>
                                    {reobserved ? "Recovered · " : ""}
                                    {relativeTime(op.updated_at)}
                                  </Text>
                                </Tooltip>
                              </Table.Td>
                              <Table.Td maw={280}>
                                {transfer ? (
                                  <Text size="xs" c={transfer.live ? "orange" : "dimmed"} truncate>
                                    {transfer.live ? "" : "Last known: "}
                                    {transfer.phaseText}
                                    {progressPercent(transfer.progress) !== undefined && ` (${progressPercent(transfer.progress)}%)`}
                                  </Text>
                                ) : op.error ? (
                                  <Text
                                    size="xs"
                                    c={
                                      op.status === "failed" || op.status === "needs_attention"
                                        ? "red"
                                        : "dimmed"
                                    }
                                    truncate
                                  >
                                    {op.status === "dispatched"
                                      ? `Waiting: ${op.error}`
                                      : op.error}
                                  </Text>
                                ) : (
                                  <Text size="xs" c="dimmed">
                                    {isLastKnown ? "Waiting for host report" : TASK_PROGRESS_TEXT[op.status] || "-"}
                                  </Text>
                                )}
                              </Table.Td>
                            </Table.Tr>
                          );
                        })}
                      </Table.Tbody>
                    </Table>
                  </Table.ScrollContainer>

                  {opsServerHasMore && (
                    <>
                      <Divider color="var(--nex-border-subtle)" />
                      <Group justify="space-between" align="center" wrap="wrap">
                        <Text size="xs" c="dimmed">
                          Showing {filteredOperations.length} loaded operations · older history
                          available
                        </Text>
                        <Button
                          size="xs"
                          variant="light"
                          color="nexBlue"
                          loading={loadingOlderOps}
                          onClick={() => void loadOlderTasks()}
                        >
                          Load older tasks
                        </Button>
                      </Group>
                    </>
                  )}
                </Stack>
              )}
            </Card>

            <Text size="xs" c="dimmed">
              Pending results survive reconnects. A delayed response is not proof that an operation
              failed.
            </Text>
          </Stack>
        </Tabs.Panel>

        <Tabs.Panel value="audit">
          <Stack gap="md">
            {/* Active Conditions Strip */}
            {conditions.length > 0 && (
              <Card className="nex-card" radius="md" padding="md">
                <Stack gap="xs">
                  <Group justify="space-between" align="center" wrap="wrap">
                    <Group gap="xs">
                      <IconWarning size={22} />
                      <Text size="sm" fw={700}>
                        Current conditions ({conditions.length})
                      </Text>
                    </Group>
                    <Button
                      size="compact-xs"
                      variant="light"
                      color="gray"
                      onClick={() => onClearConditions(clusterID === "*" ? "" : clusterID)}
                    >
                      Clear conditions
                    </Button>
                  </Group>
                  <Stack gap={6}>
                    {conditions.map((cond, idx) => (
                      <Paper
                        key={`${cond.title}-${idx}`}
                        p="xs"
                        radius="sm"
                        className="nex-subtle-box"
                      >
                        <Group justify="space-between" align="flex-start" wrap="wrap" gap="xs">
                          <Box>
                            <Text size="xs" fw={600}>
                              {cond.title}
                            </Text>
                            <Text size="xs" c="dimmed">
                              {cond.detail}
                            </Text>
                          </Box>
                          <StatusBadge
                            status={cond.tone === "bad" ? "failed" : cond.tone === "warn" ? "warning" : "info"}
                            label={cond.tone.toUpperCase()}
                            size="xs"
                          />
                        </Group>
                      </Paper>
                    ))}
                  </Stack>
                </Stack>
              </Card>
            )}

            {/* Audit Filter Toolbar */}
            <Group justify="space-between" align="center" wrap="wrap" gap="sm">
              <Group gap="xs" wrap="wrap">
                <Text component="label" htmlFor="activity-audit-filter" size="xs" c="dimmed">
                  Search
                </Text>
                <TextInput
                  id="activity-audit-filter"
                  size="xs"
                  placeholder="Filter audit events, actors, resources, details…"
                  aria-label="Filter audit events"
                  leftSection={<IconSearch size={14} aria-hidden="true" />}
                  rightSection={
                    auditFilterText ? (
                      <ActionIcon
                        size="xs"
                        variant="subtle"
                        color="gray"
                        aria-label="Clear audit filter"
                        onClick={() => setAuditFilterText("")}
                      >
                        <IconClose size={12} aria-hidden="true" />
                      </ActionIcon>
                    ) : null
                  }
                  value={auditFilterText}
                  onChange={(e) => setAuditFilterText(e.currentTarget.value)}
                  w={300}
                  maw="100%"
                />
              </Group>
              <Text size="xs" fw={500} c="dimmed">
                Showing {filteredAudit.length} of {allAuditEntries.length}
                {auditServerHasMore ? "+" : ""} events
              </Text>
            </Group>

            {auditError && (
              <EmptyOrStaleState
                variant="error"
                compact
                title="Could not read audit log"
                description={auditError}
                actionLabel="Retry"
                onAction={loadAudit}
                busy={loadingAudit}
              />
            )}

            <Card className="nex-card" radius="md" padding="md">
              {loadingAudit && allAuditEntries.length === 0 ? (
                <EmptyOrStaleState variant="loading" compact title="Loading audit history…" />
              ) : filteredAudit.length === 0 ? (
                <EmptyOrStaleState
                  variant="empty"
                  compact
                  title={
                    combinedAuditQuery
                      ? "No matching audit events"
                      : "No audit events recorded yet"
                  }
                  description="Recorded configuration changes and debounced health transitions appear here."
                  actionLabel={auditServerHasMore ? "Load older events" : undefined}
                  onAction={auditServerHasMore ? () => void loadOlderAudit() : undefined}
                  busy={loadingOlderAudit}
                />
              ) : (
                <Stack gap="sm">
                  <Table.ScrollContainer minWidth={640}>
                    <Table className="nex-table" highlightOnHover verticalSpacing="sm">
                      <Table.Thead>
                        <Table.Tr>
                          <Table.Th>Timestamp</Table.Th>
                          <Table.Th>Actor</Table.Th>
                          <Table.Th>Action</Table.Th>
                          <Table.Th>Resource</Table.Th>
                          <Table.Th>Detail</Table.Th>
                        </Table.Tr>
                      </Table.Thead>
                      <Table.Tbody>
                        {filteredAudit.map((entry) => {
                          const { target, check } = auditTarget(entry, data);
                          const humanized = humanizeEventSource(target);
                          const outcome = entry.action.split(".").pop() || "";
                          const hasOutcomeTone = statusTone(outcome) !== "neutral";

                          return (
                            <Table.Tr key={entry.id}>
                              <Table.Td>
                                <Tooltip label={formatDate(entry.created_at)} withArrow>
                                  <Text
                                    size="xs"
                                    c="dimmed" style={{ whiteSpace: "nowrap" }}
                                  >
                                    {relativeTime(entry.created_at)}
                                  </Text>
                                </Tooltip>
                              </Table.Td>
                              <Table.Td>
                                <Text size="xs" fw={500} style={{ whiteSpace: "nowrap" }}>
                                  {entry.actor}
                                </Text>
                              </Table.Td>
                              <Table.Td>
                                <Group gap={6} wrap="wrap">
                                  <Text size="xs" fw={600}>
                                    {auditLabel(entry.action)}
                                  </Text>
                                  {hasOutcomeTone && (
                                    <StatusBadge status={outcome} size="xs" />
                                  )}
                                </Group>
                                <Text size="11px" ff="monospace" c="dimmed">
                                  {entry.action}
                                </Text>
                              </Table.Td>
                              <Table.Td>
                                <Tooltip
                                  label={humanized.full}
                                  disabled={!humanized.isHash}
                                  withArrow
                                >
                                  <Text size="xs" ff={humanized.isHash ? "monospace" : undefined}>
                                    {humanized.label}
                                    {check ? ` / ${check}` : ""}
                                  </Text>
                                </Tooltip>
                              </Table.Td>
                              <Table.Td maw={300}>
                                <Text size="xs" c="dimmed">
                                  {entry.detail || "-"}
                                </Text>
                              </Table.Td>
                            </Table.Tr>
                          );
                        })}
                      </Table.Tbody>
                    </Table>
                  </Table.ScrollContainer>

                  {auditServerHasMore && (
                    <>
                      <Divider color="var(--nex-border-subtle)" />
                      <Group justify="space-between" align="center" wrap="wrap">
                        <Text size="xs" c="dimmed">
                          Showing {filteredAudit.length} loaded events · older events available
                        </Text>
                        <Button
                          size="xs"
                          variant="light"
                          color="nexBlue"
                          loading={loadingOlderAudit}
                          onClick={() => void loadOlderAudit()}
                        >
                          Load older events
                        </Button>
                      </Group>
                    </>
                  )}
                </Stack>
              )}
            </Card>
          </Stack>
        </Tabs.Panel>

        <Tabs.Panel value="recovery">
          <Stack gap="md">
            {data.clusters.length === 0 ? (
              <EmptyOrStaleState
                variant="empty"
                title="No clusters available"
                description="Enroll a Nex Core host first to use guided VM recovery."
                actionLabel="Open Sites & enrollment"
                onAction={() => onNavigate("settings", { section: "sites" })}
              />
            ) : (
              <>
                {data.clusters.length > 1 && (
                  <Group align="center" gap="sm" wrap="wrap">
                    <Text
                      component="label"
                      htmlFor="recovery-target-cluster"
                      size="xs"
                      fw={600}
                      c="dimmed"
                    >
                      Target cluster:
                    </Text>
                    <Select
                      id="recovery-target-cluster"
                      size="xs"
                      w={260}
                      maw="100%"
                      aria-label="Select cluster for guided recovery"
                      data={data.clusters.map((c) => ({ value: c.id, label: c.name }))}
                      value={selectedRecoveryCluster?.id ?? null}
                      allowDeselect={false}
                      onChange={(val) => {
                        if (val) onSelectCluster(val);
                      }}
                    />
                  </Group>
                )}

                {selectedRecoveryCluster && (
                  <GuidedRecoveryPanel
                    key={`${clusterID}/${selectedRecoveryCluster.id}/${selectedRecoveryCluster.master_host_id}`}
                    api={ctx.api}
                    cluster={selectedRecoveryCluster}
                    data={data}
                    canReadConfig={allows(
                      ctx.access,
                      "config.read",
                      clusterPlace(data, selectedRecoveryCluster.id),
                    )}
                    canRecover={allows(
                      ctx.access,
                      "cluster.recovery",
                      clusterPlace(data, selectedRecoveryCluster.id),
                    )}
                    onNotify={onNotify}
                    onNavigate={onNavigate}
                  />
                )}
              </>
            )}
          </Stack>
        </Tabs.Panel>
      </Tabs>

      {/* Operation Detail Modal */}
      <Modal
        opened={Boolean(liveSelectedOp)}
        onClose={() => setSelectedOp(null)}
        title={liveSelectedOp ? taskTitle(liveSelectedOp, data.vms) : "Task detail"}
        centered
        size="lg"
        radius="md"
      >
        {liveSelectedOp && (
          <Stack gap="sm">
            <Group justify="space-between" align="center" wrap="wrap">
              <Code fz="xs">{liveSelectedOp.id}</Code>
              <StatusBadge
                status={lastKnown(liveSelectedOp) ? "unknown" : unfinished.has(liveSelectedOp.status) ? "in_progress" : liveSelectedOp.status}
                label={
                  lastKnown(liveSelectedOp)
                    ? "State unknown"
                    : unfinished.has(liveSelectedOp.status)
                      ? "Running"
                      : statusLabel(liveSelectedOp.status)
                }
              />
            </Group>
            {lastKnown(liveSelectedOp) && (
              <Text size="xs" c="orange">
                {LAST_KNOWN_TEXT}
              </Text>
            )}

            <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="xs">
              <Paper p="xs" radius="sm" withBorder style={{ borderColor: "var(--nex-border)" }}>
                <Text size="xs" fw={600} c="dimmed">
                  Kind
                </Text>
                <Text size="xs" ff="monospace">
                  {liveSelectedOp.kind}
                </Text>
              </Paper>
              <Paper p="xs" radius="sm" withBorder style={{ borderColor: "var(--nex-border)" }}>
                <Text size="xs" fw={600} c="dimmed">
                  Target
                </Text>
                <Text size="xs" fw={600}>
                  {taskTarget(liveSelectedOp, data.vms, hostName)}
                </Text>
              </Paper>
              <Paper p="xs" radius="sm" withBorder style={{ borderColor: "var(--nex-border)" }}>
                <Text size="xs" fw={600} c="dimmed">
                  Host
                </Text>
                <Text size="xs" ff="monospace">
                  {hostName(liveSelectedOp.host_id)}
                </Text>
              </Paper>
              <Paper p="xs" radius="sm" withBorder style={{ borderColor: "var(--nex-border)" }}>
                <Text size="xs" fw={600} c="dimmed">
                  Actor
                </Text>
                <Text size="xs">{liveSelectedOp.actor}</Text>
              </Paper>
              <Paper p="xs" radius="sm" withBorder style={{ borderColor: "var(--nex-border)" }}>
                <Text size="xs" fw={600} c="dimmed">
                  Created
                </Text>
                <Text size="xs">{formatDate(liveSelectedOp.created_at)}</Text>
              </Paper>
              <Paper p="xs" radius="sm" withBorder style={{ borderColor: "var(--nex-border)" }}>
                <Text size="xs" fw={600} c="dimmed">
                  Updated
                </Text>
                <Text size="xs">{formatDate(liveSelectedOp.updated_at)}</Text>
              </Paper>
            </SimpleGrid>

            {detachedDiskNote(liveSelectedOp) && (
              <Text size="xs" style={{ overflowWrap: "anywhere" }}>
                {detachedDiskNote(liveSelectedOp)}
              </Text>
            )}

            {liveSelectedOp.error && (
              <InlineAlert
                tone={
                  liveSelectedOp.status === "failed" || liveSelectedOp.status === "needs_attention"
                    ? "error"
                    : "info"
                }
                title={
                  liveSelectedOp.status === "failed" || liveSelectedOp.status === "needs_attention"
                    ? "Error detail"
                    : "Current stage"
                }
              >
                <Text size="xs" style={{ whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
                  {liveSelectedOp.error}
                </Text>
              </InlineAlert>
            )}

            <Group justify="space-between" mt="xs">
              <Group gap="xs">
                {canRetryDraft && (
                  <Button
                    size="xs"
                    variant="light"
                    disabled={busy || unavailable}
                    onClick={() => {
                      reopenDraft(liveSelectedOp.id, ctx.session.username);
                      setSelectedOp(null);
                      onNavigate("vms", { cluster: retryDraftCluster, create: "1" });
                    }}
                  >
                    Edit and try again
                  </Button>
                )}
                {liveSelectedOp.vm_id && data.vms.some((v) => v.id === liveSelectedOp.vm_id) && (
                  <Button
                    size="xs"
                    variant="light"
                    color="nexBlue"
                    leftSection={<IconShow size={14} />}
                    onClick={() => {
                      const vmID = liveSelectedOp.vm_id!;
                      setSelectedOp(null);
                      onNavigate("vms", { drawer: vmID, drawerKind: "vm" });
                    }}
                  >
                    Open VM
                  </Button>
                )}
                {data.hosts.some((h) => h.id === liveSelectedOp.host_id) && (
                  <Button
                    size="xs"
                    variant="light"
                    color="gray"
                    leftSection={<IconHosts size={14} />}
                    onClick={() => {
                      const hid = liveSelectedOp.host_id;
                      setSelectedOp(null);
                      onNavigate("hosts", { drawer: hid, drawerKind: "host" });
                    }}
                  >
                    Open host
                  </Button>
                )}
              </Group>
              <Button size="xs" variant="default" onClick={() => setSelectedOp(null)}>
                Close
              </Button>
            </Group>
          </Stack>
        )}
      </Modal>
    </Stack>
  );
}
