// SPDX-License-Identifier: AGPL-3.0-only
import { useVMHostInventory } from "./useVMHostInventory";
import {
  buildChartRows,
  formatAxisTime,
  lastNonNull,
  useStatsHistory,
  type MonitorRange,
} from "../../vm-telemetry";
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import {
  ActionIcon,
  Badge,
  Box,
  Button,
  Card,
  Checkbox,
  Divider,
  Group,
  Loader,
  Modal,
  NumberInput,
  Paper,
  Progress,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Table,
  Tabs,
  Text,
  Textarea,
  TextInput,
  Tooltip,
} from "@mantine/core";
import {
  IconBackups,
  IconConsole,
  IconCopy,
  IconDelete,
  IconDetach,
  IconDisk,
  IconEdit,
  IconIso,
  IconMetrics,
  IconMigrate,
  IconNotStarted,
  IconOpenExternal,
  IconPassthrough,
  IconPlus,
  IconPower,
  IconProcessor,
  IconProtected,
  IconRefresh,
  IconRestart,
  IconReturn,
  IconSite,
  IconSnapshot,
  IconStart,
  IconStop,
  IconTag,
  IconVm,
  IconWarning,
} from "../../../icons";
import {
  ConfirmModal,
  DrawerTitleRename,
  EmptyOrStaleState,
  InlineAlert,
  MetricAreaChart,
  ResizableDrawer,
  StatusBadge,
  type DrawerRenameBase,
  type MetricSeries,
  type RouteId,
  type ToastMessage,
} from "../..";
import { allows, clusterPlace, refusal, vmAllows } from "../../../access";
import { heldFor, sendHeld } from "../../../backup-held";
import {
  backupOpID,
  collectBackupPageItems,
  pageURL,
  rid,
  loadRecoveryPoints,
  type BackupPolicy,
  type BackupRecoveryPoint,
  type BackupRepository,
  type BackupRun,
  type BackupRunPage,
} from "../../../backup-types";
import { RestoreAdvisories } from "../backups/RestoreParts";
import { attentionOperations, unfinished } from "../../../dock";
import { guestLogoID, guestLogoSrc } from "../../../guest-os";
import {
  assignVMs,
  canonical,
  sourceLabels,
  triggerChip,
  type ClusterHA,
  type HAReport,
} from "../../../ha-policy";
import {
  backupKindLabel,
  capitalize,
  heldRequestID,
  migrationStageLabel,
  relativeTime,
  statusLabel,
  taskLabel,
} from "../../../labels";
import type { Host as ManagedHost, VM, VMDevice } from "../../../managed";
import { vmActionBlocks, type PowerAction } from "../../../object-actions";
import type { ShellContext } from "../../../shell-types";
import {
  policiesCovering,
  ruleSummary,
  scheduleBadge,
  snapshotPoliciesPath,
  type SnapshotPolicy,
} from "../../../snapshot-policy-model";
import {
  diskProvisioningSupported,
  normalizeNewDisk,
  storageSharedLVM,
  storageUsable,
} from "../../../storage-model";
import type { StatsSeries, Operation } from "../../../types";

import {
  adapterNames,
  applyTopology,
  availableBaseline,
  baselineUnavailable,
  busNames,
  cacheHelp,
  cacheLabel,
  cacheNames,
  cpuName,
  cpuSelectionIssue,
  describeNetwork,
  driversDriveReady,
  effectiveBoot,
  fixedCPU,
  guestNames,
  mediaUsable,
  nestedHelp,
  networkUsable,
  readyHost,
  recommendedCPU,
  secureBootText,
  selectCPU,
  selectNested,
  topologyIssue,
  tpmText,
  vmNameIssue,
  type DiskRow,
  type NICRow,
} from "../../../vm-create-model";
import {
  bundleChoice,
  bundleSelected,
  deviceBundles,
  deviceName,
  deviceType,
  hostBoundNote,
  primaryDevice,
  toggleBundle,
  unlistedDevices,
} from "../../../vm-devices-model";
import {
  nextAutoDiskName,
  draftOf,
  editBlocker,
  firmwareIssue,
  normalizationBody,
  renameBody,
  thickGrowIssue,
  updateBody,
} from "../../../vm-edit-model";
import { AttachDetachedDiskModal, DetachDiskModal, MigrateDiskModal } from "./VMDetachedDiskModals";
import { crossSiteGroups, migrateBlocker, moveLabel } from "../../../vm-migrate-model";
import {
  snapshotBlocker,
  snapshotTextIssue,
  type ClusterSnapshot,
} from "../../../vm-snapshots-model";
import {
  deleteBlocker,
  powerActions,
  powerConfirmText,
  staleNote,
  diskMigrating,
  transitionalState,
  vmAddressReason,
  vmStateLabel,
} from "../../../vm-state";
import {
  usbChoice,
  usbRoute,
  usbSelected,
  usbSelection,
  usbSelector,
  type HardwareUSB,
  type VMUSBDevice,
} from "../../../vm-usb";
import {
  CloneSnapshotModal,
  crossSiteKeptCopies,
  crossSiteNeedsAttention,
  formatBytes,
  formatNetworkRate,
  formatRate,
  isCrossSiteMoveActive,
  settleBlocker,
  SnapshotSettleModal,
  VMCrossSiteStatus,
} from "./VMModals";
import { renderCacheOption } from "./CacheOption";
import { tagSuggestions } from "../../../tag-colours";
import { TagEditor } from "../../TagEditor";
import { changeTagColour } from "../../TagColourPicker";


type PCIDeviceInfo = {
  address: string;
  class: string;
  class_id: string;
  vendor: string;
  vendor_id: string;
  device: string;
  device_id: string;
  iommu_group?: number;
  driver?: string;
  bundle?: string[];
  assignable?: boolean;
  blocker?: string;
  reset_helper?: string;
  assigned_vm_id?: string;
};

type HostHardwareReport = {
  host_id?: string;
  observed_at: string;
  pci?: { unavailable?: boolean; reason?: string; devices?: PCIDeviceInfo[] };
  usb?: HardwareUSB;
};

const MONITOR_POLL_MS = 5000;
const MAC_REGEX = /^[0-9a-f][02468ace](:[0-9a-f]{2}){5}$/;
const SNAPSHOT_LIMIT = 32;

function DetailRow({
  label,
  value,
  mono,
}: {
  label: string;
  value: React.ReactNode;
  mono?: boolean;
}) {
  return (
    <Group
      justify="space-between"
      align="center"
      py={7}
      px={10}
      wrap="nowrap"
      gap="sm"
      style={{ borderBottom: "1px solid var(--nex-border-subtle)" }}
    >
      <Text size="xs" fw={500} c="dimmed" style={{ flexShrink: 0 }}>
        {label}
      </Text>
      {typeof value === "string" || typeof value === "number" ? (
        <Text
          size="xs"
          fw={600}
          ff={mono ? "monospace" : undefined}
          ta="right"
          truncate
        >
          {value}
        </Text>
      ) : (
        <Box style={{ display: "flex", justifyContent: "flex-end", minWidth: 0 }}>{value}</Box>
      )}
    </Group>
  );
}

export type VMInspectorDrawerProps = {
  vm: VM | null;
  initialTab?: string;
  opened: boolean;
  onClose: () => void;
  ctx: ShellContext;
  onOpenConsole: (kind: "vm" | "host" | "app", id: string, clusterID?: string) => void;
  onNavigate: (route: RouteId, params?: Record<string, string>) => void;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
  onRequestMigrate: (vm: VM) => void;
  onRequestCrossSite: (vm: VM) => void;
  onRequestDelete: (vm: VM) => void;
  onRequestSettle?: (vm: VM) => void;
};

const VALID_TABS = new Set(["summary", "monitor", "hardware", "snapshots", "backups-ha"]);

function normalizeTab(tab?: string): string {
  if (!tab) return "summary";
  const lower = tab.toLowerCase();
  if (VALID_TABS.has(lower)) return lower;
  if (lower === "configure" || lower === "passthrough") return "hardware";
  if (lower === "backups" || lower === "ha") return "backups-ha";
  return "summary";
}

export function VMInspectorDrawer({
  vm,
  initialTab,
  opened,
  onClose,
  ctx,
  onOpenConsole,
  onNavigate,
  onNotify,
  onRequestMigrate,
  onRequestCrossSite,
  onRequestDelete,
  onRequestSettle,
}: VMInspectorDrawerProps) {
  const { data, access, reload, busy, unavailable } = ctx;
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  const [activeTab, setActiveTab] = useState<string>(() => normalizeTab(initialTab));
  const [logoFailed, setLogoFailed] = useState<string>("");

  // Sync tab when drawer opens for a new target/tab
  useEffect(() => {
    if (opened) {
      setActiveTab(normalizeTab(initialTab));
    }
  }, [opened, vm?.id, initialTab]);

  // Power action states
  const [powerTarget, setPowerTarget] = useState<PowerAction | null>(null);
  const [powerWorking, setPowerWorking] = useState(false);
  const [powerError, setPowerError] = useState("");
  const powerRequests = useRef<Record<string, string>>({});
  const titleRenameRequests = useRef<Record<string, string>>({});

  // Clone modal state (for snapshots or whole VM)
  const [cloneSnap, setCloneSnap] = useState<ClusterSnapshot | null | undefined>(undefined);
  // Local fallback settlement modal state when parent does not manage it
  const [settleOpen, setSettleOpen] = useState(false);
  const host = data.hosts.find((h) => h.id === vm?.host_id);
  const hardwareReport = useVMHostInventory(ctx, opened && activeTab === "hardware" ? host : undefined);

  if (!vm) {
    return (
      <ResizableDrawer opened={false} onClose={onClose} position="right" size="xl">
        <Box />
      </ResizableDrawer>
    );
  }

  const managedHost = host as unknown as ManagedHost | undefined;
  const cluster = data.clusters.find((c) => c.id === vm.cluster_id);
  const master = cluster
    ? (data.hosts.find((h) => h.id === cluster.master_host_id) as unknown as ManagedHost | undefined)
    : undefined;
  const place = clusterPlace(data, vm.cluster_id);
  const blocks = vmActionBlocks(vm, ctx);

  const hostFresh = Boolean(host && !host.revoked && host.connection === "fresh");
  const vmKnown = !unavailable && hostFresh && vm.freshness === "fresh";
  const migrationKnown = !unavailable && master?.connection === "fresh" && !master.revoked;
  const copyingDisk = diskMigrating(vm, host, data.operations);
  const crossSiteActive = isCrossSiteMoveActive(vm);
  const crossSiteKept = crossSiteKeptCopies(vm).length > 0;
  const crossSiteAttention = crossSiteNeedsAttention(vm);
  const transition = vmKnown ? transitionalState(vm.id, data.operations) : "";
  const stateDisplay =
    !vmKnown
      ? "Unknown"
      : copyingDisk || vm.pending_migration?.stage === "migrating"
        ? "Migrating"
        : crossSiteActive
          ? "Moving cross-site"
          : transition || vmStateLabel(vm, true);
  const statusBadgeKey =
    !vmKnown
      ? "stale"
      : copyingDisk || vm.pending_migration?.stage === "migrating" || crossSiteActive
        ? "migrating"
        : transition
          ? "in_progress"
          : vm.state === "shut off"
            ? "stopped"
            : vm.state;

  const migratePermWhy = vmAllows(access, "vm.migrate", place, vm.protected)
    ? ""
    : refusal("migrate this VM");
  const sameClusterMigrateWhy = migratePermWhy || (copyingDisk ? "Wait for disk migration to finish." : migrateBlocker(vm, data, unavailable));
  const sameClusterMigrateLabel =
    !sameClusterMigrateWhy && vm.pending_migration ? moveLabel(vm, data) : "Migrate";
  const hasCrossSiteTarget = crossSiteGroups(vm, data, [], access).some(
    (g) => g.cluster_id !== vm.cluster_id && g.hosts.some((h) => !h.reason),
  );
  const crossSiteWhy =
    migratePermWhy ||
    (unavailable
      ? "Controller inventory could not be loaded."
      : vm.protected
        ? "The Controller appliance is managed from its host's local page."
        : !hasCrossSiteTarget
          ? "No eligible destination cluster available."
          : "");
  const deletePermWhy = vmAllows(access, "vm.delete", place, vm.protected)
    ? ""
    : refusal("delete this VM");
  const deleteWhy = deletePermWhy || (unavailable ? "Inventory unavailable." : deleteBlocker(vm, managedHost));

  const snapshotSettlement = vm.pending_migration?.snapshot_settlement || "";
  const settlementNeeded = snapshotSettlement === "needed";
  const settlementRecorded =
    snapshotSettlement === "pivoted" || snapshotSettlement === "not_pivoted";
  const settlePermWhy = vmAllows(access, "snapshot.revert", place, vm.protected)
    ? ""
    : refusal("settle interrupted snapshot deletes");
  const settleWhy = settlePermWhy || settleBlocker(vm, data, unavailable);
  const openSettle = () => {
    if (onRequestSettle) {
      onRequestSettle(vm);
    } else {
      setSettleOpen(true);
    }
  };

  const submitPower = async (item: PowerAction) => {
    setPowerWorking(true);
    setPowerError("");
    const key = `${vm.id}:${item.action}`;
    powerRequests.current[key] ??= crypto.randomUUID();
    try {
      const res = await apiRef.current<{ operation?: { id?: string } }>(
        `vms/${encodeURIComponent(vm.id)}/power`,
        "POST",
        { request_id: powerRequests.current[key], action: item.action },
      );
      delete powerRequests.current[key];
      onNotify(`${item.label} queued for ${vm.name}.`, {
        tone: "info",
        operationID: res?.operation?.id,
      });
      setPowerTarget(null);
      await reload().catch(() => {});
    } catch (err) {
      setPowerError(err instanceof Error ? err.message : String(err));
    } finally {
      setPowerWorking(false);
    }
  };

  const triggerPower = (item: PowerAction) => {
    setPowerError("");
    const confirmText = powerConfirmText(item, vm);
    if (confirmText) {
      setPowerTarget(item);
    } else {
      void submitPower(item);
    }
  };

  const isDestructivePower =
    powerTarget?.action === "force-stop" ||
    powerTarget?.action === "force-reboot" ||
    Boolean(powerTarget && vm.protected);

  const logoSrc = guestLogoSrc(guestLogoID(vm));
  const activeOps = data.operations.filter(
    (op) => op.vm_id === vm.id && unfinished.has(op.status),
  );

  // The VM's newest task, when it failed: a later task, a dismissal or a day clears it.
  const [lastFailed] = attentionOperations(
    data.operations
      .filter((op) => op.vm_id === vm.id || op.id === vm.operation_id)
      .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at))
      .slice(0, 1),
    ctx.dismissedTasks,
    Date.now(),
  );

  const canRenameVM = vmAllows(access, "vm.edit", place, vm.protected);
  const vmPendingOp = data.operations.some((op) => op.vm_id === vm.id && unfinished.has(op.status));
  const vmRenameBlocker = unavailable
    ? "Controller inventory is unavailable."
    : editBlocker(vm, host) ||
      (vmPendingOp
        ? "Wait for the current VM task to finish."
        : !vmKnown
          ? "The VM's current state is unknown. Wait for its host to report again."
          : vm.state !== "shut off"
            ? "Stop the VM to rename it."
            : "");

  const validateVMRename = (next: string): string => {
    const issue = vmNameIssue(next);
    if (issue) return issue;
    const lower = next.trim().toLowerCase();
    if (
      data.vms.some(
        (other) =>
          other.id !== vm.id &&
          other.host_id === vm.host_id &&
          other.name.trim().toLowerCase() === lower,
      )
    ) {
      return `Another VM on ${host?.hostname || vm.host_id} already uses this name.`;
    }
    return "";
  };

  const handleRenameVM = async (next: string, base: DrawerRenameBase) => {
    const freshList = await apiRef.current<VM[]>("vms");
    const fresh = freshList?.find((v) => v.id === vm.id);
    if (!fresh?.spec) {
      throw new Error("This VM has no definition to update.");
    }
    if (fresh.name.trim() !== base.name.trim()) {
      void reload().catch(() => {});
      throw new Error("This VM was renamed while you were editing. Cancel and try again.");
    }
    const revision = fresh.spec.revision ?? 0;
    const reqKey = `${vm.id}:${revision}:${next}`;
    titleRenameRequests.current[reqKey] ??= crypto.randomUUID();
    const reply = await apiRef.current<{ operation?: { id?: string } }>(
      `vms/${encodeURIComponent(vm.id)}`,
      "PUT",
      {
        ...renameBody(fresh, next),
        expected_revision: revision,
        request_id: titleRenameRequests.current[reqKey],
      },
    );
    delete titleRenameRequests.current[reqKey];
    onNotify(`Renaming VM to ${next}.`, { tone: "success", operationID: reply?.operation?.id });
    await reload().catch(() => {});
  };

  return (
    <>
      <ResizableDrawer
        opened={opened}
        onClose={onClose}
        position="right"
        size="xl"
        padding="md"
        styles={{
          header: {
            backgroundColor: "var(--nex-surface)",
            borderBottom: "1px solid var(--nex-border)",
            paddingBottom: 12,
          },
          body: {
            backgroundColor: "var(--nex-canvas)",
            paddingTop: 14,
          },
        }}
        title={
          <Group gap="xs" wrap="nowrap">
            {logoSrc && logoFailed !== logoSrc ? (
              <img
                src={logoSrc}
                width={28}
                height={28}
                alt=""
                style={{ flexShrink: 0 }}
                onError={() => setLogoFailed(logoSrc)}
              />
            ) : (
              <IconVm size={28} />
            )}
            <Box style={{ minWidth: 0 }}>
              <Group gap={8} align="center" wrap="wrap">
                {canRenameVM ? (
                  <DrawerTitleRename
                    key={`vm:${vm.cluster_id}:${vm.id}`}
                    objectKey={`vm:${vm.cluster_id}:${vm.id}`}
                    value={vm.name}
                    revision={vm.spec?.revision ?? 0}
                    disabledReason={vmRenameBlocker || undefined}
                    validate={validateVMRename}
                    onSave={handleRenameVM}
                  />
                ) : (
                  <Text size="sm" fw={700} truncate>
                    {vm.name}
                  </Text>
                )}
                <StatusBadge
                  status={statusBadgeKey}
                  label={stateDisplay}
                  size="xs"
                  variant={statusBadgeKey === "running" ? "filled" : "light"}
                />
                {settlementNeeded && (
                  <Badge
                    size="xs"
                    variant="light"
                    color="orange"
                    radius="sm"
                    leftSection={<IconWarning size={12} />}
                  >
                    Settlement needed
                  </Badge>
                )}
                {crossSiteKept && (
                  <Badge
                    size="xs"
                    variant="light"
                    color="orange"
                    radius="sm"
                    leftSection={<IconSite size={12} />}
                  >
                    Source copy kept
                  </Badge>
                )}
                {crossSiteAttention && (
                  <Badge
                    size="xs"
                    variant="light"
                    color="red"
                    radius="sm"
                    leftSection={<IconWarning size={12} />}
                  >
                    Move attention
                  </Badge>
                )}
                {vm.protected && (
                  <Badge size="xs" variant="light" color="indigo" radius="sm">
                    Controller appliance
                  </Badge>
                )}
              </Group>
              <Text size="xs" c="dimmed" truncate>
                Host {host?.hostname || vm.host_id} · Cluster {cluster?.name || vm.cluster_id}
              </Text>
            </Box>
          </Group>
        }
      >
        <Stack gap="md">
          {powerError && !powerTarget && (
            <InlineAlert tone="error" withCloseButton onClose={() => setPowerError("")}>
              <Text size="xs">{powerError}</Text>
            </InlineAlert>
          )}

          {/* Quick Action Strip */}
          <Group gap="xs" wrap="wrap">
            {powerActions
              .filter((p) => p.action === "start" || p.action === "shutdown" || p.action === "reboot")
              .map((item) => {
                const why =
                  blocks.power(item) ||
                  (!item.when(vm.state)
                    ? `Unavailable while VM is ${vmStateLabel(vm, vmKnown).toLowerCase()}.`
                    : "");
                const IconComp =
                  item.action === "start"
                    ? IconStart
                    : item.action === "shutdown"
                      ? IconPower
                      : IconRestart;
                return (
                  <Tooltip key={item.action} label={why || item.label} withArrow>
                    <Button
                      size="xs"
                      variant={item.action === "start" && !why ? "filled" : "light"}
                      color={item.action === "start" ? "teal" : item.action === "shutdown" ? "orange" : "nexBlue"}
                      leftSection={<IconComp size={18} />}
                      disabled={busy || powerWorking || unavailable || Boolean(why)}
                      onClick={() => triggerPower(item)}
                    >
                      {item.label}
                    </Button>
                  </Tooltip>
                );
              })}

            <Tooltip label={blocks.console || "Open VM graphical/serial console"} withArrow>
              <Button
                size="xs"
                variant="filled"
                color="nexBlue"
                leftSection={<IconConsole size={18} />}
                disabled={Boolean(blocks.console)}
                onClick={() => onOpenConsole("vm", vm.id, vm.cluster_id)}
              >
                Console
              </Button>
            </Tooltip>

            <Tooltip
              label={
                sameClusterMigrateWhy ||
                (sameClusterMigrateLabel === "Confirm powered off"
                  ? "Confirm silent host is powered off to settle the interrupted move"
                  : "Live migrate or relocate within cluster")
              }
              withArrow
            >
              <Button
                size="xs"
                variant="light"
                color="nexBlue"
                leftSection={<IconMigrate size={18} />}
                disabled={busy || Boolean(sameClusterMigrateWhy)}
                onClick={() => onRequestMigrate(vm)}
              >
                {sameClusterMigrateLabel}
              </Button>
            </Tooltip>

            <Tooltip label={crossSiteWhy || "Move VM to another site or cluster"} withArrow>
              <Button
                size="xs"
                variant="light"
                color="gray"
                leftSection={<IconSite size={18} />}
                disabled={busy || Boolean(crossSiteWhy)}
                onClick={() => onRequestCrossSite(vm)}
              >
                Cross-site
              </Button>
            </Tooltip>

            <Tooltip label={deleteWhy || "Delete virtual machine"} withArrow>
              <Button
                size="xs"
                variant="light"
                color="red"
                leftSection={<IconDelete size={18} />}
                disabled={busy || Boolean(deleteWhy)}
                onClick={() => onRequestDelete(vm)}
              >
                Delete
              </Button>
            </Tooltip>
          </Group>

          {/* Active operations / migration alerts */}
          {!vmKnown && (
            <EmptyOrStaleState
              variant="stale"
              compact
              title="Observed VM state is unknown"
              description={staleNote(vm, managedHost)}
            />
          )}

          {vm.conflict && (
            <InlineAlert tone="warn" py="xs">
              {vm.conflict}
            </InlineAlert>
          )}

          {activeOps.length > 0 && (
            <InlineAlert tone="info" py="xs">
              <Stack gap={4}>
                {activeOps.map((op) => (
                  <Group key={op.id} justify="space-between" gap="xs" wrap="nowrap">
                    <Box style={{ minWidth: 0 }}>
                      <Text size="xs" fw={600}>
                        {taskLabel(op, data.vms)} · {statusLabel(op.status)}
                      </Text>
                      {op.error && <Text size="xs" style={{ overflowWrap: "anywhere" }}>{capitalize(op.error)}</Text>}
                    </Box>
                    <Button
                      size="compact-xs"
                      variant="subtle"
                      color="nexBlue"
                      onClick={() => onNavigate("activity", { tab: "tasks", item: op.id })}
                    >
                      View task
                    </Button>
                  </Group>
                ))}
              </Stack>
            </InlineAlert>
          )}

          {lastFailed && (
            <InlineAlert tone={lastFailed.status === "failed" ? "error" : "warn"} py="xs">
              <Group justify="space-between" gap="xs" wrap="nowrap">
                <Box style={{ minWidth: 0 }}>
                  <Text size="xs" fw={600}>
                    {taskLabel(lastFailed, data.vms)} · {statusLabel(lastFailed.status)}
                  </Text>
                  {lastFailed.error && (
                    <Text size="xs" style={{ overflowWrap: "anywhere" }}>{capitalize(lastFailed.error)}</Text>
                  )}
                </Box>
                <Button
                  size="compact-xs"
                  variant="subtle"
                  color={lastFailed.status === "failed" ? "red" : "orange"}
                  onClick={() => onNavigate("activity", { tab: "tasks", item: lastFailed.id })}
                >
                  View task
                </Button>
              </Group>
            </InlineAlert>
          )}

          {vm.pending_migration && (
            <InlineAlert tone="info" color="violet" py="xs">
              <Stack gap={6}>
                <Text size="xs" fw={600}>
                  {!migrationKnown && "Last reported · "}
                  {vm.pending_migration.live ? "Live migration" : "Relocation"} to{" "}
                  {data.hosts.find((h) => h.id === vm.pending_migration?.target_host_id)?.hostname ||
                    vm.pending_migration.target_host_id}
                  : {migrationStageLabel(vm.pending_migration.stage)}
                </Text>
                {migrationKnown && vm.pending_migration.progress && vm.pending_migration.progress.total_bytes > 0 && (
                  <Progress
                    size="sm"
                    radius="sm"
                    color="violet"
                    value={Math.min(
                      100,
                      Math.round(
                          ((vm.pending_migration.stage === "migrating"
                            ? Math.max(0, vm.pending_migration.progress.total_bytes - vm.pending_migration.progress.remaining_bytes)
                            : vm.pending_migration.progress.processed_bytes) /
                          vm.pending_migration.progress.total_bytes) *
                          100,
                      ),
                    )}
                  />
                )}
                {vm.pending_migration.retargetable && (
                  <Text size="xs" c="dimmed">
                    Core has begun snapshot recovery and allows choosing another target. The old
                    target must undo its part or leave the cluster first.
                  </Text>
                )}
                {settlementRecorded && (
                  <Text size="xs" role="status">
                    Core recorded your outcome for the interrupted snapshot delete (
                    {snapshotSettlement === "pivoted"
                      ? "the VM had already switched to the parent layer"
                      : "the VM never ran on the parent layer"}
                    ). The target host applies it before the move continues; if that host is too
                    old to apply it, update it
                    {vm.pending_migration.retargetable ? " or choose another target" : ""}.
                  </Text>
                )}
              </Stack>
            </InlineAlert>
          )}

          {settlementNeeded && (
            <InlineAlert
              tone="warn"
              py="xs"
              role="status"
              title="Waiting for you: interrupted snapshot delete"
            >
              <Stack gap="xs">
                <Text size="xs">
                  The previous owner stopped in the middle of deleting a snapshot. Core cannot tell
                  from shared storage whether the VM had already switched to the parent layer, so
                  the move waits for you to say which happened.
                </Text>
                <Group gap="xs" wrap="wrap" align="center">
                  <Tooltip
                    label={
                      settleWhy || "Tell Core what happened to the interrupted snapshot delete"
                    }
                    withArrow
                  >
                    <Button
                      size="xs"
                      color="nexBlue"
                      variant="filled"
                      leftSection={<IconSnapshot size={14} />}
                      disabled={busy || Boolean(settleWhy)}
                      onClick={openSettle}
                    >
                      Settle interrupted snapshot delete
                    </Button>
                  </Tooltip>
                  {settleWhy && (
                    <Text size="11px" c="dimmed">
                      {settleWhy}
                    </Text>
                  )}
                </Group>
              </Stack>
            </InlineAlert>
          )}

          <VMCrossSiteStatus
            vm={vm}
            ctx={ctx}
            onNavigate={onNavigate}
            onNotify={onNotify}
          />

          {/* Inspector Tabs */}
          <Tabs
            keepMounted={false}
            value={activeTab}
            onChange={(val) => {
              setActiveTab(val || "summary");
              void ctx.reload();
            }}
            color="nexBlue"
            variant="pills"
            radius="md"
          >
            <Tabs.List
              grow
              style={{
                backgroundColor: "var(--nex-surface)",
                padding: 4,
                borderRadius: "var(--mantine-radius-md)",
                border: "1px solid var(--nex-border)",
                overflowX: "auto",
                flexWrap: "nowrap",
              }}
            >
              <Tabs.Tab value="summary" fz="xs" fw={600} style={{ flexShrink: 0 }}>
                Summary
              </Tabs.Tab>
              <Tabs.Tab value="monitor" fz="xs" fw={600} style={{ flexShrink: 0 }}>
                Monitor
              </Tabs.Tab>
              <Tabs.Tab value="hardware" fz="xs" fw={600} style={{ flexShrink: 0 }}>
                Hardware
              </Tabs.Tab>
              <Tabs.Tab value="snapshots" fz="xs" fw={600} style={{ flexShrink: 0 }}>
                <Group gap={5} justify="center" wrap="nowrap">
                  <span>Snapshots</span>
                  {settlementNeeded && (
                    <Badge size="xs" variant="light" color="orange" radius="sm" px={5}>
                      !
                    </Badge>
                  )}
                </Group>
              </Tabs.Tab>
              <Tabs.Tab value="backups-ha" fz="xs" fw={600} style={{ flexShrink: 0 }}>
                Backups &amp; HA
              </Tabs.Tab>
            </Tabs.List>

            <Tabs.Panel value="summary" pt="sm">
              <SummaryTab
                vm={vm}
                host={managedHost}
                master={master}
                clusterName={cluster?.name || vm.cluster_id}
                stateDisplay={stateDisplay}
                vmKnown={vmKnown}
                ctx={ctx}
                blocks={blocks}
                powerWorking={powerWorking}
                onTriggerPower={triggerPower}
                onNotify={onNotify}
              />
            </Tabs.Panel>

            <Tabs.Panel value="monitor" pt="sm">
              <MonitorTab
                vm={vm}
                online={vmKnown}
                active={opened && activeTab === "monitor"}
                apiRef={apiRef}
              />
            </Tabs.Panel>

            <Tabs.Panel value="hardware" pt="sm">
              {hardwareReport.loading && <Text size="xs" role="status">Reading the host's CPU details…</Text>}
              {hardwareReport.error && <InlineAlert tone="warn">{hardwareReport.error}</InlineAlert>}
              <HardwareTab
                vm={vm}
                host={(hardwareReport.host as ManagedHost | undefined) ?? managedHost}
                master={master}
                clusterName={cluster?.name || vm.cluster_id}
                ctx={ctx}
                apiRef={apiRef}
                onNotify={onNotify}
              />
            </Tabs.Panel>

            <Tabs.Panel value="snapshots" pt="sm">
              <SnapshotsTab
                vm={vm}
                host={managedHost}
                ctx={ctx}
                apiRef={apiRef}
                onNotify={onNotify}
                onClone={(snap) => setCloneSnap(snap)}
                settleWhy={settleWhy}
                onRequestSettle={openSettle}
              />
            </Tabs.Panel>

            <Tabs.Panel value="backups-ha" pt="sm">
              <BackupsAndHATab
                key={vm.id}
                vm={vm}
                clusterName={cluster?.name || vm.cluster_id}
                ctx={ctx}
                apiRef={apiRef}
                onNavigate={onNavigate}
                onNotify={onNotify}
              />
            </Tabs.Panel>
          </Tabs>
        </Stack>
      </ResizableDrawer>

      {/* Destructive power ConfirmModal (force-stop, force-reboot, or protected VM power) */}
      {powerTarget && isDestructivePower && (
        <ConfirmModal
          opened
          onClose={() => {
            setPowerTarget(null);
            setPowerError("");
          }}
          onConfirm={() => submitPower(powerTarget)}
          title={`${powerTarget.label} ${vm.name}?`}
          description={powerConfirmText(powerTarget, vm)}
          targetName={vm.name}
          targetNoun="VM"
          confirmLabel={powerTarget.label}
          confirmColor="red"
          busy={powerWorking}
          error={powerError || undefined}
        />
      )}

      {/* Non-destructive ACPI power confirmation modal (Shut down / Reboot on normal VMs) */}
      {powerTarget && !isDestructivePower && (
        <Modal
          opened
          onClose={
            powerWorking
              ? () => {}
              : () => {
                  setPowerTarget(null);
                  setPowerError("");
                }
          }
          title={`${powerTarget.label} ${vm.name}?`}
          centered
          radius="md"
        >
          <Stack gap="md">
            <Text size="sm" c="dimmed">
              {powerConfirmText(powerTarget, vm)}
            </Text>
            {powerError && (
              <InlineAlert tone="error">
                <Text size="xs">{powerError}</Text>
              </InlineAlert>
            )}
            <Group justify="flex-end" gap="sm">
              <Button
                variant="default"
                size="xs"
                disabled={powerWorking}
                onClick={() => {
                  setPowerTarget(null);
                  setPowerError("");
                }}
              >
                Cancel
              </Button>
              <Button
                color="nexBlue"
                size="xs"
                loading={powerWorking}
                onClick={() => void submitPower(powerTarget)}
              >
                Confirm {powerTarget.label.toLowerCase()}
              </Button>
            </Group>
          </Stack>
        </Modal>
      )}

      {/* Snapshot / VM Clone Modal */}
      <CloneSnapshotModal
        opened={cloneSnap !== undefined}
        onClose={() => setCloneSnap(undefined)}
        vm={vm}
        snap={cloneSnap ?? null}
        ctx={ctx}
      />

      {/* Interrupted snapshot-recovery settlement modal (fallback when not hosted by parent page) */}
      {!onRequestSettle && (
        <SnapshotSettleModal
          opened={settleOpen}
          onClose={() => setSettleOpen(false)}
          vm={vm}
          ctx={ctx}
        />
      )}
    </>
  );
}

// Summary

function SummaryTab({
  vm,
  host,
  master,
  clusterName,
  stateDisplay,
  vmKnown,
  ctx,
  blocks,
  powerWorking,
  onTriggerPower,
  onNotify,
}: {
  vm: VM;
  host?: ManagedHost;
  master?: ManagedHost;
  clusterName: string;
  stateDisplay: string;
  vmKnown: boolean;
  ctx: ShellContext;
  blocks: ReturnType<typeof vmActionBlocks>;
  powerWorking: boolean;
  onTriggerPower: (item: PowerAction) => void;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
}) {
  const { data, access, busy, unavailable, reload } = ctx;
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  const place = clusterPlace(data, vm.cluster_id);
  const canMedia = vmAllows(access, "vm.media", place, vm.protected);
  const drives = ctx.media.controls(vm);

  // Tags & Description quick editor
  const savedTags = vm.spec?.tags ?? [];
  const savedDesc = vm.spec?.description ?? "";
  const [tags, setTags] = useState<string[]>(savedTags);
  const [description, setDescription] = useState(savedDesc);
  const [savingMeta, setSavingMeta] = useState(false);
  const [metaError, setMetaError] = useState("");
  const metaRequestRef = useRef<Record<string, string>>({});

  useEffect(() => {
    setTags(vm.spec?.tags ?? []);
    setDescription(vm.spec?.description ?? "");
    setMetaError("");
  }, [vm.id, vm.spec?.revision]);

  const canEditMeta = vmAllows(access, "vm.edit", place, vm.protected);
  const editWhy =
    (!canEditMeta ? refusal("edit this VM") : "") ||
    editBlocker(vm, host) ||
    (unavailable ? "Inventory is unavailable." : "");
  const metaDirty =
    tags.join(",") !== savedTags.join(",") || description !== savedDesc;
  const tagColours = data.clusters.find((c) => c.id === vm.cluster_id)?.tag_colours;
  const tagOptions = tagSuggestions(
    data.vms.filter((v) => v.cluster_id === vm.cluster_id).map((v) => v.spec?.tags ?? []),
    (ctx.apps?.reports[vm.cluster_id]?.applications ?? []).map((a) => a.application.settings.tags ?? []),
    tagColours,
  );
  const canColourTags =
    !unavailable &&
    allows(access, "tag.colour", place) &&
    master?.connection === "fresh";

  const handleSaveMeta = async () => {
    if (savingMeta || editWhy || !vm.spec) return;
    setSavingMeta(true);
    setMetaError("");
    try {
      const freshList = await apiRef.current<VM[]>("vms");
      const freshVM = freshList?.find((v) => v.id === vm.id) ?? vm;
      if (!freshVM.spec) throw new Error("This VM has no definition to update.");
      const payload = updateBody(freshVM, {
        ...draftOf(freshVM),
        description,
        tags,
      });
      const encoded = JSON.stringify(payload);
      metaRequestRef.current[encoded] ??= crypto.randomUUID();
      await apiRef.current(`vms/${encodeURIComponent(vm.id)}`, "PUT", {
        ...payload,
        request_id: metaRequestRef.current[encoded],
      });
      delete metaRequestRef.current[encoded];
      onNotify(`Updated tags & description for ${vm.name}.`, { tone: "success" });
      await reload().catch(() => {});
    } catch (err) {
      setMetaError(err instanceof Error ? err.message : String(err));
    } finally {
      setSavingMeta(false);
    }
  };

  const guestIPs = vmKnown
    ? (vm.guest?.addresses ?? []).map((a) => a.address).filter(Boolean)
    : [];
  const guestOSLabel =
    vm.guest?.os ||
    (vm.detected_os?.os ? `${vm.detected_os.os} (last detected)` : "") ||
    (vm.spec ? `${guestNames[vm.spec.guest_os] || vm.spec.guest_os} (configured)` : "Unavailable");

  return (
    <Stack gap="md">
      {/* All Power Controls */}
      <Card className="nex-card" p="sm">
        <Text size="xs" fw={700} mb="xs">
          Power controls
        </Text>
        <Group gap="xs" wrap="wrap">
          {powerActions.map((item) => {
            const why =
              blocks.power(item) ||
              (!item.when(vm.state)
                ? `Unavailable while VM is ${vmStateLabel(vm, vmKnown).toLowerCase()}.`
                : "");
            const danger = item.action === "force-stop" || item.action === "force-reboot";
            const IconComp =
              item.action === "start"
                ? IconStart
                : item.action === "force-stop"
                  ? IconStop
                  : item.action === "shutdown"
                    ? IconPower
                    : IconRestart;
            return (
              <Tooltip key={item.action} label={why || item.confirm || item.label} withArrow>
                <Button
                  size="xs"
                  variant="light"
                  color={danger ? "red" : item.action === "start" ? "teal" : "nexBlue"}
                  leftSection={<IconComp size={13} />}
                  disabled={busy || powerWorking || unavailable || Boolean(why)}
                  onClick={() => onTriggerPower(item)}
                >
                  {item.label}
                </Button>
              </Tooltip>
            );
          })}
        </Group>
      </Card>

      {/* Runtime Facts */}
      <Card className="nex-card" p="xs">
        <Text size="xs" fw={700} px={10} py={6}>
          Runtime facts
        </Text>
        <DetailRow label="Observed state" value={stateDisplay} />
        <DetailRow
          label="Cluster"
          value={clusterName}
        />
        <DetailRow
          label="Host assignment"
          value={
            <Badge
              size="xs"
              variant="light"
              color={!unavailable && host?.connection === "fresh" && !host.revoked ? "nexBlue" : "orange"}
              tt="none"
            >
              {host?.hostname || vm.host_id}
              {host && master?.id === host.id ? " · Master" : ""}
            </Badge>
          }
        />
        <DetailRow
          label="Compute"
          value={
            vm.spec
              ? `${vm.spec.cpu.count} vCPU (${cpuName(vm.spec.cpu.model)}) · ${(vm.spec.memory.size_mib / 1024).toFixed(1)} GiB (${vm.spec.memory.mode})`
              : "Configuration hidden"
          }
        />
        {vm.spec && (
          <DetailRow
            label="Firmware & machine"
            value={`${vm.spec.boot.firmware.toUpperCase()} · ${vm.spec.boot.machine || "q35"} · ${secureBootText(vm.spec.boot).split(" · ")[0]} · ${tpmText(vm.spec.boot).split(" · ")[0]}`}
          />
        )}
        <DetailRow
          label="Guest OS"
          value={
            <Group gap={6} justify="flex-end" wrap="nowrap">
              {(() => {
                const logo = guestLogoSrc(guestLogoID(vm));
                return logo ? (
                  <img
                    src={logo}
                    alt=""
                    width={15}
                    height={15}
                    style={{ objectFit: "contain", flexShrink: 0 }}
                  />
                ) : (
                  <IconVm size={14} aria-hidden="true" style={{ flexShrink: 0, opacity: 0.72 }} />
                );
              })()}
              <Text size="xs" fw={600}>
                {guestOSLabel}
              </Text>
            </Group>
          }
        />
        <DetailRow
          label="Guest agent"
          value={<StatusBadge size="xs" status={(vmKnown && vm.guest?.agent) || "unknown"} />}
        />
        <DetailRow
          label="Guest IP addresses"
          value={guestIPs.length ? guestIPs.join(", ") : vmAddressReason(vm, vmKnown)}
          mono={guestIPs.length > 0}
        />
        <DetailRow
          label="Protection & autostart"
          value={
            <Group gap={4} justify="flex-end">
              {vm.protected ? (
                <Badge size="xs" variant="light" color="nexBlue">
                  Protected appliance
                </Badge>
              ) : (
                <Text size="xs" fw={600}>Standard guest</Text>
              )}
              {vm.spec && (
                <StatusBadge
                  size="xs"
                  status={vm.spec.autostart ? "enabled" : "neutral"}
                  label={vm.spec.autostart ? "Autostart on" : "Autostart off"}
                />
              )}
            </Group>
          }
        />
      </Card>

      {/* CD / ISO Media Drives */}
      <Card className="nex-card" p="sm">
        <Group gap="xs" mb="xs">
          <IconIso size={15} />
          <Text size="xs" fw={700}>
            CD / ISO media drives
          </Text>
        </Group>
        {!canMedia ? (
          <Text size="xs" c="dimmed">
            {refusal("change VM media")}
          </Text>
        ) : drives.drives.length === 0 ? (
          <Text size="xs" c="dimmed">
            No CD drives reported for this VM.
          </Text>
        ) : (
          <Stack gap="xs">
            {drives.drives.map((drive) => (
              <Paper
                key={drive.drive}
                p="xs"
                radius="md"
                className="nex-subtle-box"
              >
                <Group justify="space-between" gap="xs" wrap="wrap">
                  <Box style={{ minWidth: 0 }}>
                    <Text size="xs" fw={600}>
                      {drive.label}
                    </Text>
                    <Text size="11px" c="dimmed" truncate>
                      {drive.currentName || "Empty drive"}
                    </Text>
                  </Box>
                  <Group gap="xs" wrap="wrap" maw="100%">
                    <Select
                      size="xs"
                      w={180}
                      maw="100%"
                      aria-label={`Select ISO image for ${drive.label}`}
                      placeholder={
                        drives.options.length
                          ? drive.currentID
                            ? "Change ISO…"
                            : "Insert ISO…"
                          : "No ISOs available"
                      }
                      value={null}
                      disabled={busy || unavailable || Boolean(drives.busy) || !drives.options.length}
                      onChange={(val) => {
                        if (val) drive.onInsert(val);
                      }}
                      data={drives.options.map((o) => ({ value: o.id, label: o.name }))}
                    />
                    {drive.currentID && (
                      <Button
                        size="xs"
                        variant="light"
                        color="orange"
                        disabled={busy || unavailable || Boolean(drives.busy)}
                        onClick={drive.onEject}
                      >
                        Eject
                      </Button>
                    )}
                  </Group>
                </Group>
              </Paper>
            ))}
            {drives.note && (
              <Text size="xs" c="dimmed">
                {drives.note}
              </Text>
            )}
          </Stack>
        )}
      </Card>

      {/* Tags & Description */}
      <Card className="nex-card" p="sm">
        <Group justify="space-between" mb="xs">
          <Group gap="xs">
            <IconTag size={15} />
            <Text size="xs" fw={700}>
              Tags &amp; description
            </Text>
          </Group>
          {metaDirty && canEditMeta && !editWhy && (
            <Button
              size="compact-xs"
              color="nexBlue"
              loading={savingMeta}
              onClick={() => void handleSaveMeta()}
            >
              Save changes
            </Button>
          )}
        </Group>

        <Stack gap="xs">
          <TagEditor
            value={tags}
            onChange={setTags}
            suggestions={tagOptions}
            clusterColours={tagColours}
            onColour={
              canColourTags
                ? (tag, hex) => void changeTagColour(ctx.api, onNotify, vm.cluster_id, tag, hex)
                : undefined
            }
            disabled={savingMeta || Boolean(editWhy)}
          />

          <Textarea
            label="Description"
            size="xs"
            placeholder="No description recorded"
            value={description}
            disabled={savingMeta || Boolean(editWhy)}
            onChange={(e) => setDescription(e.currentTarget.value)}
            maxLength={4096}
            autosize
            minRows={2}
            maxRows={4}
          />

          {metaError && (
            <InlineAlert tone="error" py="xs">
              <Text size="xs">{metaError}</Text>
            </InlineAlert>
          )}
        </Stack>
      </Card>
    </Stack>
  );
}

// Live monitor (GET vms/:id/stats)

function MonitorTab({
  vm,
  online,
  active,
  apiRef,
}: {
  vm: VM;
  online: boolean;
  active: boolean;
  apiRef: React.MutableRefObject<ShellContext["api"]>;
}) {
  const [range, setRange] = useState<MonitorRange>("10m");
  const { history, loading, error, reload } = useStatsHistory({
    api: apiRef.current,
    path: online ? `vms/${encodeURIComponent(vm.id)}/stats?range=${range}` : null,
    enabled: active,
    offlineError: "Host is offline or not reporting; live VM telemetry is unavailable.",
    pollMs: range === "10m" ? MONITOR_POLL_MS : range === "24h" ? 60_000 : undefined,
  });

  const cpuSeries = useMemo(() => {
    const list = (history?.series ?? []).filter(
      (s) => s.group === "cpu" && s.values.some((v) => v != null),
    );
    const total = list.find((s) => s.key.endsWith(".total"));
    return total ? [total] : list.slice(0, 2);
  }, [history]);

  const memSeries = useMemo(
    () =>
      (history?.series ?? [])
        .filter((s) => s.group === "memory" && s.values.some((v) => v != null))
        .slice(0, 2),
    [history],
  );

  const diskSeries = useMemo(
    () =>
      (history?.series ?? [])
        .filter(
          (s) =>
            s.group === "disk" &&
            s.unit === "bytes_per_second" &&
            s.values.some((v) => v != null),
        )
        .slice(0, 3),
    [history],
  );

  const netSeries = useMemo(
    () =>
      (history?.series ?? [])
        .filter(
          (s) =>
            s.group === "network" &&
            s.unit === "bytes_per_second" &&
            s.values.some((v) => v != null),
        )
        .slice(0, 3),
    [history],
  );

  const palette = ["var(--nex-chart-cpu)", "var(--nex-chart-memory)", "var(--nex-workload-storage)", "var(--nex-workload-networks)"];
  const toMetricSeries = (list: StatsSeries[]): MetricSeries[] =>
    list.map((s, idx) => ({
      name: s.key,
      label: s.label || s.key,
      color: palette[idx % palette.length],
    }));

  const cpuData = useMemo(() => buildChartRows(history, cpuSeries, ms => formatAxisTime(ms, range)), [history, cpuSeries, range]);
  const memData = useMemo(() => buildChartRows(history, memSeries, ms => formatAxisTime(ms, range)), [history, memSeries, range]);
  const diskData = useMemo(() => buildChartRows(history, diskSeries, ms => formatAxisTime(ms, range)), [history, diskSeries, range]);
  const netData = useMemo(() => buildChartRows(history, netSeries, ms => formatAxisTime(ms, range)), [history, netSeries, range]);

  const latestCPU = lastNonNull(cpuSeries[0]?.values);
  const latestMem = lastNonNull(memSeries[0]?.values);
  const latestDisk = diskSeries.reduce(
    (sum, s) => sum + (lastNonNull(s.values) ?? 0),
    0,
  );
  const latestNet = netSeries.reduce(
    (sum, s) => sum + (lastNonNull(s.values) ?? 0),
    0,
  );
  const rangeLabel =
    range === "10m"
      ? "Last 10 minutes"
      : range === "24h"
        ? "Last 24 hours"
        : range === "30d"
          ? "Last 30 days"
          : "Last year";

  return (
    <Stack gap="md">
      <Group justify="space-between" align="center" wrap="wrap" gap="xs">
        <SegmentedControl
          size="xs"
          color="nexBlue"
          value={range}
          onChange={(val) => setRange(val as MonitorRange)}
          data={[
            { value: "10m", label: "10m · Live" },
            { value: "24h", label: "24h" },
            { value: "30d", label: "30d" },
            { value: "1y", label: "1y" },
          ]}
        />
        <Button
          size="xs"
          variant="light"
          color="nexBlue"
          leftSection={<IconRefresh size={14} />}
          loading={loading}
          onClick={reload}
        >
          Refresh
        </Button>
      </Group>

      {error && (
        <EmptyOrStaleState
          variant={online ? "error" : "stale"}
          compact
          title={online ? "Telemetry query failed" : "Live monitor unavailable"}
          description={error}
          actionLabel={online ? "Retry" : undefined}
          onAction={online ? reload : undefined}
        />
      )}

      {loading && !history && !error && (
        <EmptyOrStaleState
          variant="loading"
          compact
          title="Loading VM metrics…"
          description="Requesting historical telemetry from Nex Core."
        />
      )}

      {(!loading || history) && !error && (
        <Stack gap="sm">
          <Card className="nex-card" p="sm">
            <Group justify="space-between" mb={6} gap="xs" wrap="wrap">
              <Group gap={6}>
                <IconMetrics size={15} />
                <Text size="xs" fw={700}>
                  CPU utilization (%)
                </Text>
                <Text size="11px" c="dimmed">
                  · {rangeLabel}
                </Text>
              </Group>
              <Badge size="xs" variant="light" color="nexBlue">
                {latestCPU != null ? `${latestCPU.toFixed(1)}%` : "-"}
              </Badge>
            </Group>
            <MetricAreaChart
              data={cpuData}
              series={toMetricSeries(cpuSeries)}
              unit="%"
              height={165}
              live={range === "10m"}
              valueFormatter={(v) => `${v.toFixed(1)}%`}
              emptyMessage="No CPU samples recorded for this timeframe."
            />
          </Card>

          <Card className="nex-card" p="sm">
            <Group justify="space-between" mb={6} gap="xs" wrap="wrap">
              <Group gap={6}>
                <Text size="xs" fw={700}>
                  Memory usage (bytes)
                </Text>
                <Text size="11px" c="dimmed">
                  · {rangeLabel}
                </Text>
              </Group>
              <Badge size="xs" variant="light" color="indigo">
                {formatBytes(latestMem, "-")}
              </Badge>
            </Group>
            <MetricAreaChart
              data={memData}
              series={toMetricSeries(memSeries)}
              height={165}
              live={range === "10m"}
              valueFormatter={(v) => formatBytes(v, "-")}
              emptyMessage="No memory samples recorded for this timeframe."
            />
          </Card>

          <Card className="nex-card" p="sm">
            <Group justify="space-between" mb={6} gap="xs" wrap="wrap">
              <Group gap={6}>
                <Text size="xs" fw={700}>
                  Disk I/O throughput (bytes/s)
                </Text>
                <Text size="11px" c="dimmed">
                  · {rangeLabel}
                </Text>
              </Group>
              <Badge size="xs" variant="light" color="teal">
                {diskSeries.length ? formatRate(latestDisk, "-") : "-"}
              </Badge>
            </Group>
            <MetricAreaChart
              data={diskData}
              series={toMetricSeries(diskSeries)}
              height={165}
              live={range === "10m"}
              valueFormatter={(v) => formatRate(v, "-")}
              emptyMessage="No disk throughput samples recorded for this timeframe."
            />
          </Card>

          <Card className="nex-card" p="sm">
            <Group justify="space-between" mb={6} gap="xs" wrap="wrap">
              <Group gap={6}>
                <Text size="xs" fw={700}>
                  Network throughput (bits/s)
                </Text>
                <Text size="11px" c="dimmed">
                  · {rangeLabel}
                </Text>
              </Group>
              <Badge size="xs" variant="light" color="violet">
                {netSeries.length ? formatNetworkRate(latestNet, "-") : "-"}
              </Badge>
            </Group>
            <MetricAreaChart
              data={netData}
              series={toMetricSeries(netSeries)}
              height={165}
              live={range === "10m"}
              valueFormatter={(v) => formatNetworkRate(v, "-")}
              emptyMessage="No network throughput samples recorded for this timeframe."
            />
          </Card>
        </Stack>
      )}
    </Stack>
  );
}

// Hardware changes use PUT /api/v1/vms/:id. PCI and USB options come from hosts/:id/hardware.

function HardwareTab({
  vm,
  host,
  master,
  clusterName,
  ctx,
  apiRef,
  onNotify,
}: {
  vm: VM;
  host?: ManagedHost;
  master?: ManagedHost;
  clusterName: string;
  ctx: ShellContext;
  apiRef: React.MutableRefObject<ShellContext["api"]>;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
}) {
  const { data, access, reload, unavailable } = ctx;
  const place = clusterPlace(data, vm.cluster_id);
  const canReadConfig = allows(access, "config.read", place);
  const canEdit = vmAllows(access, "vm.edit", place, vm.protected);

  if (!canReadConfig) {
    return (
      <EmptyOrStaleState
        variant="empty"
        compact
        title="Configuration access required"
        description={refusal("read VM hardware configuration")}
      />
    );
  }

  if (!vm.spec) {
    return (
      <EmptyOrStaleState
        variant="empty"
        compact
        title="No editable definition"
        description="This VM does not expose a managed Nex Core hardware specification."
      />
    );
  }

  return (
    <HardwareEditorBody
      key={`${vm.id}:${vm.spec.revision ?? 0}`}
      vm={vm}
      host={host}
      master={master}
      clusterName={clusterName}
      canEdit={canEdit}
      ctx={ctx}
      apiRef={apiRef}
      onNotify={onNotify}
    />
  );
}

function HardwareEditorBody({
  vm,
  host,
  master,
  clusterName,
  canEdit,
  ctx,
  apiRef,
  onNotify,
}: {
  vm: VM;
  host?: ManagedHost;
  master?: ManagedHost;
  clusterName: string;
  canEdit: boolean;
  ctx: ShellContext;
  apiRef: React.MutableRefObject<ShellContext["api"]>;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
}) {
  const { data, access, reload, unavailable } = ctx;
  const spec = vm.spec!;
  const running = vm.state === "running";
  const hosts = data.hosts as unknown as ManagedHost[];
  const place = clusterPlace(data, vm.cluster_id);

  const [draft, setDraft] = useState(() => draftOf(vm));
  const [nvramAck, setNvramAck] = useState(false);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState("");
  const [attachDetachedOpen, setAttachDetachedOpen] = useState(false);
  const [migrateDiskTarget, setMigrateDiskTarget] = useState<DiskRow | null>(null);
  const [detachDiskTarget, setDetachDiskTarget] = useState<DiskRow | null>(null);
  const [hwReport, setHwReport] = useState<HostHardwareReport | null>(null);
  const [hwLoading, setHwLoading] = useState(false);
  const [hwError, setHwError] = useState("");
  const [hwTick, setHwTick] = useState(0);
  const [usbMode, setUsbMode] = useState<"device" | "port">("device");
  const requestRef = useRef<Record<string, string>>({});

  const savedDisks = spec.disks || [];
  const existingDisks = useMemo(() => new Set(savedDisks.map((d) => d.name)), [spec.disks]);
  const canManageDisks =
    vmAllows(access, "vm.edit", place, vm.protected) && allows(access, "storage.manage", place);
  const hasHardwareEdits = JSON.stringify(draft) !== JSON.stringify(draftOf(vm));
  const attachDetachedWhy = working
    ? "Wait for the current action to finish"
    : hasHardwareEdits
      ? "Save or discard hardware edits before attaching a disk"
      : running || vm.state !== "shut off"
        ? "Stop the VM before attaching a disk"
        : savedDisks.length >= 8
          ? "A VM allows at most 8 disks"
          : "";
  const detachDiskWhy = working
    ? "Wait for the current action to finish"
    : hasHardwareEdits
      ? "Save or discard hardware edits before detaching a disk"
      : running || vm.state !== "shut off"
        ? "Stop the VM before detaching a disk"
        : "";
  const migrateDiskWhy = working
    ? "Wait for the current action to finish"
    : hasHardwareEdits
      ? "Save or discard hardware edits before migrating a disk"
      : vm.freshness !== "fresh"
        ? "Wait for the host to report the VM state"
        : vm.state !== "shut off"
          ? "Stop the VM before migrating a disk"
          : "";
  const savedSizes = useMemo(
    () => new Map((spec.disks || []).map((d) => [d.name, d.size_gib])),
    [spec.disks],
  );
  const existingNICIds = useMemo(
    () => new Set((spec.nics || []).map((n) => n.id).filter(Boolean)),
    [spec.nics],
  );
  const legacyNICs = Boolean(spec.nics?.some((n) => !n.id));

  const permWhy = canEdit ? "" : refusal("edit VM hardware");
  const blocker = permWhy || editBlocker(vm, host) || (unavailable ? "Inventory is unavailable." : "") ||
    (diskMigrating(vm, data.hosts.find(h => h.id === vm.host_id), data.operations)
      ? "Wait for disk migration to finish before editing hardware." : "");
  const readOnly = Boolean(blocker);
  const cpuLocked = readOnly || vm.state !== "shut off" || working;
  const checksumLocked =
    readOnly ||
    working ||
    unavailable ||
    vm.state !== "shut off" ||
    vm.freshness !== "fresh" ||
    !host ||
    !readyHost(host) ||
    !master ||
    !readyHost(master);

  const hostStorage = useMemo(
    () => data.storage.filter((s) => storageUsable(s, vm.host_id)),
    [data.storage, vm.host_id],
  );
  const hostNetworks = useMemo(
    () =>
      data.networks
        .filter((n) => networkUsable(n, vm.host_id, hosts))
        .sort((a, b) => (a.vlan || 0) - (b.vlan || 0) || a.name.localeCompare(b.name)),
    [data.networks, vm.host_id, hosts],
  );
  const availableMedia = useMemo(
    () => data.media.filter((m) => mediaUsable(m, vm.host_id, data.storage)),
    [data.media, vm.host_id, data.storage],
  );

  // Fetch host hardware report for PCI / USB passthrough via apiRef
  const canReadHW =
    !unavailable &&
    Boolean(host && !host.revoked && host.connection === "fresh");

  useEffect(() => {
    if (!canReadHW || !host) {
      setHwReport(null);
      return;
    }
    let active = true;
    setHwLoading(true);
    setHwError("");
    apiRef.current<HostHardwareReport>(`hosts/${encodeURIComponent(host.id)}/hardware`)
      .then((res) => {
        if (active) setHwReport(res);
      })
      .catch((err) => {
        if (active) setHwError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (active) setHwLoading(false);
      });
    return () => {
      active = false;
    };
  }, [canReadHW, host?.id, hwTick]);

  const maxCPUs = Math.min(host?.inventory?.cpu_count || 64, 64);
  const maxMiB = Math.min(
    host?.inventory ? Math.floor(host.inventory.memory_bytes / 1024 ** 2) : 262144,
    262144,
  );
  const baseline = availableBaseline(host);
  const savedRecommended = fixedCPU(draft.cpu) && recommendedCPU(draft.cpu, draft.boot.machine, host);
  const baselineWarn = baselineUnavailable(host);
  const cpuIssue = cpuSelectionIssue(draft.cpu);
  const topoIssue = topologyIssue(draft.cpu);
  const thickIssue = thickGrowIssue(running, draft.disks, savedSizes, data.storage);
  const diskNames = draft.disks.map((d) => d.name);
  const diskIssue =
    diskNames.some((n, i) => diskNames.indexOf(n) !== i)
        ? "Disk names must be unique within this VM."
        : draft.disks.some((d) => d.size_gib < (savedSizes.get(d.name) ?? 0))
          ? "Existing disks can only be grown, never shrunk."
          : thickIssue ||
            (draft.disks.some(
              (d) =>
                !existingDisks.has(d.name) &&
                !diskProvisioningSupported(hostStorage.find((s) => s.id === d.storage_id), d.thin),
            )
              ? "Select VM-ready storage and a supported provisioning mode for every new disk."
              : "");
  const macs = draft.nics.map((n) => n.mac).filter(Boolean);
  const macIssue = macs.some((m) => !MAC_REGEX.test(m))
    ? "Manual MAC must be six lower-case hex octets separated by colons (unicast)."
    : macs.includes("00:00:00:00:00:00")
      ? "00:00:00:00:00:00 is not valid."
      : macs.some((m, i) => macs.indexOf(m) !== i)
        ? "MAC addresses must be unique within this VM."
        : "";
  const dropsNVRAM = spec.boot.firmware === "uefi" && draft.boot.firmware === "bios";
  const fwIssue = firmwareIssue(spec.boot.firmware, draft.boot.firmware, nvramAck);

  const pciLocked = readOnly || running || vm.freshness !== "fresh" || host?.connection !== "fresh";
  const usbLocked =
    readOnly ||
    vm.freshness !== "fresh" ||
    host?.connection !== "fresh" ||
    (vm.state !== "shut off" && !running);

  const pciBundles = useMemo(
    () =>
      hwReport?.pci && !hwReport.pci.unavailable
        ? deviceBundles(hwReport.pci.devices ?? [])
        : [],
    [hwReport],
  );
  const heldUnlistedPCI = useMemo(
    () => unlistedDevices(draft.devices, pciBundles),
    [draft.devices, pciBundles],
  );
  const usbInventory = hwReport?.usb && !hwReport.usb.unavailable ? hwReport.usb.devices ?? [] : [];

  const missingNetwork = draft.nics.findIndex(nic =>
    !spec.nics?.some(saved => saved.id === nic.id && saved.network_id === nic.network_id) &&
    !hostNetworks.some(n => n.id === nic.network_id));
  const validationIssue =
    vmNameIssue(draft.name) || cpuIssue || topoIssue || diskIssue || macIssue || fwIssue ||
    (missingNetwork >= 0 ? `Select an available network for Interface ${missingNetwork + 1}, or remove it.` : "");

  const handleSave = async (e: FormEvent) => {
    e.preventDefault();
    if (working || readOnly || validationIssue || legacyNICs) return;
    setWorking(true);
    setError("");
    const nextDraft = {
      ...draft,
      memory:
        draft.devices.length > 0 && draft.memory.mode !== "dedicated"
          ? { ...draft.memory, mode: "dedicated" }
          : draft.memory,
    };
    const payload = updateBody(vm, nextDraft);
    const key = JSON.stringify(payload);
    requestRef.current[key] ??= crypto.randomUUID();
    try {
      const { operation } = await apiRef.current<{ operation: Operation }>(
        `vms/${encodeURIComponent(vm.id)}`, "PUT",
        { ...payload, request_id: requestRef.current[key] },
      );
      delete requestRef.current[key];
      onNotify(`Applying hardware changes to ${vm.name}…`, {
        tone: "info",
        operationID: operation.id,
        done: `Hardware changes applied to ${nextDraft.name}.`,
      });
      await reload().catch(() => {});
    } catch (err) {
      const code = (err as { status?: number })?.status;
      if (code && [400, 404].includes(code)) delete requestRef.current[key];
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setWorking(false);
    }
  };

  const handleNormalizeNICs = async () => {
    if (working || readOnly) return;
    setWorking(true);
    setError("");
    const payload = normalizationBody(vm);
    const key = JSON.stringify(payload);
    requestRef.current[key] ??= crypto.randomUUID();
    try {
      await apiRef.current(`vms/${encodeURIComponent(vm.id)}`, "PUT", {
        ...payload,
        request_id: requestRef.current[key],
      });
      delete requestRef.current[key];
      onNotify(`Network interface initialization requested for ${vm.name}.`, { tone: "info" });
      await reload().catch(() => {});
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setWorking(false);
    }
  };

  const cpuModels = useMemo(() => {
    const opts: { value: string; label: string; disabled?: boolean }[] = [];
    if (fixedCPU(draft.cpu)) {
      opts.push({
        value: "__saved-baseline",
        label: `${draft.cpu.model}${savedRecommended ? " (Recommended)" : ""}`,
      });
    }
    if (host) {
      opts.push({
        value: "__cluster-baseline",
        label: baseline
          ? `Cluster CPU baseline · ${baseline.model}${savedRecommended ? "" : " (Recommended)"}`
          : "Cluster CPU baseline · unavailable",
        disabled: !baseline,
      });
    }
    opts.push(
      { value: "host-passthrough", label: "Host passthrough" },
      { value: "host-model", label: "Host model" },
    );
    for (const m of host?.inventory?.cpu_models ?? []) {
      if (m !== "host-passthrough" && m !== "host-model") {
        opts.push({ value: m, label: cpuName(m) });
      }
    }
    return opts;
  }, [draft.cpu, host, baseline, savedRecommended]);

  const uefi = draft.boot.firmware === "uefi";

  return (
    <>
    <form onSubmit={handleSave}>
      <Stack gap="md">
        {blocker && (
          <InlineAlert tone="warn" py="xs">
            <Text size="xs">{blocker}</Text>
          </InlineAlert>
        )}

        {!blocker && running && (
          <InlineAlert tone="info" py="xs">
            <Text size="xs">
              VM is running. CPU, memory, name, firmware, and PCI passthrough changes require the VM
              to be shut off; disks, NICs, ISO media, description, and live USB (when supported) can
              still be edited.
            </Text>
          </InlineAlert>
        )}

        {/* Compute & Firmware */}
        <Card className="nex-card" p="sm">
          <Group gap="xs" mb="xs">
            <IconProcessor size={15} />
            <Text size="xs" fw={700}>
              Compute &amp; firmware
            </Text>
          </Group>
          <Stack gap="xs">
            <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="xs">
              <TextInput
                size="xs"
                label="VM name"
                disabled={readOnly || running || working}
                value={draft.name}
                maxLength={200}
                onChange={(e) => setDraft((d) => ({ ...d, name: e.currentTarget.value }))}
              />
              <Select
                size="xs"
                label="Guest OS family"
                disabled={readOnly || working}
                value={draft.guest_os}
                onChange={(val) => setDraft((d) => ({ ...d, guest_os: val || "other" }))}
                data={[
                  { value: "linux", label: "Linux" },
                  { value: "windows", label: "Windows" },
                  { value: "other", label: "Other" },
                ]}
                leftSection={
                  draft.guest_os === "linux" || draft.guest_os === "windows" ? (
                    <img
                      src={guestLogoSrc(draft.guest_os)}
                      width={15}
                      height={15}
                      alt=""
                      aria-hidden="true"
                      style={{ display: "block", objectFit: "contain" }}
                    />
                  ) : (
                    <IconVm size={14} aria-hidden="true" />
                  )
                }
                renderOption={({ option }) => {
                  const src =
                    option.value === "linux" || option.value === "windows"
                      ? guestLogoSrc(option.value)
                      : undefined;
                  return (
                    <Group gap={8} wrap="nowrap">
                      {src ? (
                        <img
                          src={src}
                          width={16}
                          height={16}
                          alt=""
                          aria-hidden="true"
                          style={{ display: "block", objectFit: "contain", flexShrink: 0 }}
                        />
                      ) : (
                        <IconVm
                          size={15}
                          aria-hidden="true"
                          style={{ flexShrink: 0 }}
                        />
                      )}
                      <Text size="xs">{option.label}</Text>
                    </Group>
                  );
                }}
                allowDeselect={false}
              />
            </SimpleGrid>

            <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="xs">
              <NumberInput
                size="xs"
                label="vCPUs"
                min={1}
                max={maxCPUs}
                disabled={readOnly || running || working}
                value={draft.cpu.count}
                onChange={(val) =>
                  setDraft((d) => ({
                    ...d,
                    cpu: { ...d.cpu, count: typeof val === "number" ? val : 1 },
                  }))
                }
              />
              <NumberInput
                size="xs"
                label="Memory (MiB)"
                min={512}
                max={maxMiB}
                step={256}
                disabled={readOnly || running || working}
                value={Math.round(draft.memory.size_mib)}
                onChange={(val) =>
                  setDraft((d) => ({
                    ...d,
                    memory: { ...d.memory, size_mib: typeof val === "number" ? val : 512 },
                  }))
                }
              />
              <Select
                size="xs"
                label="Memory mode"
                disabled={readOnly || running || working}
                value={draft.memory.mode}
                onChange={(val) =>
                  setDraft((d) => ({
                    ...d,
                    memory: { ...d.memory, mode: val || "dedicated" },
                  }))
                }
                data={[
                  { value: "dedicated", label: "Dedicated" },
                  { value: "maximum", label: "Maximum", disabled: draft.devices.length > 0 },
                ]}
                allowDeselect={false}
              />
            </SimpleGrid>

            <SimpleGrid cols={{ base: 1, sm: 4 }} spacing="xs">
              <Select
                size="xs"
                label="CPU model"
                disabled={cpuLocked}
                value={fixedCPU(draft.cpu) ? "__saved-baseline" : draft.cpu.model}
                onChange={(val) => {
                  if (!val) return;
                  setDraft((d) => ({
                    ...d,
                    cpu: selectCPU(d.cpu, val, host),
                    ...(val === "__cluster-baseline" && baseline
                      ? { boot: { ...d.boot, machine: baseline.machine } }
                      : {}),
                  }));
                }}
                data={cpuModels}
                allowDeselect={false}
              />
              <NumberInput
                size="xs"
                label="Sockets"
                placeholder="Auto"
                min={1}
                max={maxCPUs}
                disabled={readOnly || running || working}
                value={draft.cpu.sockets || ""}
                onChange={(val) =>
                  setDraft((d) => ({
                    ...d,
                    cpu: applyTopology(d.cpu, "sockets", typeof val === "number" ? val : 0),
                  }))
                }
              />
              <NumberInput
                size="xs"
                label="Cores"
                placeholder="Auto"
                min={1}
                max={maxCPUs}
                disabled={readOnly || running || working}
                value={draft.cpu.cores || ""}
                onChange={(val) =>
                  setDraft((d) => ({
                    ...d,
                    cpu: applyTopology(d.cpu, "cores", typeof val === "number" ? val : 0),
                  }))
                }
              />
              <NumberInput
                size="xs"
                label="Threads"
                placeholder="Auto"
                min={1}
                max={maxCPUs}
                disabled={readOnly || running || working}
                value={draft.cpu.threads || ""}
                onChange={(val) =>
                  setDraft((d) => ({
                    ...d,
                    cpu: applyTopology(d.cpu, "threads", typeof val === "number" ? val : 0),
                  }))
                }
              />
            </SimpleGrid>

            {baselineWarn && (
              <Text size="11px" c="orange">
                {baselineWarn}
              </Text>
            )}

            {spec.cpu.nested == null || draft.cpu.nested == null ? (
              <Select
                size="xs"
                label="Nested virtualization"
                description={
                  draft.cpu.nested == null ? "Currently decided by the CPU model." : nestedHelp
                }
                disabled={cpuLocked}
                value={draft.cpu.nested == null ? "model" : draft.cpu.nested ? "on" : "off"}
                onChange={(val) => {
                  if (!val) return;
                  const next = val === "on" ? true : val === "off" ? false : undefined;
                  setDraft((d) => ({ ...d, cpu: selectNested(d.cpu, next, host) }));
                }}
                data={[
                  { value: "model", label: "Decided by CPU model" },
                  { value: "off", label: "Off" },
                  { value: "on", label: "On" },
                ]}
                allowDeselect={false}
              />
            ) : (
              <Switch
                size="xs"
                label="Nested virtualization"
                description={nestedHelp}
                disabled={cpuLocked}
                checked={Boolean(draft.cpu.nested)}
                onChange={(e) => {
                  const nested = e.currentTarget.checked;
                  setDraft((d) => ({ ...d, cpu: selectNested(d.cpu, nested, host) }));
                }}
              />
            )}

            {fixedCPU(draft.cpu) && (
              <Switch
                size="xs"
                label="Keep this CPU when hosts change"
                description="Nex won't adjust it to suit every host, so this VM may not run on some of them."
                disabled={cpuLocked}
                checked={Boolean(draft.cpu.keep)}
                onChange={(e) => {
                  const keep = e.currentTarget.checked || undefined;
                  setDraft((d) => ({ ...d, cpu: { ...d.cpu, keep } }));
                }}
              />
            )}

            <SimpleGrid cols={{ base: 1, sm: 4 }} spacing="xs">
              <Select
                size="xs"
                label="Firmware"
                disabled={readOnly || running || working}
                value={draft.boot.firmware}
                onChange={(val) =>
                  setDraft((d) => ({ ...d, boot: { ...d.boot, firmware: val || "uefi" } }))
                }
                data={[
                  { value: "uefi", label: "UEFI" },
                  { value: "bios", label: "BIOS" },
                ]}
                allowDeselect={false}
              />
              <TextInput
                size="xs"
                label="Machine"
                placeholder="q35"
                disabled={readOnly || running || working}
                value={draft.boot.machine}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, boot: { ...d.boot, machine: e.currentTarget.value } }))
                }
              />
              <Select
                size="xs"
                label="Secure Boot"
                disabled={readOnly || running || working || !uefi}
                value={uefi ? (draft.boot.secure_boot === "off" ? "off" : "on") : "none"}
                onChange={(val) =>
                  setDraft((d) => ({ ...d, boot: { ...d.boot, secure_boot: val || "on" } }))
                }
                data={
                  uefi
                    ? [
                        { value: "on", label: "On" },
                        { value: "off", label: "Off" },
                      ]
                    : [{ value: "none", label: "N/A (BIOS)" }]
                }
                allowDeselect={false}
              />
              <Select
                size="xs"
                label="TPM"
                disabled={readOnly || running || working || !uefi}
                value={uefi ? (draft.boot.tpm === "2.0" ? "2.0" : "none") : "none"}
                onChange={(val) =>
                  setDraft((d) => ({ ...d, boot: { ...d.boot, tpm: val || "none" } }))
                }
                data={
                  uefi
                    ? [
                        { value: "2.0", label: "TPM 2.0" },
                        { value: "none", label: "None" },
                      ]
                    : [{ value: "none", label: "N/A (BIOS)" }]
                }
                allowDeselect={false}
              />
            </SimpleGrid>

            {dropsNVRAM && (
              <InlineAlert tone="warn" py="xs">
                <Stack gap={6}>
                  <Text size="xs">
                    Switching from UEFI to BIOS permanently deletes the VM&apos;s UEFI variable
                    store (NVRAM).
                  </Text>
                  <Checkbox
                    size="xs"
                    checked={nvramAck}
                    onChange={(e) => setNvramAck(e.currentTarget.checked)}
                    label="I understand the UEFI variable store will be deleted"
                  />
                </Stack>
              </InlineAlert>
            )}

            <Switch
              size="xs"
              label="Start automatically when host boots"
              disabled={readOnly || working}
              checked={draft.autostart}
              onChange={(e) => setDraft((d) => ({ ...d, autostart: e.currentTarget.checked }))}
            />
          </Stack>
        </Card>

        {/* Disks */}
        <Card className="nex-card" p="sm">
          <Group justify="space-between" mb="xs">
            <Text size="xs" fw={700}>
              Disks ({draft.disks.length})
            </Text>
            {!readOnly && (
              <Group gap={6}>
                <Button
                  size="compact-xs"
                  variant="light"
                  color="nexBlue"
                  leftSection={<IconPlus size={12} />}
                  disabled={working || draft.disks.length >= 8}
                  onClick={() => {
                    const store = hostStorage.length === 1 ? hostStorage[0] : undefined;
                    const nextDisk = normalizeNewDisk(
                      {
                        storage_id: store?.id ?? "",
                        name: nextAutoDiskName(clusterName, vm.name, draft.disks),
                        size_gib: 20,
                        bus: "virtio",
                        thin: true,
                        boot_order: 0,
                        cache: "none",
                      },
                      store,
                    );
                    setDraft((d) => ({ ...d, disks: [...d.disks, nextDisk] }));
                  }}
                >
                  New disk
                </Button>
                {canManageDisks && (
                  <Tooltip
                    label={attachDetachedWhy || "Attach an existing disk from storage"}
                    withArrow
                  >
                    <Button
                      size="compact-xs"
                      variant="default"
                      leftSection={<IconDisk size={14} />}
                      disabled={Boolean(attachDetachedWhy)}
                      onClick={() => setAttachDetachedOpen(true)}
                    >
                      Attach disk
                    </Button>
                  </Tooltip>
                )}
              </Group>
            )}
          </Group>

          <Stack gap="xs">
            {draft.disks.map((disk, idx) => {
              const existing = existingDisks.has(disk.name);
              const minGiB = savedSizes.get(disk.name) ?? 1;
              const repo = data.storage.find((s) => s.id === disk.storage_id);
              return (
                <Paper
                  key={`${disk.name}-${idx}`}
                  p="xs"
                  radius="md"
                  className="nex-subtle-box"
                >
                  <Group justify="space-between" mb={6}>
                    <Group gap={6}>
                      <Text size="xs" fw={600}>
                        {disk.name}
                      </Text>
                      <Badge size="xs" variant="light" color={existing ? "gray" : "nexBlue"}>
                        {existing ? "Attached" : "New"}
                      </Badge>
                    </Group>
                    {!readOnly && existing && canManageDisks && repo && !storageSharedLVM(repo) && (
                      <Tooltip label={migrateDiskWhy || "Copy to another repository and switch disks"} withArrow>
                        <Button
                          size="compact-xs"
                          variant="default"
                          leftSection={<IconMigrate size={14} aria-hidden="true" />}
                          disabled={Boolean(migrateDiskWhy)}
                          aria-label={`Migrate disk ${disk.name}`}
                          onClick={() => setMigrateDiskTarget(disk)}
                        >
                          Migrate disk
                        </Button>
                      </Tooltip>
                    )}
                    {!readOnly &&
                      (existing ? (
                        <Tooltip label={detachDiskWhy || "Detach disk for reuse"} withArrow>
                          <Button
                            size="compact-xs"
                            variant="default"
                            leftSection={<IconDetach size={14} aria-hidden="true" />}
                            disabled={Boolean(detachDiskWhy)}
                            aria-label={`Detach disk ${disk.name}`}
                            onClick={() =>
                              setDetachDiskTarget(
                                savedDisks.find((saved) => saved.name === disk.name) ?? null,
                              )
                            }
                          >
                            Detach
                          </Button>
                        </Tooltip>
                      ) : (
                        <Tooltip label="Remove unsaved disk" withArrow>
                          <Button
                            size="compact-xs"
                            variant="subtle"
                            color="red"
                            leftSection={<IconDelete size={14} aria-hidden="true" />}
                            disabled={working}
                            aria-label={`Remove disk ${disk.name}`}
                            onClick={() =>
                              setDraft((d) => ({
                                ...d,
                                disks: d.disks.filter((_, i) => i !== idx),
                              }))
                            }
                          >
                            Remove
                          </Button>
                        </Tooltip>
                      ))}
                  </Group>
                  <SimpleGrid cols={{ base: 1, sm: 5 }} spacing="xs">
                    <Select
                      size="xs"
                      label="Storage"
                      disabled={readOnly || existing || working}
                      value={disk.storage_id || null}
                      onChange={(val) => {
                        const sid = val || "";
                        const r = data.storage.find((s) => s.id === sid);
                        setDraft((d) => ({
                          ...d,
                          disks: d.disks.map((item, i) =>
                            i === idx
                              ? normalizeNewDisk({ ...item, storage_id: sid }, r)
                              : item,
                          ),
                        }));
                      }}
                      data={data.storage
                        .filter((s) => storageUsable(s, vm.host_id) || s.id === disk.storage_id)
                        .map((s) => ({ value: s.id, label: `${s.name} · ${s.kind || "local"}` }))}
                    />
                    <TextInput
                      size="xs"
                      label="Disk name"
                      disabled={readOnly || existing || working}
                      value={disk.name}
                      onChange={(e) => {
                        const val = e.currentTarget.value;
                        setDraft((d) => ({
                          ...d,
                          disks: d.disks.map((item, i) => (i === idx ? { ...item, name: val } : item)),
                        }));
                      }}
                    />
                    <NumberInput
                      size="xs"
                      label="Size (GiB)"
                      min={minGiB}
                      max={2048}
                      disabled={readOnly || working}
                      value={disk.size_gib}
                      onChange={(val) =>
                        setDraft((d) => ({
                          ...d,
                          disks: d.disks.map((item, i) =>
                            i === idx
                              ? { ...item, size_gib: typeof val === "number" ? val : minGiB }
                              : item,
                          ),
                        }))
                      }
                    />
                    <Select
                      size="xs"
                      label="Bus"
                      disabled={readOnly || running || working}
                      value={disk.bus}
                      onChange={(val) =>
                        setDraft((d) => ({
                          ...d,
                          disks: d.disks.map((item, i) =>
                            i === idx ? { ...item, bus: val || "virtio" } : item,
                          ),
                        }))
                      }
                      data={Object.entries(busNames).map(([value, label]) => ({ value, label }))}
                      allowDeselect={false}
                    />
                    <Select
                      size="xs"
                      label="Provisioning"
                      disabled={readOnly || existing || working || !disk.storage_id}
                      value={disk.thin ? "thin" : "thick"}
                      onChange={(val) =>
                        setDraft((d) => ({
                          ...d,
                          disks: d.disks.map((item, i) =>
                            i === idx ? { ...item, thin: val === "thin" } : item,
                          ),
                        }))
                      }
                      data={[
                        {
                          value: "thin",
                          label: "Thin",
                          disabled: !existing && !diskProvisioningSupported(repo, true),
                        },
                        {
                          value: "thick",
                          label: "Thick",
                          disabled: !existing && !diskProvisioningSupported(repo, false),
                        },
                      ]}
                      allowDeselect={false}
                    />
                  </SimpleGrid>
                  <Select
                    size="xs"
                    label="Cache"
                    mt="xs"
                    maw={360}
                    disabled={readOnly || running || working}
                    value={disk.cache || null}
                    placeholder={cacheLabel(disk.cache)}
                    description={cacheHelp[disk.cache || "writeback"]}
                    inputWrapperOrder={["label", "input", "description"]}
                    styles={{
                      // A disk saved before cache settings shows its legacy label as the value.
                      input: { "--input-placeholder-color": "var(--mantine-color-text)" } as React.CSSProperties,
                      description:
                        disk.cache === "unsafe"
                          ? { color: "var(--mantine-color-red-text)", fontWeight: 600 }
                          : undefined,
                    }}
                    onChange={(val) =>
                      val &&
                      setDraft((d) => ({
                        ...d,
                        disks: d.disks.map((item, i) => (i === idx ? { ...item, cache: val } : item)),
                      }))
                    }
                    data={Object.entries(cacheNames).map(([value, label]) => ({ value, label }))}
                    renderOption={renderCacheOption}
                    allowDeselect={false}
                  />
                </Paper>
              );
            })}
            {draft.disks.length === 0 && (
              <Text size="xs" c="dimmed">
                No disks attached.
              </Text>
            )}
          </Stack>
        </Card>

        {/* Network interfaces */}
        <Card className="nex-card" p="sm">
          <Group justify="space-between" mb="xs">
            <Text size="xs" fw={700}>
              Network interfaces ({draft.nics.length})
            </Text>
            {!readOnly && (
              <Button
                size="compact-xs"
                variant="light"
                color="nexBlue"
                leftSection={<IconPlus size={12} />}
                disabled={working || draft.nics.length >= 8}
                onClick={() =>
                  setDraft((d) => ({
                    ...d,
                    nics: [
                      ...d.nics,
                      {
                        network_id: hostNetworks.length === 1 ? hostNetworks[0].id : "",
                        model: "virtio",
                        mac: "",
                        mtu: 0,
                      },
                    ],
                  }))
                }
              >
                Add NIC
              </Button>
            )}
          </Group>

          {legacyNICs && (
            <InlineAlert tone="warn" mb="xs" py="xs">
              <Group justify="space-between" gap="xs">
                <Text size="xs">
                  Initialize legacy network interfaces (while VM is stopped) before editing them.
                </Text>
                <Button
                  size="compact-xs"
                  color="orange"
                  disabled={readOnly || working || vm.state !== "shut off"}
                  onClick={() => void handleNormalizeNICs()}
                >
                  Initialize NICs
                </Button>
              </Group>
            </InlineAlert>
          )}

          <Stack gap="xs">
            {draft.nics.map((nic, idx) => {
              const existing = Boolean(nic.id && existingNICIds.has(nic.id));
              return (
                <Paper
                  key={nic.id || idx}
                  p="xs"
                  radius="md"
                  className="nex-subtle-box"
                >
                  <Group justify="space-between" mb={6}>
                    <Text size="xs" fw={600}>
                      Interface {idx + 1}
                    </Text>
                    {!readOnly && (
                      <ActionIcon
                        size="xs"
                        variant="subtle"
                        color="red"
                        disabled={working}
                        aria-label={`Remove interface ${idx + 1}`}
                        onClick={() =>
                          setDraft((d) => ({
                            ...d,
                            nics: d.nics.filter((_, i) => i !== idx),
                          }))
                        }
                      >
                        <IconDelete size={14} aria-hidden="true" />
                      </ActionIcon>
                    )}
                  </Group>
                  <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="xs">
                    <Select
                      size="xs"
                      label="Network"
                      disabled={readOnly || (existing && running) || working}
                      value={nic.network_id || null}
                      onChange={(val) =>
                        setDraft((d) => ({
                          ...d,
                          nics: d.nics.map((n, i) =>
                            i === idx ? { ...n, network_id: val || "" } : n,
                          ),
                        }))
                      }
                      data={data.networks
                        .filter((x) => hostNetworks.includes(x) || spec.nics?.some(saved => saved.id === nic.id && saved.network_id === x.id))
                        .map((x) => ({ value: x.id, label: `${x.name} · ${describeNetwork(x)}` }))}
                    />
                    <Select
                      size="xs"
                      label="Adapter model"
                      disabled={readOnly || (existing && running) || working}
                      value={nic.model}
                      onChange={(val) => {
                        const nextModel = val || "virtio";
                        setDraft((d) => ({
                          ...d,
                          nics: d.nics.map((n, i) =>
                            i === idx
                              ? {
                                  ...n,
                                  model: nextModel,
                                  ...(nextModel === "virtio"
                                    ? {}
                                    : { mtu: 0, disable_rx_checksum_offload: undefined }),
                                }
                              : n,
                          ),
                        }));
                      }}
                      data={Object.entries(adapterNames).map(([value, label]) => ({ value, label }))}
                      allowDeselect={false}
                    />
                    <TextInput
                      size="xs"
                      label="MAC address"
                      placeholder="Automatic"
                      disabled={readOnly || (existing && (!nic.id || vm.state !== "shut off")) || working}
                      value={nic.mac}
                      onChange={(e) => {
                        const val = e.currentTarget.value.trim().toLowerCase().replace(/-/g, ":");
                        setDraft((d) => ({
                          ...d,
                          nics: d.nics.map((n, i) => (i === idx ? { ...n, mac: val } : n)),
                        }));
                      }}
                    />
                  </SimpleGrid>
                  {nic.model === "virtio" && (
                    <Box mt="xs">
                      <Switch
                        size="xs"
                        color="nexBlue"
                        checked={!nic.disable_rx_checksum_offload}
                        disabled={checksumLocked}
                        aria-label={`Checksum offload toward VM for network interface ${idx + 1}`}
                        label={`Checksum offload toward VM · ${nic.disable_rx_checksum_offload ? "Off" : "On"}`}
                        description={`Disable if a firewall guest drops traffic or has poor network performance. This also disables related receive segmentation offloads and may increase CPU usage. Changes apply when you save and next start the VM.${checksumLocked && !readOnly && !working ? " Stop the VM and wait for fresh reports from its host and the cluster master." : ""}`}
                        onChange={(e) => {
                          const enabled = e.currentTarget.checked;
                          setDraft((d) => ({
                            ...d,
                            nics: d.nics.map((n, i) =>
                              i === idx
                                ? { ...n, disable_rx_checksum_offload: enabled ? undefined : true }
                                : n,
                            ),
                          }));
                        }}
                      />
                    </Box>
                  )}
                </Paper>
              );
            })}
            {draft.nics.length === 0 && (
              <Text size="xs" c="dimmed">
                No network interfaces attached.
              </Text>
            )}
          </Stack>
        </Card>

        {/* PCI & USB Passthrough */}
        <Card className="nex-card" p="sm">
          <Group justify="space-between" mb="xs">
            <Group gap="xs">
              <IconPassthrough size={15} />
              <Text size="xs" fw={700}>
                PCI &amp; USB passthrough
              </Text>
            </Group>
            {canReadHW && (
              <Button
                size="compact-xs"
                variant="subtle"
                color="nexBlue"
                leftSection={<IconRefresh size={14} />}
                loading={hwLoading}
                onClick={() => setHwTick((t) => t + 1)}
              >
                Refresh host devices
              </Button>
            )}
          </Group>

          <Stack gap="sm">
            {(draft.devices.length > 0 || draft.usb_devices.length > 0) && (
              <Text size="11px" c="dimmed">
                {hostBoundNote}
              </Text>
            )}

            {/* PCI devices */}
            <Box>
              <Text size="xs" fw={600} mb={6}>
                PCI devices ({draft.devices.length} / 8)
              </Text>
              <Stack gap={6}>
                {draft.devices.map((dev: VMDevice) => (
                  <Group
                    key={dev.address}
                    justify="space-between"
                    px="xs"
                    py={5}
                    className="nex-subtle-box"
                    style={{ borderRadius: "var(--mantine-radius-sm)" }}
                  >
                    <Box style={{ minWidth: 0 }}>
                      <Text size="xs" fw={600} truncate>
                        {dev.name || `${dev.vendor_id}:${dev.device_id}`}
                      </Text>
                      <Text size="11px" ff="monospace" c="dimmed">
                        {dev.address} · {dev.vendor_id}:{dev.device_id}
                      </Text>
                    </Box>
                    <Button
                      size="compact-xs"
                      variant="light"
                      color="red"
                      disabled={pciLocked || working}
                      onClick={() =>
                        setDraft((d) => ({
                          ...d,
                          devices: d.devices.filter((x) => x.address !== dev.address),
                        }))
                      }
                    >
                      Remove
                    </Button>
                  </Group>
                ))}

                {heldUnlistedPCI.length > 0 && (
                  <Text size="11px" c="orange">
                    {heldUnlistedPCI.length} saved PCI device(s) not listed in current host report.
                  </Text>
                )}

                {!pciLocked && pciBundles.length > 0 && (
                  <Select
                    size="xs"
                    aria-label="Attach host PCI device bundle"
                    placeholder="Attach host PCI device bundle…"
                    value={null}
                    disabled={working || draft.devices.length >= 8}
                    onChange={(val) => {
                      const b = pciBundles.find((item) => item.key === val);
                      if (!b) return;
                      setDraft((d) => ({ ...d, devices: toggleBundle(d.devices, b, true) }));
                    }}
                    data={pciBundles
                      .filter((b) => !bundleSelected(b, draft.devices))
                      .map((b) => {
                        const choice = bundleChoice(b, draft.devices, vm.id);
                        const prim = primaryDevice(b);
                        return {
                          value: b.key,
                          label: `${deviceName(prim)} (${deviceType(prim)} · ${prim.address})${choice.reason ? `: ${choice.reason}` : ""}`,
                          disabled: choice.disabled,
                        };
                      })}
                  />
                )}
              </Stack>
            
            </Box>

            <Divider />

            {/* USB devices */}
            <Box>
              <Group justify="space-between" mb={6}>
                <Text size="xs" fw={600}>
                  USB devices ({draft.usb_devices.length} / 8)
                </Text>
                {!usbLocked && (
                  <SegmentedControl
                    size="xs"
                    value={usbMode}
                    onChange={(v) => setUsbMode(v as "device" | "port")}
                    data={[
                      { value: "device", label: "By device ID" },
                      { value: "port", label: "By USB port" },
                    ]}
                  />
                )}
              </Group>

              <Stack gap={6}>
                {draft.usb_devices.map((assignment: VMUSBDevice) => {
                  const obs = hwReport?.usb?.assignments?.find(
                    (a) => a.vm_id === vm.id && a.id === assignment.id,
                  );
                  return (
                    <Group
                      key={assignment.id}
                      justify="space-between"
                      px="xs"
                      py={5}
                      className="nex-subtle-box"
                      style={{ borderRadius: "var(--mantine-radius-sm)" }}
                    >
                      <Box style={{ minWidth: 0 }}>
                        <Group gap={6}>
                          <Text size="xs" fw={600} truncate>
                            {assignment.name}
                          </Text>
                          <StatusBadge
                            size="xs"
                            status={obs?.status || "unknown"}
                            label={obs?.status || "unknown"}
                          />
                        </Group>
                        <Text size="11px" c="dimmed" truncate>
                          {usbSelector(assignment)}
                        </Text>
                      </Box>
                      <Button
                        size="compact-xs"
                        variant="light"
                        color="red"
                        disabled={usbLocked || working}
                        onClick={() =>
                          setDraft((d) => ({
                            ...d,
                            usb_devices: d.usb_devices.filter((x) => x.id !== assignment.id),
                          }))
                        }
                      >
                        Remove
                      </Button>
                    </Group>
                  );
                })}

                {!usbLocked && usbInventory.length > 0 && (
                  <Select
                    size="xs"
                    aria-label="Attach host USB device"
                    placeholder="Attach host USB device…"
                    value={null}
                    disabled={working || draft.usb_devices.length >= 8}
                    onChange={(val) => {
                      const dev = usbInventory.find((d) => usbRoute(d.port) === val);
                      if (!dev) return;
                      setDraft((d) => ({
                        ...d,
                        usb_devices: [...d.usb_devices, usbSelection(dev, usbMode)],
                      }));
                    }}
                    data={usbInventory
                      .filter((d) => !usbSelected(d, draft.usb_devices))
                      .map((d) => {
                        const reason = usbChoice(d, vm.id, data.vms);
                        return {
                          value: usbRoute(d.port),
                          label: `${d.name} (${d.device.vendor_id}:${d.device.product_id})${reason ? `: ${reason}` : ""}`,
                          disabled: Boolean(reason),
                        };
                      })}
                  />
                )}
              </Stack>
            

              {hwError && (
                <Text size="11px" c="orange" mt={4}>
                  Could not read host hardware inventory: {hwError}
                </Text>
              )}
            </Box>
          </Stack>
        </Card>

        {(error || validationIssue) && (
          <InlineAlert tone={error ? "error" : "warn"} py="xs">
            <Text size="xs">{error || validationIssue}</Text>
          </InlineAlert>
        )}

        {!readOnly && (
          <Group justify="flex-end">
            <Button
              type="submit"
              color="nexBlue"
              size="xs"
              loading={working}
              disabled={working || unavailable || Boolean(validationIssue) || legacyNICs}
            >
              Save hardware changes
            </Button>
          </Group>
        )}
      </Stack>
    </form>

    <AttachDetachedDiskModal
      opened={attachDetachedOpen}
      onClose={() => setAttachDetachedOpen(false)}
      vm={vm}
      master={master}
      clusterName={clusterName}
      hostStorage={hostStorage.filter((s) => s.cluster_id === vm.cluster_id)}
      existingDisks={savedDisks}
      mediaBootOrder={spec.boot.media_boot_order || 0}
      apiRef={apiRef}
      reload={reload}
      onNotify={onNotify}
    />

    {migrateDiskTarget && !readOnly && canManageDisks && (
      <MigrateDiskModal
        disk={migrateDiskTarget}
        onClose={() => setMigrateDiskTarget(null)}
        vm={vm}
        ctx={ctx}
        blocker={migrateDiskWhy}
        onNotify={onNotify}
      />
    )}

    <DetachDiskModal
      disk={detachDiskTarget}
      onClose={() => setDetachDiskTarget(null)}
      vm={vm}
      repoName={data.storage.find((s) => s.id === detachDiskTarget?.storage_id)?.name || ""}
      savedDisks={savedDisks}
      mediaBootOrder={spec.boot.media_boot_order || 0}
      apiRef={apiRef}
      reload={reload}
      onNotify={onNotify}
    />
    </>
  );
}

// Snapshots

function SnapshotsTab({
  vm,
  host,
  ctx,
  apiRef,
  onNotify,
  onClone,
  settleWhy,
  onRequestSettle,
}: {
  vm: VM;
  host?: ManagedHost;
  ctx: ShellContext;
  apiRef: React.MutableRefObject<ShellContext["api"]>;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
  onClone: (snap: ClusterSnapshot) => void;
  settleWhy: string;
  onRequestSettle: () => void;
}) {
  const { data, access, reload, busy, unavailable } = ctx;
  const place = clusterPlace(data, vm.cluster_id);

  const [rows, setRows] = useState<ClusterSnapshot[] | null>(null);
  const [policies, setPolicies] = useState<SnapshotPolicy[] | null>(null);
  const [loadError, setLoadError] = useState("");
  const [actionError, setActionError] = useState("");
  const [refreshTick, setRefreshTick] = useState(0);

  // Take snapshot form
  const [snapName, setSnapName] = useState("");
  const [snapDesc, setSnapDesc] = useState("");
  const [creating, setCreating] = useState(false);

  // Rename inline state
  const [editID, setEditID] = useState("");
  const [editName, setEditName] = useState("");
  const [editDesc, setEditDesc] = useState("");
  const [renaming, setRenaming] = useState(false);
  const renameReqRef = useRef<Record<string, string>>({});

  // Revert & Delete ConfirmModal state
  const [confirmState, setConfirmState] = useState<{
    kind: "revert" | "delete";
    snap: ClusterSnapshot;
  } | null>(null);
  const [safetySnapshot, setSafetySnapshot] = useState(true);
  const [confirmWorking, setConfirmWorking] = useState(false);
  const [confirmError, setConfirmError] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    setLoadError("");
    apiRef.current<ClusterSnapshot[]>(
      `vms/${encodeURIComponent(vm.id)}/snapshots`,
      "GET",
      undefined,
      undefined,
      undefined,
      controller.signal,
    )
      .then((list) => {
        if (!controller.signal.aborted) setRows(list ?? []);
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          // Never leave an earlier list on screen as current: it can hold snapshots deleted since.
          setRows(null);
          setLoadError(err instanceof Error ? err.message : String(err));
        }
      });

    apiRef.current<SnapshotPolicy[] | null>(
      snapshotPoliciesPath(vm.cluster_id),
      "GET",
      undefined,
      undefined,
      undefined,
      controller.signal,
    )
      .then((p) => {
        if (!controller.signal.aborted) setPolicies(p ?? []);
      })
      .catch(() => {
        if (!controller.signal.aborted) setPolicies(null);
      });

    return () => controller.abort();
  }, [vm.id, vm.cluster_id, ctx.sseVersion, refreshTick]);

  const blocker = snapshotBlocker(vm, host, unavailable, busy);
  const running = vm.state === "running";
  const stopped = vm.state === "shut off";
  const stateReady = running || stopped;

  const createWhy =
    (vmAllows(access, "snapshot.create", place, vm.protected) ? "" : refusal("take snapshots")) ||
    blocker ||
    (!stateReady ? "Guest must be running or shut off." : "");
  const revertWhy =
    (vmAllows(access, "snapshot.revert", place, vm.protected) ? "" : refusal("revert snapshots")) ||
    blocker ||
    (!stateReady ? "Guest must be running or shut off." : "");
  const deleteWhy =
    (vmAllows(access, "snapshot.delete", place, vm.protected) ? "" : refusal("delete snapshots")) ||
    blocker;
  const cloneWhy =
    (vmAllows(access, "vm.clone", place, vm.protected) ? "" : refusal("clone from snapshots")) ||
    blocker;
  const renameWhy =
    (vmAllows(access, "snapshot.create", place, vm.protected) ? "" : refusal("rename snapshots")) ||
    blocker;

  const createTextIssue = snapshotTextIssue(snapName, snapDesc);
  const editTextIssue = snapshotTextIssue(editName, editDesc);
  const catalogFull = (rows?.length ?? 0) >= SNAPSHOT_LIMIT;

  const finishing = useMemo(
    () =>
      new Set(
        data.operations
          .filter((o) => o.kind === "snapshot-create" && unfinished.has(o.status))
          .map((o) => o.id),
      ),
    [data.operations],
  );

  const handleTakeSnapshot = async (e: FormEvent) => {
    e.preventDefault();
    if (creating || createWhy || createTextIssue) return;
    setCreating(true);
    setActionError("");
    try {
      const reply = await ctx.vmOps.snapshot(vm.id, snapName.trim(), snapDesc.trim());
      setSnapName("");
      setSnapDesc("");
      onNotify(`${vm.name}: snapshot create requested.`, {
        tone: "info",
        operationID: reply?.operation?.id,
      });
      await reload().catch(() => {});
      setRefreshTick((t) => t + 1);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setCreating(false);
    }
  };

  const handleRename = async (snap: ClusterSnapshot) => {
    if (renaming || !editName.trim() || editTextIssue) return;
    setRenaming(true);
    setActionError("");
    const key = `rename:${snap.id}`;
    renameReqRef.current[key] ??= rid("meta");
    try {
      const reply = await apiRef.current<{ operation?: { id?: string } }>(
        `vms/${encodeURIComponent(vm.id)}/snapshots/${encodeURIComponent(snap.id)}`,
        "PATCH",
        {
          request_id: renameReqRef.current[key],
          name: editName.trim(),
          description: editDesc.trim(),
        },
      );
      delete renameReqRef.current[key];
      setEditID("");
      onNotify(`${vm.name}: snapshot rename requested.`, {
        tone: "info",
        operationID: reply?.operation?.id,
      });
      await reload().catch(() => {});
      setRefreshTick((t) => t + 1);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setRenaming(false);
    }
  };

  const handleConfirmAction = async () => {
    if (!confirmState || confirmWorking) return;
    const { kind, snap } = confirmState;
    setConfirmWorking(true);
    setConfirmError("");
    const held = heldFor(vm.cluster_id);
    const path = `vms/${encodeURIComponent(vm.id)}/snapshots/${encodeURIComponent(snap.id)}/${kind}`;
    try {
      const result = await sendHeld(
        held,
        path,
        kind === "revert" ? "rev" : "del",
        (request_id) => ({
          request_id,
          ...(kind === "revert" && {
            stop_first: running,
            safety_snapshot: safetySnapshot && !catalogFull,
          }),
        }),
        (body) => apiRef.current<{ operation?: { id?: string } }>(path, "POST", body),
      );
      if ("error" in result) {
        const message =
          result.error instanceof Error ? result.error.message : String(result.error);
        setConfirmError(message);
        return;
      }
      onNotify(`${vm.name}: snapshot ${kind} requested.`, {
        tone: "info",
        operationID: result.reply?.operation?.id,
      });
      setConfirmState(null);
      await reload().catch(() => {});
      setRefreshTick((t) => t + 1);
    } finally {
      setConfirmWorking(false);
    }
  };

  const ordered = useMemo(
    () =>
      rows
        ? [...rows].sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at))
        : null,
    [rows],
  );
  const covering = policiesCovering(policies, vm.id);

  const snapshotSettlement = vm.pending_migration?.snapshot_settlement || "";

  return (
    <Stack gap="md">
      {/* Interrupted snapshot-recovery settlement card in Snapshots context */}
      {snapshotSettlement === "needed" && (
        <Card
          className="nex-card"
          p="sm"
          style={{ borderColor: "var(--mantine-color-orange-5)" }}
        >
          <Stack gap="xs">
            <Group justify="space-between" align="center" wrap="wrap" gap="xs">
              <Group gap="xs">
                <IconWarning size={24} />
                <Text size="xs" fw={700}>
                  Interrupted snapshot delete needs settlement
                </Text>
              </Group>
              <Tooltip
                label={settleWhy || "Tell Core what happened to the interrupted snapshot delete"}
                withArrow
              >
                <Button
                  size="xs"
                  color="nexBlue"
                  variant="filled"
                  leftSection={<IconSnapshot size={14} />}
                  disabled={busy || Boolean(settleWhy)}
                  onClick={onRequestSettle}
                >
                  Settle interrupted snapshot delete
                </Button>
              </Tooltip>
            </Group>
            <Text size="xs" c="dimmed">
              The previous owner stopped while deleting a snapshot after merging a layer the
              running VM wrote into. Inspect the guest or previous host logs and confirm whether
              the VM had already switched to the parent layer so the pending move can continue.
            </Text>
            {settleWhy && (
              <Text size="11px" c="dimmed" role="status">
                {settleWhy}
              </Text>
            )}
          </Stack>
        </Card>
      )}

      {(snapshotSettlement === "pivoted" || snapshotSettlement === "not_pivoted") && (
        <InlineAlert tone="info" py="xs" role="status">
          <Text size="xs">
            Core recorded your outcome for the interrupted snapshot delete (
            {snapshotSettlement === "pivoted"
              ? "the VM had already switched to the parent layer"
              : "the VM never ran on the parent layer"}
            ). The target host applies it before the move continues.
          </Text>
        </InlineAlert>
      )}

      {/* Take Snapshot Card */}
      <Card className="nex-card" p="sm">
        <form onSubmit={handleTakeSnapshot}>
          <Group justify="space-between" mb="xs">
            <Group gap="xs">
              <IconSnapshot size={15} />
              <Text size="xs" fw={700}>
                Take snapshot
              </Text>
            </Group>
            <Button
              type="submit"
              size="xs"
              color="nexBlue"
              loading={creating}
              disabled={creating || Boolean(createWhy) || Boolean(createTextIssue)}
            >
              Take snapshot
            </Button>
          </Group>
          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="xs">
            <TextInput
              size="xs"
              label="Name (optional)"
              placeholder="Defaults to timestamp"
              value={snapName}
              disabled={creating || Boolean(createWhy)}
              onChange={(e) => setSnapName(e.currentTarget.value)}
            />
            <TextInput
              size="xs"
              label="Description (optional)"
              placeholder="Before upgrade, config change…"
              value={snapDesc}
              disabled={creating || Boolean(createWhy)}
              onChange={(e) => setSnapDesc(e.currentTarget.value)}
            />
          </SimpleGrid>
          {(createTextIssue || createWhy) && (
            <Text size="11px" mt={6} c="dimmed">
              {createTextIssue || createWhy}
            </Text>
          )}
        </form>
      </Card>

      {covering.length > 0 && (
        <Card className="nex-card" p="xs">
          <Text size="xs" fw={700} mb={4}>
            Scheduled snapshot policies
          </Text>
          <Stack gap={4}>
            {covering.map((p) => (
              <Group key={p.id} justify="space-between" gap="xs">
                <Text size="xs" fw={600}>
                  {p.name}
                </Text>
                <Text size="11px" c="dimmed">
                  {ruleSummary(p.rule)} · keep {p.keep}
                </Text>
              </Group>
            ))}
          </Stack>
        </Card>
      )}

      {(actionError || loadError) && (
        <InlineAlert tone="error" py="xs">
          <Text size="xs">{actionError || loadError}</Text>
        </InlineAlert>
      )}

      {/* Snapshot list */}
      {ordered === null ? (
        !loadError && <EmptyOrStaleState variant="loading" compact title="Loading snapshots…" />
      ) : ordered.length === 0 ? (
        <EmptyOrStaleState
          variant="empty"
          compact
          title="No snapshots"
          description="Take a snapshot to capture this VM's disks and configuration before changes."
        />
      ) : (
        <Card className="nex-card" p={0}>
          <Table.ScrollContainer minWidth={500} type="native">
            <Table className="nex-table" highlightOnHover verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th pl="sm">Snapshot</Table.Th>
                  <Table.Th>Captured</Table.Th>
                  <Table.Th pr="sm" ta="right">
                    Actions
                  </Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {ordered?.map((snap) => {
                  const isFinishing = finishing.has(snap.id);
                  const sched = scheduleBadge(snap, policies);
                  const captureLabel =
                    snap.capture === "quiesced"
                      ? "Quiesced"
                      : snap.capture === "stopped"
                        ? "Powered off"
                        : snap.capture === "crash"
                          ? "Crash-consistent"
                          : "Recorded";
                  return (
                    <Table.Tr key={snap.id}>
                      <Table.Td pl="sm">
                        {editID === snap.id ? (
                          <Stack gap={6}>
                            <TextInput
                              size="xs"
                              aria-label="Snapshot name"
                              placeholder="Snapshot name"
                              value={editName}
                              onChange={(e) => setEditName(e.currentTarget.value)}
                              disabled={renaming}
                            />
                            <TextInput
                              size="xs"
                              aria-label="Snapshot description"
                              placeholder="Description"
                              value={editDesc}
                              onChange={(e) => setEditDesc(e.currentTarget.value)}
                              disabled={renaming}
                            />
                            {editTextIssue && (
                              <Text size="11px" c="red">
                                {editTextIssue}
                              </Text>
                            )}
                            <Group gap="xs">
                              <Button
                                size="compact-xs"
                                color="nexBlue"
                                loading={renaming}
                                disabled={!editName.trim() || Boolean(editTextIssue)}
                                onClick={() => void handleRename(snap)}
                              >
                                Save
                              </Button>
                              <Button
                                size="compact-xs"
                                variant="default"
                                disabled={renaming}
                                onClick={() => setEditID("")}
                              >
                                Cancel
                              </Button>
                            </Group>
                          </Stack>
                        ) : (
                          <Box>
                            <Group gap={6} wrap="wrap">
                              <Text size="xs" fw={600}>
                                {snap.name}
                              </Text>
                              {sched && (
                                <Badge size="xs" variant="light" color="indigo">
                                  {sched.label}
                                </Badge>
                              )}
                              {snap.origin === "backup" && (
                                <Badge size="xs" variant="light" color="teal">
                                  Backup
                                </Badge>
                              )}
                            </Group>
                            {snap.description && (
                              <Text size="11px" c="dimmed">
                                {snap.description}
                              </Text>
                            )}
                          </Box>
                        )}
                      </Table.Td>
                      <Table.Td>
                        <Stack gap={2}>
                          <Text size="11px">
                            {relativeTime(snap.created_at)}
                          </Text>
                          <StatusBadge
                            size="xs"
                            status={
                              isFinishing
                                ? "pending"
                                : snap.capture === "quiesced"
                                  ? "ok"
                                  : snap.capture_note
                                    ? "warning"
                                    : "neutral"
                            }
                            label={isFinishing ? "Finishing" : captureLabel}
                          />
                        </Stack>
                      </Table.Td>
                      <Table.Td pr="sm">
                        <Group gap={4} justify="flex-end" wrap="nowrap">
                          <Tooltip label={isFinishing ? "Snapshot finishing" : renameWhy || "Rename"}>
                            <ActionIcon
                              size="sm"
                              variant="subtle"
                              color="gray"
                              disabled={isFinishing || Boolean(renameWhy)}
                              aria-label={`Rename ${snap.name}`}
                              onClick={() => {
                                setEditID(snap.id);
                                setEditName(snap.name);
                                setEditDesc(snap.description || "");
                              }}
                            >
                              <IconEdit size={18} aria-hidden="true" />
                            </ActionIcon>
                          </Tooltip>
                          <Tooltip
                            label={isFinishing ? "Snapshot finishing" : revertWhy || "Revert VM to snapshot"}
                          >
                            <ActionIcon
                              size="sm"
                              variant="subtle"
                              color="orange"
                              disabled={isFinishing || Boolean(revertWhy)}
                              aria-label={`Revert to ${snap.name}`}
                              onClick={() => {
                                setSafetySnapshot(true);
                                setConfirmError("");
                                setConfirmState({ kind: "revert", snap });
                              }}
                            >
                              <IconReturn size={18} aria-hidden="true" />
                            </ActionIcon>
                          </Tooltip>
                          <Tooltip
                            label={isFinishing ? "Snapshot finishing" : cloneWhy || "Clone snapshot to new VM"}
                          >
                            <ActionIcon
                              size="sm"
                              variant="subtle"
                              color="nexBlue"
                              disabled={isFinishing || Boolean(cloneWhy)}
                              aria-label={`Clone ${snap.name}`}
                              onClick={() => onClone(snap)}
                            >
                              <IconCopy size={18} aria-hidden="true" />
                            </ActionIcon>
                          </Tooltip>
                          <Tooltip
                            label={isFinishing ? "Snapshot finishing" : deleteWhy || "Delete snapshot"}
                          >
                            <ActionIcon
                              size="sm"
                              variant="subtle"
                              color="red"
                              disabled={isFinishing || Boolean(deleteWhy)}
                              aria-label={`Delete ${snap.name}`}
                              onClick={() => {
                                setConfirmError("");
                                setConfirmState({ kind: "delete", snap });
                              }}
                            >
                              <IconDelete size={18} aria-hidden="true" />
                            </ActionIcon>
                          </Tooltip>
                        </Group>
                      </Table.Td>
                    </Table.Tr>
                  );
                })}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        </Card>
      )}

      {/* Revert / Delete ConfirmModal */}
      {confirmState && (
        <ConfirmModal
          opened
          onClose={() => {
            setConfirmState(null);
            setConfirmError("");
          }}
          onConfirm={handleConfirmAction}
          title={
            confirmState.kind === "revert"
              ? `Revert ${vm.name} to ${confirmState.snap.name}?`
              : `Delete snapshot ${confirmState.snap.name}?`
          }
          description={
            confirmState.kind === "revert"
              ? `Disk, firmware, and TPM changes since this snapshot will be discarded.${running ? " The VM will be shut down and left stopped." : ""}`
              : "You can no longer revert to this snapshot. Its changes are merged into the layer below."
          }
          targetName={confirmState.snap.name}
          targetNoun="snapshot"
          confirmLabel={confirmState.kind === "revert" ? "Revert snapshot" : "Delete snapshot"}
          confirmColor={confirmState.kind === "revert" ? "orange" : "red"}
          busy={confirmWorking}
          error={confirmError || undefined}
        >
          {confirmState.kind === "revert" && (
            <Checkbox
              size="xs"
              checked={safetySnapshot && !catalogFull}
              disabled={catalogFull || confirmWorking}
              onChange={(e) => setSafetySnapshot(e.currentTarget.checked)}
              label="Take a safety snapshot of the current state first"
              description={
                catalogFull
                  ? `This VM already holds ${SNAPSHOT_LIMIT} snapshots.`
                  : undefined
              }
            />
          )}
        </ConfirmModal>
      )}
    </Stack>
  );
}

// Core backup catalog, backup-now and cluster HA (GET/PUT clusters/:id/ha)

function BackupsAndHATab({
  vm,
  clusterName,
  ctx,
  apiRef,
  onNavigate,
  onNotify,
}: {
  vm: VM;
  clusterName: string;
  ctx: ShellContext;
  apiRef: React.MutableRefObject<ShellContext["api"]>;
  onNavigate: (route: RouteId, params?: Record<string, string>) => void;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
}) {
  const { data, access, reload, busy, unavailable } = ctx;
  const place = clusterPlace(data, vm.cluster_id);
  const blocks = vmActionBlocks(vm, ctx);

  const canReadBackups = allows(access, "backup.configure", place);
  const canBrowsePoints = canReadBackups || allows(access, "restore.new", place);
  const canRunBackup = vmAllows(access, "backup.run", place, vm.protected);
  const canReadHA = allows(access, "config.read", place);
  const canConfigureHA = allows(access, "cluster.configure", place);

  // Backup state
  const [points, setPoints] = useState<BackupRecoveryPoint[] | null>(null);
  const [restored, setRestored] = useState<BackupRun>();
  const [repos, setRepos] = useState<BackupRepository[]>([]);
  const [policies, setPolicies] = useState<BackupPolicy[]>([]);
  const [backupLoadError, setBackupLoadError] = useState("");
  const [backupOpen, setBackupOpen] = useState(false);
  const [selectedRepo, setSelectedRepo] = useState("");
  const [selectedJob, setSelectedJob] = useState("");
  const [backupWorking, setBackupWorking] = useState(false);
  const [backupError, setBackupError] = useState("");

  // HA state
  const [haReport, setHaReport] = useState<HAReport | null>(null);
  const [haLoadError, setHaLoadError] = useState("");
  const [haWorking, setHaWorking] = useState(false);
  const [haError, setHaError] = useState("");
  const [haTick, setHaTick] = useState(0);
  const haHeld = useRef({ id: "", signature: "" });

  // Load backups data via apiRef
  useEffect(() => {
    const controller = new AbortController();
    const base = `clusters/${encodeURIComponent(vm.cluster_id)}`;

    if (canBrowsePoints) {
      setBackupLoadError("");
      const runs = `${base}/backup-runs?vm_id=${encodeURIComponent(vm.id)}`;
      const read = (path: string) => apiRef.current<BackupRunPage>(path, "GET", undefined, undefined, undefined, controller.signal);
      const restoredHere = (r: BackupRun) => r.status === "succeeded" &&
        (r.new_vm_id === vm.id || (r.kind === "backup-restore-replace" && r.vm_id === vm.id));
      read(runs)
        .then((first) => collectBackupPageItems(first, (cursor, gen) => read(pageURL(runs, cursor, gen)), (page) => page.items.some(restoredHere)))
        .then((items) => {
          if (!controller.signal.aborted) setRestored(items.find(restoredHere));
        })
        .catch((err) => {
          if (!controller.signal.aborted) setBackupLoadError(`Could not read recent restores. ${err.message}`);
        });
      loadRecoveryPoints(apiRef.current, vm.cluster_id, { vm_id: vm.id }, controller.signal)
        .then((all) => {
          if (!controller.signal.aborted) setPoints(all.sort((a, b) => (b.captured_at || "").localeCompare(a.captured_at || "")));
        })
        .catch((err) => {
          if (!controller.signal.aborted) setBackupLoadError(err instanceof Error ? err.message : String(err));
        });
    }

    if (canRunBackup || canReadBackups) {
      apiRef.current<BackupRepository[]>(
        `${base}/backup-repositories`,
        "GET",
        undefined,
        undefined,
        undefined,
        controller.signal,
      )
        .then((list) => {
          if (!controller.signal.aborted) {
            setRepos(list ?? []);
            if (list?.length === 1) setSelectedRepo((cur) => cur || list[0].id);
          }
        })
        .catch(() => {});
    }

    if (canReadBackups) {
      apiRef.current<BackupPolicy[]>(
        `${base}/backup-policies`,
        "GET",
        undefined,
        undefined,
        undefined,
        controller.signal,
      )
        .then((list) => {
          if (!controller.signal.aborted) setPolicies(list ?? []);
        })
        .catch(() => {});
    }

    return () => controller.abort();
  }, [vm.id, vm.cluster_id, canReadBackups, canBrowsePoints, canRunBackup, ctx.sseVersion]);

  // Load HA report via apiRef
  useEffect(() => {
    if (!canReadHA) {
      setHaReport(null);
      return;
    }
    const controller = new AbortController();
    setHaLoadError("");
    apiRef.current<HAReport>(
      `clusters/${encodeURIComponent(vm.cluster_id)}/ha`,
      "GET",
      undefined,
      undefined,
      undefined,
      controller.signal,
    )
      .then((res) => {
        if (!controller.signal.aborted) setHaReport(res);
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          setHaLoadError(err instanceof Error ? err.message : String(err));
        }
      });
    return () => controller.abort();
  }, [vm.cluster_id, canReadHA, ctx.sseVersion, haTick]);

  const applicableJobs = useMemo(
    () => policies.filter((p) => p.vm_ids?.includes(vm.id)),
    [policies, vm.id],
  );

  const handleBackupNow = async () => {
    if (backupWorking || blocks.backup) return;
    const held = heldFor(vm.cluster_id);
    setBackupWorking(true);
    setBackupError("");
    try {
      if (selectedJob) {
        const key = `run-${selectedJob}-${vm.id}`;
        const outcome = await sendHeld(
          held,
          key,
          "brun",
          (request_id) => ({ request_id, vm_id: vm.id }),
          (body) =>
            apiRef.current<{ operation?: { id?: string } }>(
              `clusters/${encodeURIComponent(vm.cluster_id)}/backup-policies/${encodeURIComponent(selectedJob)}/run-now`,
              "POST",
              body,
            ),
        );
        if ("error" in outcome) {
          setBackupError(
            outcome.error instanceof Error ? outcome.error.message : String(outcome.error),
          );
          return;
        }
        onNotify(`Backup job triggered for ${vm.name}.`, {
          tone: "info",
          operationID: backupOpID(outcome.reply),
        });
      } else {
        if (!selectedRepo) {
          setBackupError("Select a backup repository first.");
          return;
        }
        const key = `backup-now-${vm.id}`;
        const outcome = await sendHeld(
          held,
          key,
          "bnow",
          (request_id) => ({ request_id, repository_id: selectedRepo, consistency: "auto" }),
          (body) =>
            apiRef.current<{ operation?: { id?: string } }>(
              `vms/${encodeURIComponent(vm.id)}/backup`,
              "POST",
              body,
            ),
        );
        if ("error" in outcome) {
          setBackupError(
            outcome.error instanceof Error ? outcome.error.message : String(outcome.error),
          );
          return;
        }
        onNotify(`Standalone backup requested for ${vm.name}.`, {
          tone: "info",
          operationID: backupOpID(outcome.reply),
        });
      }
      setBackupOpen(false);
      await reload().catch(() => {});
    } finally {
      setBackupWorking(false);
    }
  };

  // HA submission helper (PUT clusters/:id/ha with { request_id, ha, expected })
  const submitHA = async (nextHA: ClusterHA, description: string) => {
    if (haWorking || !canConfigureHA || !haReport?.authoritative || unavailable) return;
    setHaWorking(true);
    setHaError("");
    const request_id = heldRequestID(
      haHeld.current,
      `${canonical(haReport.ha)}\n${canonical(nextHA)}`,
    );
    try {
      const op = await apiRef.current<Operation>(
        `clusters/${encodeURIComponent(vm.cluster_id)}/ha`,
        "PUT",
        { request_id, ha: nextHA, expected: haReport.ha ?? null },
      );
      haHeld.current = { id: "", signature: "" };
      onNotify(description, {
        tone: "info",
        operationID: op?.id,
      });
      setHaTick((t) => t + 1);
      await reload().catch(() => {});
    } catch (err) {
      const status = (err as { status?: number })?.status;
      if (status && [400, 401, 403, 404, 409, 422].includes(status)) {
        haHeld.current = { id: "", signature: "" };
      }
      setHaError(err instanceof Error ? err.message : String(err));
    } finally {
      setHaWorking(false);
    }
  };

  const haConfig: ClusterHA = haReport?.ha ?? { enabled: false };
  const haPolicies = haConfig.policies ?? [];
  const vmHAStatus = haReport?.status?.find((s) => s.vm_id === vm.id);
  const directPolicy = haPolicies.find((p) => p.vm_ids?.includes(vm.id));
  const activePolicy = haPolicies.find((p) => p.id === vmHAStatus?.policy_id) ?? directPolicy;
  const haRefusal = haReport?.refusals?.[vm.id];

  return (
    <Stack gap="md">
      {/* Core Backups Section */}
      <Card className="nex-card" p="sm">
        <Group justify="space-between" mb="xs" wrap="wrap" gap="xs">
          <Group gap="xs">
            <IconBackups size={15} />
            <Text size="xs" fw={700}>
              Core backups
            </Text>
            {canReadBackups && !unavailable && !backupLoadError && points && (
              <Badge size="xs" variant="light" color={points.length ? "nexBlue" : "gray"}>
                {points.length} {points.length === 1 ? "recovery point" : "recovery points"}
              </Badge>
            )}
          </Group>
          <Group gap="xs">
            <Tooltip label={blocks.backup || "Back up this VM now"}>
              <Button
                size="compact-xs"
                color="teal"
                variant="light"
                leftSection={<IconStart size={14} aria-hidden="true" />}
                disabled={busy || Boolean(blocks.backup)}
                onClick={() => {
                  setBackupError("");
                  setBackupOpen((v) => !v);
                }}
              >
                Back up now
              </Button>
            </Tooltip>
            <Button
              size="compact-xs"
              variant="subtle"
              color="nexBlue"
              rightSection={<IconOpenExternal size={14} />}
              onClick={() => onNavigate("backups", { cluster: vm.cluster_id, vm: vm.id })}
            >
              Open in Backups
            </Button>
          </Group>
        </Group>

        {backupOpen && (
          <Paper
            p="xs"
            mb="sm"
            radius="md"
            className="nex-subtle-box"
          >
            <Stack gap="xs">
              {applicableJobs.length > 0 && (
                <Select
                  size="xs"
                  label="Backup mode"
                  value={selectedJob}
                  onChange={(val) => setSelectedJob(val || "")}
                  data={[
                    { value: "", label: "Standalone backup" },
                    ...applicableJobs.map((p) => ({ value: p.id, label: `Run job: ${p.name}` })),
                  ]}
                  allowDeselect={false}
                />
              )}
              {!selectedJob && (
                <Select
                  size="xs"
                  label="Repository"
                  placeholder={repos.length ? "Select repository" : "No backup repositories configured"}
                  value={selectedRepo || null}
                  onChange={(val) => setSelectedRepo(val || "")}
                  data={repos.map((r) => ({ value: r.id, label: `${r.name} (${backupKindLabel(r.kind)})` }))}
                />
              )}
              {backupError && (
                <Text size="xs" c="red">
                  {backupError}
                </Text>
              )}
              <Group justify="flex-end" gap="xs">
                <Button
                  size="compact-xs"
                  variant="default"
                  disabled={backupWorking}
                  onClick={() => setBackupOpen(false)}
                >
                  Cancel
                </Button>
                <Button
                  size="compact-xs"
                  color="nexBlue"
                  leftSection={<IconStart size={14} aria-hidden="true" />}
                  loading={backupWorking}
                  disabled={backupWorking || (!selectedJob && !selectedRepo)}
                  onClick={() => void handleBackupNow()}
                >
                  Start backup
                </Button>
              </Group>
            </Stack>
          </Paper>
        )}

        {backupLoadError && (
          <InlineAlert tone="warn" py="xs" mb="xs">
            <Text size="xs">{backupLoadError}</Text>
          </InlineAlert>
        )}

        {canBrowsePoints && (restored?.new_vm_id || restored?.vm_id) === vm.id && restored?.advisories?.length ? (
          <Stack gap={4} mb="xs">
            <Text size="xs" fw={600}>Restored {relativeTime(restored.updated_at)}</Text>
            <RestoreAdvisories items={restored.advisories} />
          </Stack>
        ) : null}
        {!canBrowsePoints ? (
          <Text size="xs" c="dimmed">
            Ask an administrator for restore access on {clusterName}.
          </Text>
        ) : points === null && backupLoadError ? (
          <Text size="xs" c="dimmed">
            Recovery points are not available.
          </Text>
        ) : points === null ? (
          <Group gap="xs" py="xs">
            <Loader size="xs" color="nexBlue" />
            <Text size="xs" c="dimmed">
              Loading Core recovery points…
            </Text>
          </Group>
        ) : points.length === 0 ? (
          <Text size="xs" c="dimmed">
            No Core recovery points recorded for this VM yet.
          </Text>
        ) : (
          <Stack gap={6}>
            {points.slice(0, 8).map((pt) => {
              const repoName = repos.find((r) => r.id === pt.repository_id)?.name || pt.repository_id;
              return (
                <Group
                  key={pt.id}
                  justify="space-between"
                  px="xs"
                  py={6}
                  className="nex-subtle-box"
                  style={{ borderRadius: "var(--mantine-radius-sm)" }}
                >
                  <Box style={{ minWidth: 0 }}>
                    <Group gap={6}>
                      <Text size="xs" fw={600}>
                        {relativeTime(pt.captured_at)}
                      </Text>
                      <Badge size="xs" variant="light" color="nexBlue">
                        {pt.backup_type || "full"}
                      </Badge>
                      {pt.protected && (
                        <Badge size="xs" variant="light" color="teal">
                          Protected
                        </Badge>
                      )}
                    </Group>
                    <Text size="11px" c="dimmed" truncate>
                      {repoName} · {pt.consistency}
                      {pt.size_bytes != null ? ` · ${formatBytes(pt.size_bytes)}` : ""}
                    </Text>
                  </Box>
                  <Button
                    size="compact-xs"
                    variant="subtle"
                    color="nexBlue"
                    onClick={() => onNavigate("backups", { cluster: vm.cluster_id, vm: vm.id, point: pt.id, repository: pt.repository_id })}
                  >
                    Inspect
                  </Button>
                </Group>
              );
            })}
            {points.length > 8 && (
              <Text size="11px" c="dimmed">
                Showing 8 newest of {points.length} recovery points.
              </Text>
            )}
          </Stack>
        )}
      </Card>

      {/* High Availability Section */}
      <Card className="nex-card" p="sm">
        <Group justify="space-between" mb="xs">
          <Group gap="xs">
            {haConfig.enabled && activePolicy ? (
              <IconProtected size={16} />
            ) : (
              <IconNotStarted size={16} />
            )}
            <Text size="xs" fw={700}>
              High availability (HA)
            </Text>
          </Group>
          {canReadHA && haReport && (
            <StatusBadge
              size="xs"
              status={
                unavailable || haLoadError || !haReport.authoritative
                  ? "stale"
                  : haConfig.enabled
                    ? "enabled"
                    : "neutral"
              }
              label={
                unavailable || haLoadError || !haReport.authoritative
                  ? "Unverified"
                  : haConfig.enabled
                    ? "Cluster HA on"
                    : "Cluster HA off"
              }
            />
          )}
        </Group>

        {!canReadHA ? (
          <Text size="xs" c="dimmed">
            {refusal("read high availability")}
          </Text>
        ) : haLoadError ? (
          <InlineAlert tone="warn" py="xs">
            <Text size="xs">{haLoadError}</Text>
          </InlineAlert>
        ) : !haReport ? (
          <Group gap="xs" py="xs">
            <Loader size="xs" color="nexBlue" />
            <Text size="xs" c="dimmed">
              Reading cluster HA report…
            </Text>
          </Group>
        ) : (
          <Stack gap="sm">
            {!haReport.authoritative && (
              <InlineAlert tone="warn" py="xs">
                <Text size="xs">
                  The cluster master is not reporting its HA settings. HA changes wait until it does.
                </Text>
              </InlineAlert>
            )}

            <Switch
              size="xs"
              label={`Enable High Availability on ${clusterName}`}
              checked={Boolean(haConfig.enabled)}
              disabled={haWorking || !canConfigureHA || !haReport.authoritative || unavailable}
              onChange={(e) => {
                const enabled = e.currentTarget.checked;
                void submitHA(
                  { ...haConfig, enabled },
                  enabled ? `Enabling HA on ${clusterName} requested.` : `Disabling HA on ${clusterName} requested.`,
                );
              }}
            />

            <Select
              size="xs"
              label="Direct HA policy assignment"
              description={
                vmHAStatus?.source
                  ? `Active coverage source: ${sourceLabels[vmHAStatus.source] || vmHAStatus.source}`
                  : "Assign this VM directly to a cluster HA continuity policy."
              }
              disabled={
                haWorking ||
                !canConfigureHA ||
                !haReport.authoritative ||
                unavailable ||
                haPolicies.length === 0
              }
              placeholder={
                haPolicies.length === 0
                  ? "No HA policies defined in cluster"
                  : "No direct assignment (tag / default applies)"
              }
              value={directPolicy?.id ?? ""}
              onChange={(val) => {
                const nextHA = assignVMs(haConfig, [vm.id], val || null);
                void submitHA(
                  nextHA,
                  val
                    ? `Assigned ${vm.name} to HA policy.`
                    : `Removed direct HA policy assignment for ${vm.name}.`,
                );
              }}
              data={[
                { value: "", label: "No direct assignment (follow tag or default)" },
                ...haPolicies.map((p) => ({ value: p.id, label: p.name })),
              ]}
              allowDeselect={false}
            />

            {activePolicy && (
              <Paper
                p="xs"
                radius="md"
                className="nex-subtle-box"
              >
                <Text size="xs" fw={600}>
                  Effective policy: {activePolicy.name}
                </Text>
                {(activePolicy.triggers ?? []).length > 0 && (
                  <Group gap={6} mt={6} wrap="wrap">
                    {(activePolicy.triggers ?? []).map((t) => (
                      <Badge key={t.id} size="xs" variant="light" color="nexBlue">
                        {triggerChip(t)}
                      </Badge>
                    ))}
                  </Group>
                )}
              </Paper>
            )}

            {vmHAStatus?.checks && vmHAStatus.checks.length > 0 && (
              <Stack gap={4}>
                <Text size="11px" fw={600} c="dimmed">
                  Observed HA checks
                </Text>
                {vmHAStatus.checks.map((chk) => (
                  <Group key={chk.trigger_id} justify="space-between" gap="xs">
                    <Text size="xs">
                      {chk.trigger_id}
                      {chk.detail ? ` · ${chk.detail}` : ""}
                    </Text>
                    <StatusBadge
                      size="xs"
                      status={
                        chk.state === "ok"
                          ? "ok"
                          : chk.state === "failing"
                            ? "warning"
                            : chk.state === "fired"
                              ? "failed"
                              : "unknown"
                      }
                      label={chk.state}
                    />
                  </Group>
                ))}
              </Stack>
            )}

            {haRefusal && (
              <InlineAlert tone="warn" py="xs">
                <Text size="xs">HA refusal for this VM: {haRefusal}</Text>
              </InlineAlert>
            )}

            {haError && (
              <InlineAlert tone="error" py="xs">
                <Text size="xs">{haError}</Text>
              </InlineAlert>
            )}

            {!canConfigureHA && (
              <Text size="11px" c="dimmed">
                {refusal("change high availability")}
              </Text>
            )}
          </Stack>
        )}
      </Card>
    </Stack>
  );
}
