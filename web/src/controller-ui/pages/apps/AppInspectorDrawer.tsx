// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useMemo, useRef, useState } from "react";
import {
  ActionIcon,
  Anchor,
  Badge,
  Box,
  Breadcrumbs,
  Button,
  Card,
  Checkbox,
  Code,
  CopyButton,
  Divider,
  FileButton,
  Group,
  Loader,
  Modal,
  Paper,
  Progress,
  ScrollArea,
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
  useComputedColorScheme,
} from "@mantine/core";
import {
  IconAppUpdate,
  IconApplication,
  IconArrowUp,
  IconBackups,
  IconConsole,
  IconCopy,
  IconDelete,
  IconDownload,
  IconEdit,
  IconFile,
  IconFileNew,
  IconFolder,
  IconFolderNew,
  IconLogs,
  IconMetrics,
  IconMigrate,
  IconOpenExternal,
  IconPassthrough,
  IconProcessor,
  IconProtected,
  IconRebalance,
  IconRefresh,
  IconRestart,
  IconSearch,
  IconSettings,
  IconStart,
  IconStop,
  IconStorage,
  IconSuccess,
  IconUpload,
} from "../../../icons";
import {
  ConfirmModal,
  EmptyOrStaleState,
  InlineAlert,
  MetricAreaChart,
  ResizableDrawer,
  StatusBadge,
  type ControllerPageProps,
  type MetricSeries,
} from "../..";
import {
  buildChartRows,
  formatAxisTime,
  lastNonNull,
  type MonitorRange,
} from "../../vm-telemetry";
import { allows, clusterPlace, refusal } from "../../../access";
import {
  decodeFile,
  encodeFile,
  fileLimit,
  fileLineEnding,
  fileNameValid,
  fileRouteChangeEvent,
  fileTextWithLineEnding,
  joinFilePath,
  textFile,
  visibleFiles,
  type AppFile,
  type FilesRequest,
  type FilesResult,
} from "../../../app-files-model";
import {
  appBase,
  appChangeBlock,
  appsReportBlock,
  appDNSName,
  appLogo,
  appsBase,
  appStack,
  appState,
  appUsage,
  attachmentText,
  backupHeldReason,
  consoleReader,
  consoleRefusal,
  copyLabels,
  currentHost,
  errorText,
  fileAccessBlock,
  findEntry,
  frameData,
  frameError,
  frameExit,
  mergeHistories,
  moveTargets,
  moveWords,
  moving,
  networkName,
  powerApp,
  sendApps,
  stopWords,
  updateLabel,
  usageHosts,
  useAppsUsage,
  usesHostStorage,
  type AppCopy,
  type AppForm,
  type AppHardware,
  type AppProcesses,
  type AppStatus,
  type AppsReport,
  type HostUsage,
} from "../../../apps-model";
import {
  appRunNotes,
  backupOutcome,
  captureWords,
  appRunResult,
  backUpNowTicks,
  collectBackupPageItems,
  folderLocation,
  loadRecoveryPoints,
  pageURL,
  repositoryTarget,
  restoreActionText,
  type AppBackupFolder,
  type AppBackupPoint,
  type BackupPolicy,
  type BackupRecoveryPoint,
  type BackupRepository,
  type BackupRun,
  type BackupRunPage,
} from "../../../backup-types";
import { AppCapture } from "../backups/AppBackupFields";
import { relativeTime } from "../../../labels";
import type { ShellContext } from "../../../shell-types";
import type { Cluster, Host, StatsHistory, StatsSeries } from "../../../types";
import {
  AppIconPlate,
  cleanAppSettings,
  formatBytes,
  formatPercent,
  formatRate,
  friendlyFieldLabel,
  safeAppOpenURL,
} from "./AppInstallModal";
import { redundancyRows } from "./AppLimitsPanel";
import { tagColourFor } from "../../../tag-colours";
import { TagChip } from "../../TagChip";

// Local hardware payload shapes matching GET hosts/{id}/hardware
type HostPCIDevice = {
  address: string;
  class: string;
  vendor: string;
  vendor_id: string;
  device: string;
  device_id: string;
  driver?: string;
  application_assignable?: boolean;
  application_blocker?: string;
  assigned_vm_id?: string;
  assigned_application_id?: string;
  assigned_application_service?: string;
};

type HostUSBDevice = {
  device: { vendor_id: string; product_id: string; serial?: string };
  port: { controller: string; vendor_id: string; device_id: string; root_hub: string; ports: string };
  name: string;
  assignable: boolean;
  reason?: string;
  assigned_vm_id?: string;
  assigned_application_id?: string;
  assigned_application_service?: string;
};

type HostHardwareResponse = {
  host_id?: string;
  pci?: { unavailable?: boolean; reason?: string; devices?: HostPCIDevice[] };
  usb?: { unavailable?: boolean; reason?: string; devices?: HostUSBDevice[] };
};

const APP_HARDWARE_CAPABILITY = "app-hardware-v2";

// Log parsing

type ParsedLogLine = { at?: string; source?: string; text: string };
const LOG_LINE_RE = /^(\d{4}-\d\d-\d\dT\S+Z) (?:(\S+)\.(\d+)@(\S+)\s+\| ?)?(.*)$/;
const ANSI_ESCAPE_RE = /\x1b\[([0-9;?]*)([A-Za-z])/g;

function parseLogLine(raw: string): ParsedLogLine {
  const m = LOG_LINE_RE.exec(raw);
  if (!m) return { text: raw.replace(ANSI_ESCAPE_RE, "") };
  const [, at, service, copy, host, text] = m;
  const cleanText = text.replace(ANSI_ESCAPE_RE, "");
  return service
    ? {
        at,
        source: `${service.replace(/^(nex-[0-9a-f]{12}_)+/, "")}.${copy} · ${host}`,
        text: cleanText,
      }
    : { at, text: cleanText };
}

const LOG_SPANS = [
  { value: "", label: "Any time", seconds: 0 },
  { value: "15m", label: "Last 15 minutes", seconds: 900 },
  { value: "1h", label: "Last hour", seconds: 3600 },
  { value: "24h", label: "Last 24 hours", seconds: 86400 },
];

function formatDurationSeconds(seconds?: number | null): string {
  if (seconds == null || !(seconds >= 0)) return "-";
  const mins = Math.floor(seconds / 60);
  if (seconds < 60) return `${seconds} s`;
  if (mins < 60) return `${mins} min`;
  if (mins < 2880) return `${Math.floor(mins / 60)} h ${mins % 60} min`;
  return `${Math.floor(mins / 1440)} d`;
}


export function AppInspectorDrawer({
  opened,
  appID,
  clusterID,
  initialTab,
  ctx,
  onClose,
  onNotify,
  onOpenConsole,
  onEditApp,
  onUpdateApp,
}: {
  opened: boolean;
  appID: string;
  clusterID: string;
  initialTab?: string;
  ctx: ShellContext;
  onClose: () => void;
  onNotify: ControllerPageProps["onNotify"];
  onOpenConsole: ControllerPageProps["onOpenConsole"];
  onEditApp: (clusterID: string, status: AppStatus) => void;
  onUpdateApp: (clusterID: string, status: AppStatus) => void;
}) {
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;
  const appsRef = useRef(ctx.apps);
  appsRef.current = ctx.apps;

  const [activeTab, setActiveTab] = useState(initialTab || "overview");
  const [form, setForm] = useState<AppForm | null>(null);
  const [actionBusy, setActionBusy] = useState("");
  const [actionError, setActionError] = useState("");

  // Modals triggered inside Overview
  const [moveOpen, setMoveOpen] = useState(false);
  const [moveTargetHost, setMoveTargetHost] = useState("");
  const [moveBusy, setMoveBusy] = useState(false);
  const [moveError, setMoveError] = useState("");

  const [removeOpen, setRemoveOpen] = useState(false);
  const [deleteData, setDeleteData] = useState(false);
  const [removeBusy, setRemoveBusy] = useState(false);
  const [removeError, setRemoveError] = useState("");

  useEffect(() => {
    if (opened && initialTab) {
      setActiveTab(initialTab === "monitor" ? "metrics" : initialTab);
    } else if (opened) {
      setActiveTab("overview");
    }
  }, [opened, appID, clusterID, initialTab]);

  const cluster = ctx.data.clusters.find((c) => c.id === clusterID);
  const report = ctx.apps?.reports[clusterID];
  const app = report?.applications.find((a) => a.application.id === appID);
  const master = ctx.data.hosts.find((h) => h.id === cluster?.master_host_id);
  const reportBlock = appsReportBlock(report, ctx.unavailable);
  const stale = Boolean(reportBlock);
  const place = clusterPlace(ctx.data, clusterID);

  const canOperate = allows(ctx.access, "app.operate", place);
  const canManage = allows(ctx.access, "app.manage", place);
  const canDelete = allows(ctx.access, "app.delete", place);
  const canConsole = allows(ctx.access, "app.console", place);
  const canFilesRead = allows(ctx.access, "app.files.read", place);
  const canFilesWrite = allows(ctx.access, "app.files.write", place);

  const revision = app?.application.revision ?? 0;

  // Fetch Core describe form for current app settings/services
  useEffect(() => {
    if (!opened || !clusterID || !appID || !app) return;
    let active = true;
    apiRef.current<AppForm>(`${appsBase(clusterID)}/describe`, "POST", { application_id: appID })
      .then((f) => {
        if (active) setForm(f);
      })
      .catch(() => {
        if (active) setForm(null);
      });
    return () => {
      active = false;
    };
  }, [opened, clusterID, appID, revision, Boolean(app)]);

  // Live host usage for this application
  const hostIDsForUsage = useMemo(
    () => [
      ...(report?.hosts.filter((h) => h.enabled || h.node === "ready").map((h) => h.host_id) ?? []),
      ...(app?.hosts ?? []),
    ],
    [report?.hosts, app?.hosts]
  );
  const { ask: usageAsk, problems: usageProblems } = useMemo(
    () => usageHosts(opened ? hostIDsForUsage : [], ctx.data.hosts),
    [opened, hostIDsForUsage, ctx.data.hosts]
  );
  const polledUsage = useAppsUsage(ctx.api, usageAsk, 10000);
  const combinedUsage = useMemo(
    () => ({ ...usageProblems, ...polledUsage }),
    [usageProblems, polledUsage]
  );

  const hostName = (id: string) =>
    ctx.data.hosts.find((h) => h.id === id)?.hostname ?? id;

  const entry = app ? findEntry(ctx.apps?.catalogues[clusterID], app.application.source) : undefined;
  const logoUrl = app
    ? appLogo(app.application, ctx.apps?.catalogues[clusterID], clusterID)
    : "";
  const openUrl = app && !stale ? safeAppOpenURL(app) : undefined;
  const stateInfo = app ? appState(app, stale) : null;
  const moveChoices = app && report ? moveTargets(report, app) : [];
  const changeBlock = app && report ? appChangeBlock(app, report, ctx.unavailable) : "";

  async function handlePower(action: "start" | "stop" | "restart") {
    if (!app || !ctx.apps) return;
    setActionBusy(action);
    setActionError("");
    try {
      await powerApp(apiRef.current, ctx.apps, clusterID, app, action, (text, operationID) =>
        onNotify(text, { tone: "info", operationID })
      );
    } catch (e) {
      setActionError(errorText(e));
    } finally {
      setActionBusy("");
    }
  }

  async function handleRebalance() {
    if (!app) return;
    setActionBusy("rebalance");
    setActionError("");
    try {
      const op = await sendApps(
        apiRef.current,
        `${appBase(clusterID, app.application.id)}/rebalance`,
        "POST",
        {}
      );
      appsRef.current?.soon();
      onNotify(`Rebalance requested for ${app.application.settings.name}.`, {
        tone: "info",
        operationID: op || undefined,
      });
    } catch (e) {
      setActionError(errorText(e));
    } finally {
      setActionBusy("");
    }
  }

  async function handleMoveSubmit() {
    if (!app || !moveTargetHost) return;
    setMoveBusy(true);
    setMoveError("");
    try {
      const op = await sendApps(
        apiRef.current,
        `${appBase(clusterID, app.application.id)}/move`,
        "POST",
        { expected_revision: app.application.revision, host_id: moveTargetHost }
      );
      appsRef.current?.soon();
      onNotify(
        `Migrating ${app.application.settings.name} to ${hostName(moveTargetHost)}.`,
        { tone: "info", operationID: op || undefined }
      );
      setMoveOpen(false);
    } catch (e) {
      setMoveError(errorText(e));
    } finally {
      setMoveBusy(false);
    }
  }

  async function handleRemoveConfirm() {
    if (!app) return;
    setRemoveBusy(true);
    setRemoveError("");
    try {
      const name = app.application.settings.name;
      const op = await sendApps(
        apiRef.current,
        appBase(clusterID, app.application.id),
        "DELETE",
        {
          delete_data: deleteData,
          ...(deleteData ? { confirmation: name } : {}),
        }
      );
      appsRef.current?.soon();
      onNotify(`Removal requested for ${name}.`, {
        tone: "info",
        operationID: op || undefined,
      });
      setRemoveOpen(false);
      onClose();
    } catch (e) {
      setRemoveError(errorText(e));
    } finally {
      setRemoveBusy(false);
    }
  }

  return (
    <>
      <ResizableDrawer
        opened={opened}
        onClose={onClose}
        position="right"
        size="xl"
        padding="md"
        title={
          app ? (
            <Group gap="sm" wrap="nowrap">
              <AppIconPlate
                src={logoUrl}
                name={app.application.settings.name}
                id={app.application.id}
                size={40}
              />
              <Box style={{ minWidth: 0 }}>
                <Group gap="xs" wrap="nowrap">
                  <Text fw={700} size="md" truncate>
                    {app.application.settings.name}
                  </Text>
                  {stateInfo && (
                    <StatusBadge
                      status={stale ? "unknown" : app.state}
                      label={stateInfo.label}
                      size="xs"
                    />
                  )}
                </Group>
                <Text size="xs" truncate c="dimmed">
                  {cluster?.name ?? clusterID}
                  {app.application.source.version &&
                  app.application.source.version.toLowerCase() !== "latest"
                    ? ` · v${app.application.source.version}`
                    : ""}
                  {!stale && app.hosts?.length
                    ? ` · ${app.hosts.map(hostName).join(", ")}`
                    : ""}
                </Text>
                {app.application.settings.tags?.length ? (
                  <Group gap={4} mt={4} wrap="wrap">
                    {app.application.settings.tags.map((tag) => (
                      <TagChip key={tag} tag={tag} clusterColour={tagColourFor(ctx.data.clusters, clusterID, tag)} />
                    ))}
                  </Group>
                ) : null}
              </Box>
            </Group>
          ) : (
            <Text fw={700} size="md">
              Application details
            </Text>
          )
        }
      >
        {!report || !app ? (
          <EmptyOrStaleState
            variant={!report && !ctx.apps?.errors[clusterID] ? "loading" : "empty"}
            title={
              !report && !ctx.apps?.errors[clusterID]
                ? "Reading applications report…"
                : "Application not found"
            }
            description={
              ctx.apps?.errors[clusterID] ||
              "The cluster master does not currently report this application. It may have been removed."
            }
          />
        ) : (
          <Stack gap="md">
            {/* Quick header action strip */}
            <Group justify="space-between" wrap="wrap" gap="xs">
              <Group gap={6} wrap="wrap">
                {openUrl && (
                  <Button
                    component="a"
                    href={openUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    size="xs"
                    color="nexBlue"
                    rightSection={<IconOpenExternal size={14} />}
                  >
                    Open web UI
                  </Button>
                )}
                {canManage && (
                  <Button
                    size="xs"
                    variant="light"
                    color="nexBlue"
                    disabled={Boolean(changeBlock)}
                    leftSection={<IconEdit size={14} />}
                    onClick={() => onEditApp(clusterID, app)}
                  >
                    Edit
                  </Button>
                )}
                {app.update_digest && canManage && (
                  <Button
                    size="xs"
                    variant="light"
                    color="violet"
                    disabled={Boolean(changeBlock)}
                    leftSection={<IconAppUpdate size={14} aria-hidden="true" />}
                    onClick={() => onUpdateApp(clusterID, app)}
                  >
                    {app.update_images
                      ? "Update image"
                      : updateLabel(app.update_version)}
                  </Button>
                )}
              </Group>

              <Button
                size="xs"
                variant="subtle"
                color="gray"
                leftSection={<IconRefresh size={14} />}
                onClick={() => void ctx.apps?.refresh(clusterID)}
              >
                Refresh
              </Button>
            </Group>

            {stale && (
              <EmptyOrStaleState
                variant="stale"
                compact
                title={reportBlock}
                description="Running applications stay up on their hosts. Changes are paused until their state is known."
              />
            )}

            {actionError && (
              <InlineAlert
                tone="error"
                withCloseButton
                onClose={() => setActionError("")}
              >
                {actionError}
              </InlineAlert>
            )}

            <Tabs
              keepMounted={false}
              value={activeTab}
              onChange={(v) => {
                if (!v || v === activeTab) return;
                if (activeTab === "files" &&
                    !window.dispatchEvent(new Event(fileRouteChangeEvent, { cancelable: true }))) return;
                setActiveTab(v);
                void ctx.apps?.refresh(clusterID);
              }}
              color="nexBlue"
            >
              <Tabs.List mb="md">
                <Tabs.Tab value="overview" leftSection={<IconApplication size={14} />}>
                  Overview
                </Tabs.Tab>
                <Tabs.Tab value="metrics" leftSection={<IconMetrics size={14} />}>
                  Metrics
                </Tabs.Tab>
                <Tabs.Tab value="logs" leftSection={<IconLogs size={14} />}>
                  Logs
                </Tabs.Tab>
                <Tabs.Tab value="console" leftSection={<IconConsole size={14} />}>
                  Console
                </Tabs.Tab>
                <Tabs.Tab value="files" leftSection={<IconFolder size={14} />}>
                  Files
                </Tabs.Tab>
                <Tabs.Tab value="processes" leftSection={<IconProcessor size={14} />}>
                  Processes
                </Tabs.Tab>
                <Tabs.Tab value="settings" leftSection={<IconSettings size={14} />}>
                  Hardware &amp; Settings
                </Tabs.Tab>
                <Tabs.Tab value="backups" leftSection={<IconBackups size={14} />}>
                  Backups
                </Tabs.Tab>
                <Tabs.Tab
                  value="updates"
                  leftSection={<IconAppUpdate size={14} aria-hidden="true" />}
                  rightSection={
                    app.update_digest ? (
                      <Badge size="xs" color="nexBlue" variant="filled">
                        1
                      </Badge>
                    ) : undefined
                  }
                >
                  Updates
                </Tabs.Tab>
              </Tabs.List>

              <Tabs.Panel value="overview">
                <OverviewPanel
                  app={app}
                  report={report}
                  form={form}
                  entry={entry}
                  stale={stale}
                  usage={combinedUsage}
                  hostName={hostName}
                  canOperate={canOperate}
                  canManage={canManage}
                  canDelete={canDelete}
                  changeBlock={changeBlock}
                  actionBusy={actionBusy}
                  moveChoices={moveChoices}
                  onPower={handlePower}
                  onRebalance={handleRebalance}
                  onOpenMove={() => {
                    setMoveTargetHost(moveChoices[0] ?? "");
                    setMoveError("");
                    setMoveOpen(true);
                  }}
                  onEdit={() => onEditApp(clusterID, app)}
                  onUpdate={() => onUpdateApp(clusterID, app)}
                  onOpenRemove={() => {
                    setDeleteData(false);
                    setRemoveError("");
                    setRemoveOpen(true);
                  }}
                />
              </Tabs.Panel>

              {/* Tab 1B: Metrics (GET hosts/:id/apps/:id/stats) */}
              <Tabs.Panel value="metrics">
                <AppMetricsPanel
                  api={ctx.api}
                  app={app}
                  usageAsk={usageAsk}
                  usage={combinedUsage}
                  stale={stale}
                  active={opened && activeTab === "metrics"}
                  hostName={hostName}
                />
              </Tabs.Panel>

              <Tabs.Panel value="logs">
                <AppLogsPanel
                  api={ctx.api}
                  clusterID={clusterID}
                  appID={appID}
                  appName={app.application.settings.name}
                  services={form?.services ?? []}
                  reportBlock={reportBlock}
                />
              </Tabs.Panel>

              <Tabs.Panel value="console">
                <AppConsolePanel
                  app={app}
                  clusterID={clusterID}
                  hosts={ctx.data.hosts}
                  reportBlock={reportBlock}
                  canConsole={canConsole}
                  hostName={hostName}
                  onOpenConsole={onOpenConsole}
                />
              </Tabs.Panel>

              <Tabs.Panel value="files">
                {activeTab === "files" && (
                  <AppFilesPanel
                    key={`${clusterID}/${appID}`}
                    api={ctx.api}
                    clusterID={clusterID}
                    app={app}
                    form={form}
                    reportBlock={reportBlock}
                    canRead={canFilesRead}
                    canWrite={canFilesWrite}
                  />
                )}
              </Tabs.Panel>

              <Tabs.Panel value="processes">
                <AppProcessesPanel
                  api={ctx.api}
                  copies={app.copies ?? []}
                  reportBlock={reportBlock}
                  hosts={ctx.data.hosts}
                  canConsole={canConsole}
                  hostName={hostName}
                />
              </Tabs.Panel>

              <Tabs.Panel value="settings">
                <AppHardwareSettingsPanel
                  api={ctx.api}
                  clusterID={clusterID}
                  app={app}
                  report={report}
                  form={form}
                  hosts={ctx.data.hosts}
                  master={master}
                  stale={stale}
                  canManage={canManage}
                  hostName={hostName}
                  onEdit={() => onEditApp(clusterID, app)}
                  onNotify={onNotify}
                  onSoon={() => ctx.apps?.soon()}
                />
              </Tabs.Panel>

              <Tabs.Panel value="backups">
                <AppBackupsPanel
                  refreshVersion={ctx.sseVersion}
                  key={`${clusterID}/${appID}`}
                  api={ctx.api}
                  cluster={cluster}
                  app={app}
                  access={ctx.access}
                  place={place}
                  stale={stale}
                  form={form}
                  hostName={hostName}
                  onNotify={onNotify}
                  onSoon={() => ctx.apps?.soon()}
                />
              </Tabs.Panel>

              <Tabs.Panel value="updates">
                <AppUpdatesPanel
                  api={ctx.api}
                  clusterID={clusterID}
                  app={app}
                  entry={entry}
                  canManage={canManage}
                  changeBlock={changeBlock}
                  onOpenUpdate={() => onUpdateApp(clusterID, app)}
                  onNotify={onNotify}
                  onSoon={() => ctx.apps?.soon()}
                />
              </Tabs.Panel>
            </Tabs>
          </Stack>
        )}
      </ResizableDrawer>

      {/* Migrate to another host modal */}
      <Modal
        opened={moveOpen}
        onClose={moveBusy ? () => {} : () => setMoveOpen(false)}
        centered
        radius="md"
        title={`Migrate ${app?.application.settings.name ?? "application"}`}
      >
        <Stack gap="md">
          {moveError && (
            <InlineAlert tone="error">
              {moveError}
            </InlineAlert>
          )}
          {moveChoices.length === 0 ? (
            <InlineAlert tone="warn">
              No other ready app host can run this application right now.
            </InlineAlert>
          ) : (
            <Select
              label="Target host"
              description={
                app && usesHostStorage(app.application.settings)
                  ? "Core stops the app, copies local host folders to the target host, then starts it there."
                  : "Folders live on cluster shares: Core stops and restarts the service on the target host."
              }
              data={moveChoices.map((id) => ({ value: id, label: hostName(id) }))}
              value={moveTargetHost}
              onChange={(val) => setMoveTargetHost(val ?? "")}
            />
          )}
          <Group justify="flex-end" gap="xs">
            <Button size="xs" variant="default" disabled={moveBusy} onClick={() => setMoveOpen(false)}>
              Cancel
            </Button>
            <Button
              size="xs"
              color="nexBlue"
              loading={moveBusy}
              disabled={!moveTargetHost || moveBusy}
              leftSection={<IconMigrate size={14} />}
              onClick={() => void handleMoveSubmit()}
            >
              Migrate
            </Button>
          </Group>
        </Stack>
      </Modal>

      {/* Destructive Remove Application confirmation modal */}
      {app && (
        <ConfirmModal
          opened={removeOpen}
          onClose={() => setRemoveOpen(false)}
          onConfirm={handleRemoveConfirm}
          title={
            deleteData
              ? `Remove ${app.application.settings.name} and delete data?`
              : `Remove ${app.application.settings.name}?`
          }
          description={
            deleteData
              ? "Its copies stop, the application is removed, and folders Nex created are permanently deleted. Share folders that existed before are kept."
              : "Its copies stop and the application is removed. Data folders are kept so it can be reinstalled later."
          }
          targetName={app.application.settings.name}
          targetNoun="application"
          confirmLabel={deleteData ? "Remove & delete data" : "Remove application"}
          confirmColor="red"
          busy={removeBusy}
          error={removeError || undefined}
        >
          <Checkbox
            size="sm"
            color="red"
            checked={deleteData}
            disabled={removeBusy}
            onChange={(e) => setDeleteData(e.currentTarget.checked)}
            label="Also permanently delete Nex-created application data folders"
          />
        </ConfirmModal>
      )}
    </>
  );
}

// Overview

function OverviewPanel({
  app,
  report,
  form,
  entry,
  stale,
  usage,
  hostName,
  canOperate,
  canManage,
  canDelete,
  changeBlock,
  actionBusy,
  moveChoices,
  onPower,
  onRebalance,
  onOpenMove,
  onEdit,
  onUpdate,
  onOpenRemove,
}: {
  app: AppStatus;
  report: AppsReport;
  form: AppForm | null;
  entry?: ReturnType<typeof findEntry>;
  stale: boolean;
  usage: ReturnType<typeof useAppsUsage>;
  hostName: (id: string) => string;
  canOperate: boolean;
  canManage: boolean;
  canDelete: boolean;
  changeBlock: string;
  actionBusy: string;
  moveChoices: string[];
  onPower: (action: "start" | "stop" | "restart") => Promise<void>;
  onRebalance: () => Promise<void>;
  onOpenMove: () => void;
  onEdit: () => void;
  onUpdate: () => void;
  onOpenRemove: () => void;
}) {
  const s = app.application.settings;
  const desiredRunning = app.application.desired === "running";
  const moveStatus = app.application.move ? moveWords(app.application.move, hostName, app.move_progress) : null;
  const { totals } = appUsage(appStack(app.application.id), usage);
  const copies = stale ? [] : app.copies ?? [];

  const powerDisabled =
    stale || !report.orchestration || moving(app) || !canOperate || Boolean(actionBusy);
  const canMoveNow =
    canOperate &&
    !changeBlock &&
    s.copies === 1 &&
    moveChoices.length > 0 &&
    !report.hosts.some((h) => h.host_id === currentHost(app) && !h.enabled);

  return (
    <Stack gap="md">
      {!stale && moveStatus && (
        <InlineAlert
          tone={moveStatus.bad ? "error" : "info"}
          icon={<IconMigrate size={16} />}
        >
          <Text size="xs">{moveStatus.text}</Text>
        </InlineAlert>
      )}

      {!stale && app.error && (
        <InlineAlert tone="error">
          <Text size="xs">{stopWords(app.error)}</Text>
        </InlineAlert>
      )}

      {app.application.backup_hold && (
        <InlineAlert tone="warn">
          <Text size="xs">{backupHeldReason}</Text>
        </InlineAlert>
      )}

      {/* Power & Lifecycle Controls */}
      <Card className="nex-card" padding="sm" radius="md">
        <Text size="xs" fw={700} mb="xs">
          Lifecycle &amp; placement actions
        </Text>
        <Group gap="xs" wrap="wrap">
          <Button
            size="xs"
            variant="light"
            color="teal"
            disabled={powerDisabled || desiredRunning}
            loading={actionBusy === "start"}
            leftSection={<IconStart size={14} />}
            onClick={() => void onPower("start")}
          >
            Start
          </Button>
          <Button
            size="xs"
            variant="light"
            color="orange"
            disabled={powerDisabled || !desiredRunning}
            loading={actionBusy === "stop"}
            leftSection={<IconStop size={14} />}
            onClick={() => void onPower("stop")}
          >
            Stop
          </Button>
          <Button
            size="xs"
            variant="light"
            color="nexBlue"
            disabled={powerDisabled || !desiredRunning}
            loading={actionBusy === "restart"}
            leftSection={<IconRestart size={14} />}
            onClick={() => void onPower("restart")}
          >
            Restart
          </Button>
          <Button
            size="xs"
            variant="default"
            disabled={!canMoveNow}
            leftSection={<IconMigrate size={14} />}
            onClick={onOpenMove}
          >
            Move host…
          </Button>
          {!stale && app.rebalance && (
            <Button
              size="xs"
              variant="light"
              color="orange"
              disabled={!canOperate || Boolean(changeBlock) || Boolean(actionBusy)}
              loading={actionBusy === "rebalance"}
              leftSection={<IconRebalance size={14} />}
              onClick={() => void onRebalance()}
            >
              Rebalance copies
            </Button>
          )}
          {canManage && (
            <Button
              size="xs"
              variant="default"
              disabled={Boolean(changeBlock)}
              leftSection={<IconEdit size={14} />}
              onClick={onEdit}
            >
              Reconfigure
            </Button>
          )}
          {app.update_digest && canManage && (
            <Button
              size="xs"
              variant="light"
              color="violet"
              disabled={Boolean(changeBlock)}
              leftSection={<IconAppUpdate size={14} aria-hidden="true" />}
              onClick={onUpdate}
            >
              Update
            </Button>
          )}
        </Group>
      </Card>

      {/* Live Resource Summary */}
      <SimpleGrid cols={{ base: 2, sm: 4 }} spacing="xs">
        <Paper p="xs" radius="md" className="nex-subtle-box">
          <Text size="xs" fw={600} c="dimmed">
            Copies
          </Text>
          <Text size="sm" fw={700} mt={2}>
            {stale ? "Unknown" : `${app.running} / ${app.wanted}`}
          </Text>
        </Paper>
        <Paper p="xs" radius="md" className="nex-subtle-box">
          <Text size="xs" fw={600} c="dimmed">
            CPU
          </Text>
          <Text size="sm" fw={700} mt={2}>
            {stale ? "-" : formatPercent(totals.cpu)}
          </Text>
        </Paper>
        <Paper p="xs" radius="md" className="nex-subtle-box">
          <Text size="xs" fw={600} c="dimmed">
            Memory
          </Text>
          <Text size="sm" fw={700} mt={2}>
            {stale ? "-" : formatBytes(totals.memory)}
          </Text>
        </Paper>
        <Paper p="xs" radius="md" className="nex-subtle-box">
          <Text size="xs" fw={600} c="dimmed">
            Net I/O
          </Text>
          <Text size="xs" fw={700} mt={4}>
            {stale ? "-" : `${formatRate(totals.rx, "network")} / ${formatRate(totals.tx, "network")}`}
          </Text>
        </Paper>
      </SimpleGrid>

      {/* Access & Web UI Links */}
      <Card className="nex-card" padding="sm" radius="md">
        <Text size="xs" fw={700} mb="xs">
          Web interface &amp; endpoints
        </Text>
        <Stack gap="xs">
          <Group justify="space-between">
            <Text size="xs" c="dimmed">
              Internal overlay DNS
            </Text>
            <Code fz="xs">{appDNSName(s.name)}</Code>
          </Group>
          {!stale && app.web && app.web.length > 0 ? (
            app.web.map((w) => (
              <Group key={w.url} justify="space-between" wrap="nowrap">
                <Group gap={6} wrap="nowrap" style={{ minWidth: 0 }}>
                  <Anchor
                    href={w.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    size="xs"
                    ff="monospace"
                    truncate
                  >
                    {w.url}
                  </Anchor>
                  {w.host_id && (
                    <Text size="xs" c="dimmed">
                      on {hostName(w.host_id)}
                    </Text>
                  )}
                </Group>
                <CopyButton value={w.url}>
                  {({ copied, copy }) => (
                    <ActionIcon
                      size="sm"
                      variant="subtle"
                      color={copied ? "teal" : "gray"}
                      onClick={copy}
                      aria-label="Copy web URL"
                    >
                      {copied ? (
                        <IconSuccess size={14} aria-hidden="true" />
                      ) : (
                        <IconCopy size={14} aria-hidden="true" />
                      )}
                    </ActionIcon>
                  )}
                </CopyButton>
              </Group>
            ))
          ) : (
            <Text size="xs" c="dimmed">
              {stale ? "Unknown now." : "No web URL reported by Core."}
            </Text>
          )}
          {!stale && app.published_ports && app.published_ports.length > 0 && (() => {
            const grouped = new Map<
              string,
              { service: string; published: number; target: number; protocol: string; mode: string; endpoints: string[] }
            >();
            for (const p of app.published_ports) {
              const key = `${p.service}:${p.published}:${p.target}:${p.protocol}:${p.mode}`;
              let entry = grouped.get(key);
              if (!entry) {
                entry = {
                  service: p.service,
                  published: p.published,
                  target: p.target,
                  protocol: p.protocol || "tcp",
                  mode: p.mode || "ingress",
                  endpoints: [],
                };
                grouped.set(key, entry);
              }
              if (p.address) {
                const addr = p.address.includes(":") ? `[${p.address}]:${p.published}` : `${p.address}:${p.published}`;
                if (!entry.endpoints.includes(addr)) entry.endpoints.push(addr);
              }
            }
            return (
              <Stack gap={4}>
                <Text size="xs" c="dimmed">
                  Published host ports
                </Text>
                {[...grouped.values()].map((g) => (
                  <Group
                    key={`${g.service}:${g.published}:${g.target}:${g.protocol}:${g.mode}`}
                    justify="space-between"
                    gap="xs"
                    wrap="wrap"
                  >
                    <Code fz="xs">
                      {g.published}/{g.protocol} → {g.target}
                      {g.mode === "host" ? " (host)" : ""}
                    </Code>
                    {g.endpoints.length > 0 && (
                      <Text size="xs" c="dimmed" ff="monospace">
                        {g.endpoints.join(", ")}
                      </Text>
                    )}
                  </Group>
                ))}
              </Stack>
            );
          })()}
          {!stale && !app.published_ports_known && app.published_ports_error && (
            <Text size="xs" c="dimmed">
              {app.published_ports_error}
            </Text>
          )}
          {app.failover && (
            <Group justify="space-between">
              <Text size="xs" c="dimmed">
                Failover posture
              </Text>
              <Text size="xs">{app.failover}</Text>
            </Group>
          )}
        </Stack>
      </Card>

      {/* Running Swarm Copies */}
      <Card className="nex-card" padding="sm" radius="md">
        <Text size="xs" fw={700} mb="xs">
          Running copies ({copies.length})
        </Text>
        {copies.length === 0 ? (
          <Text size="xs" c="dimmed">
            {stale ? "Unknown now." : "No running copies reported."}
          </Text>
        ) : (
          <Table.ScrollContainer minWidth={420}>
            <Table className="nex-table" highlightOnHover>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Service</Table.Th>
                  <Table.Th>Host</Table.Th>
                  <Table.Th>Health</Table.Th>
                  <Table.Th>Restarts</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {copies.map((c: AppCopy) => (
                  <Table.Tr key={c.task}>
                    <Table.Td>
                      <Text size="xs" fw={600}>
                        {c.service}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs">{hostName(c.host_id)}</Text>
                    </Table.Td>
                    <Table.Td>
                      <StatusBadge
                        status={c.health === "starting" ? "starting" : c.health === "healthy" ? "healthy" : "running"}
                        label={c.health === "starting" ? "Starting" : c.health === "healthy" ? "Healthy" : "Running"}
                        size="xs"
                      />
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs">{c.restarts ?? 0}</Text>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        )}
      </Card>

      {(form?.first_sign_in || entry?.first_sign_in || form?.post_install || entry?.post_install) && (
        <InlineAlert tone="info" title="Notes & first sign-in">
          <Stack gap={4}>
            {(form?.first_sign_in || entry?.first_sign_in) && (
              <Text size="xs">{form?.first_sign_in || entry?.first_sign_in}</Text>
            )}
            {(form?.post_install || entry?.post_install) && (
              <Text size="xs">{form?.post_install || entry?.post_install}</Text>
            )}
          </Stack>
        </InlineAlert>
      )}

      {/* Danger Zone: Remove App */}
      {canDelete && (
        <Card className="nex-card" padding="sm" radius="md">
          <Group justify="space-between" align="center" wrap="wrap" gap="xs">
            <Box>
              <Text size="xs" fw={700} c="red">
                Remove application
              </Text>
              <Text size="xs" c="dimmed">
                Stop and remove this application from the cluster, optionally deleting its data.
              </Text>
            </Box>
            <Button
              size="xs"
              variant="light"
              color="red"
              disabled={stale || moving(app)}
              leftSection={<IconDelete size={14} />}
              onClick={onOpenRemove}
            >
              Remove…
            </Button>
          </Group>
        </Card>
      )}
    </Stack>
  );
}

// Live logs use a WebSocket. HTTP supplies the log tail.

function AppLogsPanel({
  api,
  clusterID,
  appID,
  appName,
  services,
  reportBlock,
}: {
  api: ShellContext["api"];
  clusterID: string;
  appID: string;
  appName: string;
  services: string[];
  reportBlock: string;
}) {
  const apiRef = useRef(api);
  apiRef.current = api;
  const colorScheme = useComputedColorScheme("light", { getInitialValueInEffect: true });

  const [lines, setLines] = useState("200");
  const [service, setService] = useState("");
  const [since, setSince] = useState("");
  const [search, setSearch] = useState("");
  const [wrap, setWrap] = useState(false);
  const [showTimes, setShowTimes] = useState(false);
  const [logs, setLogs] = useState<string[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [runNonce, setRunNonce] = useState(0);

  const scrollRef = useRef<HTMLDivElement>(null);
  const atBottomRef = useRef(true);

  useEffect(() => {
    if (reportBlock) {
      setLoading(false);
      setError(reportBlock);
      return;
    }
    atBottomRef.current = true;
    const spanSeconds = LOG_SPANS.find((s) => s.value === since)?.seconds ?? 0;
    const sinceISO = spanSeconds
      ? new Date(Date.now() - spanSeconds * 1000).toISOString().replace(/\.\d+Z$/, "Z")
      : "";
    const filterPayload = {
      lines: Number(lines) || 200,
      ...(service ? { service } : {}),
      ...(sinceISO ? { since: sinceISO } : {}),
    };

    let socket: WebSocket | null = null;
    let stopped = false;
    setLoading(true);
    setLogs(null);
    setError("");
    setNote("");

    apiRef.current<{ websocket: string }>(
      `${appBase(clusterID, appID)}/logs/follow`,
      "POST",
      filterPayload
    )
      .then((ticket) => {
        if (stopped) return;
        const proto = location.protocol === "https:" ? "wss:" : "ws:";
        const ws = (socket = new WebSocket(`${proto}//${location.host}${ticket.websocket}`));
        ws.binaryType = "arraybuffer";
        const readFrames = consoleReader();
        const decoder = new TextDecoder();
        let rest = "";
        let ended = false;

        ws.onopen = () => {
          if (stopped) return;
          setLoading(false);
          setLogs((prev) => prev ?? []);
        };
        ws.onmessage = (ev) => {
          for (const frame of readFrames(new Uint8Array(ev.data as ArrayBuffer))) {
            if (frame.kind === frameData) {
              const parts = (rest + decoder.decode(frame.payload, { stream: true })).split("\n");
              rest = parts.pop() ?? "";
              const clean = parts.filter(Boolean);
              if (clean.length) {
                setLogs((prev) => [...(prev ?? []), ...clean].slice(-5000));
              }
            } else if (frame.kind === frameError) {
              ended = true;
              setLoading(false);
              setError(decoder.decode(frame.payload));
            } else if (frame.kind === frameExit) {
              ended = true;
              setLoading(false);
              setLogs((prev) => prev ?? []);
              setNote("Log stream ended because the application's services stopped writing.");
            }
          }
        };
        ws.onclose = () => {
          if (stopped) return;
          setLoading(false);
          setLogs((prev) => prev ?? []);
          if (!ended) setNote("Live stream closed.");
        };
      })
      .catch((e) => {
        if (!stopped) {
          setLoading(false);
          setError(errorText(e));
        }
      });

    return () => {
      stopped = true;
      socket?.close();
    };
  }, [clusterID, appID, lines, service, since, runNonce, reportBlock]);

  useEffect(() => {
    const el = scrollRef.current;
    if (el && atBottomRef.current) el.scrollTop = el.scrollHeight;
  }, [logs]);

  const parsed = useMemo(() => (logs ?? []).map(parseLogLine), [logs]);
  const needle = search.trim().toLowerCase();
  const filtered = useMemo(
    () =>
      needle
        ? parsed.filter((l) => `${l.source ?? ""} ${l.text}`.toLowerCase().includes(needle))
        : parsed,
    [parsed, needle]
  );

  const plainExport = useMemo(
    () =>
      filtered
        .map((l) => [l.at, l.source, l.text].filter(Boolean).join("  "))
        .join("\n"),
    [filtered]
  );

  function downloadLogs() {
    const blob = new Blob([plainExport + "\n"], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${appDNSName(appName)}-logs.txt`;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return (
    <Stack gap="sm">
      <Group gap="xs" wrap="wrap" align="flex-end">
        <Select
          size="xs"
          w={{ base: "100%", xs: 92 }}
          maw="100%"
          label="Tail"
          value={lines}
          data={["200", "500", "1000"]}
          onChange={(v) => v && setLines(v)}
        />
        {services.length > 1 && (
          <Select
            size="xs"
            w={{ base: "100%", xs: 140 }}
            maw="100%"
            label="Service"
            value={service}
            data={[{ value: "", label: "All services" }, ...services.map((s) => ({ value: s, label: s }))]}
            onChange={(v) => setService(v ?? "")}
          />
        )}
        <Select
          size="xs"
          w={{ base: "100%", xs: 145 }}
          maw="100%"
          label="Since"
          value={since}
          data={LOG_SPANS.map((s) => ({ value: s.value, label: s.label }))}
          onChange={(v) => setSince(v ?? "")}
        />
        <TextInput
          size="xs"
          style={{ flex: "1 1 160px", maxWidth: "100%" }}
          label="Filter lines"
          placeholder="Search log output…"
          leftSection={<IconSearch size={14} />}
          value={search}
          onChange={(e) => setSearch(e.currentTarget.value)}
        />
      </Group>

      <Group justify="space-between" wrap="wrap" gap="xs">
        <Group gap="md">
          <Switch size="xs" label="Wrap" checked={wrap} onChange={(e) => setWrap(e.currentTarget.checked)} />
          <Switch
            size="xs"
            label="Timestamps"
            checked={showTimes}
            onChange={(e) => setShowTimes(e.currentTarget.checked)}
          />
          {needle && (
            <Badge size="xs" variant="light" color="nexBlue">
              {filtered.length} / {parsed.length} lines
            </Badge>
          )}
        </Group>

        <Group gap={6}>
          <CopyButton value={plainExport}>
            {({ copied, copy }) => (
              <Button
                size="compact-xs"
                variant="default"
                disabled={filtered.length === 0}
                leftSection={copied ? <IconSuccess size={14} /> : <IconCopy size={14} />}
                onClick={copy}
              >
                {copied ? "Copied" : "Copy"}
              </Button>
            )}
          </CopyButton>
          <Button
            size="compact-xs"
            variant="default"
            disabled={filtered.length === 0}
            leftSection={<IconDownload size={14} />}
            onClick={downloadLogs}
          >
            Download
          </Button>
          <Button
            size="compact-xs"
            variant="light"
            color="nexBlue"
            loading={loading}
            leftSection={<IconRefresh size={14} />}
            onClick={() => setRunNonce((n) => n + 1)}
          >
            Refresh
          </Button>
        </Group>
      </Group>

      {error && (
        <InlineAlert tone="error">
          Could not load logs: {error}
        </InlineAlert>
      )}
      {note && (
        <InlineAlert tone="info">
          <Text size="xs">{note}</Text>
        </InlineAlert>
      )}

      <Box
        ref={scrollRef}
        onScroll={(e) => {
          const el = e.currentTarget;
          atBottomRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 28;
        }}
        p="sm"
        style={{
          height: 400,
          overflow: "auto",
          borderRadius: "var(--mantine-radius-md)",
          backgroundColor:
            colorScheme === "dark"
              ? "var(--mantine-color-dark-9)"
              : "var(--mantine-color-gray-0)",
          border: "1px solid var(--nex-border)",
          fontFamily: "var(--mantine-font-family-monospace)",
          fontSize: 11.5,
          lineHeight: 1.5,
          whiteSpace: wrap ? "pre-wrap" : "pre",
          wordBreak: wrap ? "break-word" : "normal",
        }}
      >
        {logs === null && !error ? (
          <Group gap="xs">
            <Loader size="xs" color="nexBlue" />
            <Text size="xs" c="dimmed">
              Connecting to log stream…
            </Text>
          </Group>
        ) : filtered.length === 0 ? (
          <Text size="xs" c="dimmed">
            {needle
              ? "No log lines match your filter."
              : !note
                ? "Waiting for log lines…"
                : "No log lines reported."}
          </Text>
        ) : (
          filtered.map((line, i) => (
            <Box key={i} style={{ display: "flex", gap: 8 }}>
              {showTimes && line.at && (
                <Text
                  component="span"
                  fz={11}
                  c="dimmed"
                  style={{ flexShrink: 0, userSelect: "none" }}
                >
                  {new Date(line.at).toLocaleTimeString([], { hour12: false })}
                </Text>
              )}
              {line.source && (
                <Text
                  component="span"
                  fz={11}
                  fw={600}
                  c="nexBlue"
                  style={{ flexShrink: 0 }}
                >
                  [{line.source}]
                </Text>
              )}
              <Text component="span" fz={11.5}>
                {line.text}
              </Text>
            </Box>
          ))
        )}
      </Box>
    </Stack>
  );
}

// Container console

function AppConsolePanel({
  app,
  clusterID,
  hosts,
  reportBlock,
  canConsole,
  hostName,
  onOpenConsole,
}: {
  app: AppStatus;
  clusterID: string;
  hosts: Host[];
  reportBlock: string;
  canConsole: boolean;
  hostName: (id: string) => string;
  onOpenConsole: ControllerPageProps["onOpenConsole"];
}) {
  if (!canConsole) {
    return (
      <EmptyOrStaleState
        variant="stale"
        title="Permission required"
        description={refusal("open an application container shell")}
      />
    );
  }

  const copies = reportBlock ? [] : app.copies ?? [];
  const primaryCopy = copies[0];
  const targetHost = primaryCopy ? hosts.find((h) => h.id === primaryCopy.host_id) : undefined;
  const blockedReason = reportBlock
    ? reportBlock
    : !primaryCopy
      ? "No running container copy is currently reported."
      : consoleRefusal(targetHost);

  return (
    <Card className="nex-card" padding="lg" radius="md">
      <Stack gap="md" align="flex-start">
        <Group gap="sm">
          <IconConsole size={34} />
          <Box>
            <Text size="sm" fw={700}>
              Interactive container shell
            </Text>
            <Text size="xs" c="dimmed">
              Opens a full-viewport xterm session inside a running container of{" "}
              {app.application.settings.name}.
            </Text>
          </Box>
        </Group>

        {blockedReason ? (
          <InlineAlert tone="warn" w="100%">
            <Text size="xs">{blockedReason}</Text>
          </InlineAlert>
        ) : (
          <Stack gap="xs" w="100%">
            <Text size="xs" c="dimmed">
              Running copies available ({copies.length}):{" "}
              {copyLabels(copies, hostName).join(", ")}
            </Text>
          </Stack>
        )}

        <Button
          size="sm"
          color="nexBlue"
          disabled={Boolean(blockedReason)}
          leftSection={<IconConsole size={15} />}
          onClick={() => onOpenConsole("app", app.application.id, clusterID)}
        >
          Open container console
        </Button>
      </Stack>
    </Card>
  );
}

// File browser (POST .../apps/{id}/files)

export function AppFilesPanel({
  api,
  clusterID,
  app,
  form,
  reportBlock,
  canRead,
  canWrite,
}: {
  api: ShellContext["api"];
  clusterID: string;
  app: AppStatus;
  form: AppForm | null;
  reportBlock: string;
  canRead: boolean;
  canWrite: boolean;
}) {
  const apiRef = useRef(api);
  apiRef.current = api;

  const blocked = fileAccessBlock(app);
  const unavailable = blocked || reportBlock;
  const appID = app.application.id;
  const revision = app.application.revision;

  const [volumes, setVolumes] = useState<string[]>([]);
  const [volume, setVolume] = useState("");
  const [path, setPath] = useState("");
  const [entries, setEntries] = useState<AppFile[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [query, setQuery] = useState("");
  const [showHidden, setShowHidden] = useState(true);
  const [sortBy, setSortBy] = useState("name");

  const [newDialog, setNewDialog] = useState<{ kind: "folder" | "file" | "rename"; target?: AppFile } | null>(null);
  const [nameInput, setNameInput] = useState("");
  const [deleteTarget, setDeleteTarget] = useState<AppFile | null>(null);
  const [editor, setEditor] = useState<{
    path: string;
    text: string;
    original: string;
    ending: string;
    identity?: string;
  } | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);
  const [selection, setSelection] = useState<string[]>([]);
  const [clipboard, setClipboard] = useState<{ volume: string; path: string; revision: number; move: boolean; entries: AppFile[] }>();
  const [conflictPath, setConflictPath] = useState("");
  const resolveConflict = useRef<(decision: "replace" | "skip" | "cancel") => void>(undefined);
  const fileScope = JSON.stringify([clusterID, appID, revision, volume, path, unavailable, canRead, canWrite]);
  const fileScopeRef = useRef(fileScope);
  fileScopeRef.current = fileScope;
  useEffect(() => setSelection([]), [volume, path, revision]);
  useEffect(() => {
    fileScopeRef.current = fileScope;
    return () => {
      if (fileScopeRef.current === fileScope) fileScopeRef.current = "";
      resolveConflict.current?.("cancel");
    };
  }, [fileScope]);

  const dirty = Boolean(editor && editor.text !== editor.original);
  function closeEditor() {
    if (busy || (dirty && !window.confirm("Discard unsaved changes to this file?"))) return false;
    setEditor(null);
    return true;
  }

  useEffect(() => {
    if (!dirty && !busy) return;
    const leave = (event: BeforeUnloadEvent) => event.preventDefault();
    const leaveRoute = (event: Event) => {
      if (!closeEditor()) event.preventDefault();
    };
    window.addEventListener("beforeunload", leave);
    window.addEventListener(fileRouteChangeEvent, leaveRoute);
    return () => {
      window.removeEventListener("beforeunload", leave);
      window.removeEventListener(fileRouteChangeEvent, leaveRoute);
    };
  }, [dirty, busy]);

  const sendFileReq = (req: FilesRequest) => {
    if (fileScopeRef.current !== fileScope) return Promise.reject(new Error("The application or folder changed. Review the files before retrying."));
    return apiRef.current<FilesResult>(`${appBase(clusterID, appID)}/files`, "POST", {
      volume,
      expected_revision: revision,
      ...req,
    });
  };

  useEffect(() => {
    if (!canRead || unavailable) return;
    let active = true;
    setLoading(true);
    setError("");
    apiRef.current<FilesResult>(`${appBase(clusterID, appID)}/files`, "POST", {
      operation: "volumes",
      volume: "",
      expected_revision: revision,
    })
      .then((res) => {
        if (!active) return;
        const list = res.volumes ?? [];
        setVolumes(list);
        setVolume((cur) => (list.includes(cur) ? cur : list[0] ?? ""));
      })
      .catch((e) => {
        if (active) setError(errorText(e));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [clusterID, appID, revision, unavailable, canRead]);

  useEffect(() => {
    if (!canRead || unavailable || !volume) {
      setEntries(null);
      return;
    }
    let active = true;
    setLoading(true);
    setError("");
    apiRef.current<FilesResult>(`${appBase(clusterID, appID)}/files`, "POST", {
      operation: "list",
      volume,
      path,
      expected_revision: revision,
    })
      .then((res) => {
        if (active) setEntries(res.entries ?? []);
      })
      .catch((e) => {
        if (active) {
          setEntries(null);
          setError(errorText(e));
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [clusterID, appID, revision, volume, path, unavailable, canRead, refreshTick]);

  if (!canRead) {
    return (
      <EmptyOrStaleState
        variant="stale"
        title="Permission required"
        description={refusal("read application files")}
      />
    );
  }

  if (unavailable) {
    return <EmptyOrStaleState variant="stale" title="Files unavailable" description={unavailable} />;
  }

  const shown = visibleFiles(entries ?? [], query, showHidden, sortBy, false);
  const volumeLabel = (v: string) =>
    form?.fields.find((f) => f.variable === v)?.label || v;
  const chosen = shown.filter(entry => selection.includes(entry.identity));
  const canPaste = canWrite && !busy && clipboard?.volume === volume &&
    clipboard.path !== path && clipboard.revision === revision;

  async function replacement(name: string): Promise<Partial<FilesRequest> | null> {
    const current = await sendFileReq({ operation: "list", path });
    if (fileScopeRef.current !== fileScope) throw new Error("The application or folder changed. Review the files before retrying.");
    const existing = current.entries?.find(entry => entry.name === name);
    if (!existing) return {};
    if (existing.type !== "file") throw new Error(`${name} is a folder and cannot be replaced.`);
    setConflictPath(joinFilePath(path, name));
    const decision = await new Promise<"replace" | "skip" | "cancel">(resolve => {
      resolveConflict.current = resolve;
    });
    resolveConflict.current = undefined;
    setConflictPath("");
    if (decision === "cancel") throw new Error("Transfer cancelled. Earlier files may have completed.");
    return decision === "replace" ? { overwrite: true, destination_identity: existing.identity } : null;
  }

  async function paste() {
    if (!clipboard || !canPaste) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      let count = 0;
      for (const entry of clipboard.entries) {
        const replace = await replacement(entry.name);
        if (!replace) continue;
        await sendFileReq({
          operation: clipboard.move ? "move" : "copy",
          path: joinFilePath(clipboard.path, entry.name),
          destination: joinFilePath(path, entry.name),
          identity: entry.identity,
          expected_revision: clipboard.revision,
          ...replace,
        });
        count++;
      }
      if (clipboard.move) setClipboard(undefined);
      setNotice(`${clipboard.move ? "Moved" : "Copied"} ${count} item${count === 1 ? "" : "s"}.`);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
      setRefreshTick(n => n + 1);
    }
  }

  async function openEntry(entry: AppFile) {
    if (entry.type === "directory") {
      setPath(joinFilePath(path, entry.name));
      setQuery("");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const targetPath = joinFilePath(path, entry.name);
      const res = await sendFileReq({ operation: "read", path: targetPath });
      const text = textFile(res.content);
      setEditor({
        path: targetPath,
        text,
        original: text,
        ending: fileLineEnding(text),
        identity: res.identity,
      });
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  async function downloadEntry(entry: AppFile) {
    setBusy(true);
    setError("");
    try {
      const res = await sendFileReq({
        operation: "download",
        path: joinFilePath(path, entry.name),
      });
      const url = URL.createObjectURL(new Blob([decodeFile(res.content)]));
      const a = document.createElement("a");
      a.href = url;
      a.download = entry.name;
      a.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  async function handleUpload(files: File[]) {
    if (!canWrite || busy || !volume || !files.length) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      let count = 0;
      for (const file of files) {
        if (!fileNameValid(file.name) || file.size > fileLimit) {
          throw new Error(`${file.name}: must have a valid name and be at most 256 KiB.`);
        }
        const replace = await replacement(file.name);
        if (!replace) continue;
        const bytes = new Uint8Array(await file.arrayBuffer());
        await sendFileReq({
          operation: "upload",
          path: joinFilePath(path, file.name),
          content: encodeFile(bytes),
          ...replace,
        });
        count++;
      }
      setNotice(`Uploaded ${count} file${count === 1 ? "" : "s"}.`);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
      setRefreshTick(n => n + 1);
    }
  }

  async function submitNewOrRename() {
    if (!newDialog || !fileNameValid(nameInput)) return;
    setBusy(true);
    setError("");
    try {
      const target = joinFilePath(path, nameInput);
      if (newDialog.kind === "folder") {
        await sendFileReq({ operation: "mkdir", path: target });
        setNotice(`Folder "${nameInput}" created.`);
        setRefreshTick((n) => n + 1);
      } else if (newDialog.kind === "file") {
        setEditor({ path: target, text: "", original: "", ending: "\n" });
      } else if (newDialog.kind === "rename" && newDialog.target) {
        await sendFileReq({
          operation: "rename",
          path: joinFilePath(path, newDialog.target.name),
          identity: newDialog.target.identity,
          destination: target,
        });
        setNotice(`Renamed to "${nameInput}".`);
        setRefreshTick((n) => n + 1);
      }
      setNewDialog(null);
      setNameInput("");
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  async function saveEditor() {
    if (!editor || !canWrite || busy) return;
    setBusy(true);
    setError("");
    try {
      const bytes = new TextEncoder().encode(editor.text);
      if (bytes.length > fileLimit) throw new Error("Text must be at most 256 KiB.");
      const res = await sendFileReq({
        operation: "write",
        path: editor.path,
        content: encodeFile(bytes),
        ...(editor.identity ? { overwrite: true, destination_identity: editor.identity } : {}),
      });
      setEditor({ ...editor, original: editor.text, identity: res.identity });
      setNotice(`Saved ${editor.path}.`);
      setRefreshTick((n) => n + 1);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  async function confirmDeleteFile() {
    if (!deleteTarget) return;
    setBusy(true);
    setError("");
    try {
      await sendFileReq({
        operation: "delete",
        path: joinFilePath(path, deleteTarget.name),
        identity: deleteTarget.identity,
      });
      setNotice(`Deleted "${deleteTarget.name}".`);
      setDeleteTarget(null);
      setRefreshTick((n) => n + 1);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  const segments = path.split("/").filter(Boolean);

  return (
    <Stack gap="sm" onDragOver={event => {
      if (event.dataTransfer.types.includes("Files")) event.preventDefault();
    }} onDrop={event => {
      if (!event.dataTransfer.types.includes("Files")) return;
      event.preventDefault();
      if (Array.from(event.dataTransfer.items).some(item => item.webkitGetAsEntry?.()?.isDirectory)) {
        setError("Upload individual files. Folder uploads are unavailable.");
        return;
      }
      void handleUpload(Array.from(event.dataTransfer.files));
    }}>
      {!canWrite && (
        <InlineAlert tone="info">
          <Text size="xs">Read-only access: {refusal("change application files")}</Text>
        </InlineAlert>
      )}
      {error && (
        <InlineAlert
          tone="error"
          withCloseButton
          onClose={() => setError("")}
        >
          {error}
        </InlineAlert>
      )}
      {notice && (
        <InlineAlert
          tone="ok"
          withCloseButton
          onClose={() => setNotice("")}
        >
          <Text size="xs">{notice}</Text>
        </InlineAlert>
      )}

      {volumes.length === 0 && !loading ? (
        <EmptyOrStaleState
          variant="empty"
          compact
          title="No persistent folders"
          description="This application declares no persistent volumes to browse."
        />
      ) : (
        <>
          {/* Volume selector + toolbar */}
          <Group justify="space-between" wrap="wrap" gap="xs">
            <Group gap={6} wrap="wrap">
              {volumes.map((v) => (
                <Button
                  key={v}
                  size="compact-xs"
                  variant={v === volume ? "filled" : "default"}
                  color={v === volume ? "nexBlue" : "gray"}
                  leftSection={<IconFolder size={14} />}
                  onClick={() => {
                    setVolume(v);
                    setPath("");
                  }}
                >
                  {volumeLabel(v)}
                </Button>
              ))}
            </Group>

            <Group gap={6}>
              {canWrite && Boolean(chosen.length || clipboard) && (
                <>
                  <Button size="compact-xs" variant="default" disabled={busy || !chosen.length}
                    onClick={() => setClipboard({ volume, path, revision, entries: chosen, move: false })}>Copy</Button>
                  <Button size="compact-xs" variant="default" disabled={busy || !chosen.length}
                    onClick={() => setClipboard({ volume, path, revision, entries: chosen, move: true })}>Cut</Button>
                  <Button size="compact-xs" variant="default" disabled={!canPaste}
                    onClick={() => void paste()}>Paste{clipboard ? ` (${clipboard.entries.length})` : ""}</Button>
                </>
              )}
              <FileButton multiple onChange={handleUpload}>
                {(props) => (
                  <Button
                    {...props}
                    size="compact-xs"
                    color="nexBlue"
                    disabled={!canWrite || busy || !volume}
                    leftSection={<IconUpload size={14} />}
                  >
                    Upload
                  </Button>
                )}
              </FileButton>
              <Button
                size="compact-xs"
                variant="default"
                disabled={!canWrite || busy || !volume}
                leftSection={<IconFolderNew size={14} />}
                onClick={() => {
                  setNameInput("");
                  setNewDialog({ kind: "folder" });
                }}
              >
                New folder
              </Button>
              <Button
                size="compact-xs"
                variant="default"
                disabled={!canWrite || busy || !volume}
                leftSection={<IconFileNew size={14} />}
                onClick={() => {
                  setNameInput("");
                  setNewDialog({ kind: "file" });
                }}
              >
                New file
              </Button>
              <ActionIcon
                size="sm"
                variant="subtle"
                aria-label="Refresh folder"
                loading={loading}
                onClick={() => setRefreshTick((n) => n + 1)}
              >
                <IconRefresh size={18} aria-hidden="true" />
              </ActionIcon>
            </Group>
          </Group>

          {/* Path breadcrumbs & filters */}
          <Group justify="space-between" wrap="wrap" gap="xs">
            <Group gap="xs">
              <ActionIcon
                size="sm"
                variant="subtle"
                aria-label="Up one folder"
                disabled={!path || loading}
                onClick={() => setPath(segments.slice(0, -1).join("/"))}
              >
                <IconArrowUp size={16} aria-hidden="true" />
              </ActionIcon>
              <Breadcrumbs fz="xs">
                <Anchor component="button" type="button" size="xs" onClick={() => setPath("")}>
                  {volumeLabel(volume) || "/"}
                </Anchor>
                {segments.map((seg, idx) => (
                  <Anchor
                    key={idx}
                    component="button"
                    type="button"
                    size="xs"
                    onClick={() => setPath(segments.slice(0, idx + 1).join("/"))}
                  >
                    {seg}
                  </Anchor>
                ))}
              </Breadcrumbs>
            </Group>

            <Group gap="xs" wrap="wrap">
              <TextInput
                size="xs"
                aria-label="Filter files"
                w={{ base: "100%", xs: 150 }}
                maw="100%"
                placeholder="Filter…"
                value={query}
                onChange={(e) => setQuery(e.currentTarget.value)}
              />
              <Select
                size="xs"
                aria-label="Sort files by"
                w={{ base: "100%", xs: 105 }}
                maw="100%"
                value={sortBy}
                data={[
                  { value: "name", label: "Name" },
                  { value: "size", label: "Size" },
                  { value: "modified", label: "Modified" },
                ]}
                onChange={(v) => v && setSortBy(v)}
              />
              <Checkbox
                size="xs"
                label="Hidden"
                checked={showHidden}
                onChange={(e) => setShowHidden(e.currentTarget.checked)}
              />
            </Group>
          </Group>

          {loading ? (
            <Group justify="center" py="lg">
              <Loader size="sm" color="nexBlue" />
              <Text size="xs" c="dimmed">
                Reading folder…
              </Text>
            </Group>
          ) : shown.length === 0 ? (
            <EmptyOrStaleState
              variant="empty"
              compact
              title={query ? "No matching files" : "Folder is empty"}
              description="Upload configuration files (up to 256 KiB) or create a new text file."
            />
          ) : (
            <Table.ScrollContainer minWidth={480}>
              <Table className="nex-table" highlightOnHover>
                <Table.Thead>
                  <Table.Tr>
                    {canWrite && <Table.Th />}
                    <Table.Th>Name</Table.Th>
                    <Table.Th>Size</Table.Th>
                    <Table.Th>Modified</Table.Th>
                    <Table.Th ta="right">Actions</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {shown.map((e) => (
                    <Table.Tr key={e.name}>
                      {canWrite && <Table.Td><Checkbox size="xs" aria-label={`Select ${e.name}`}
                        checked={selection.includes(e.identity)} disabled={busy}
                        onChange={event => setSelection(event.currentTarget.checked
                          ? [...selection, e.identity] : selection.filter(id => id !== e.identity))} /></Table.Td>}
                      <Table.Td>
                        <Button
                          size="compact-xs"
                          variant="subtle"
                          color={e.type === "directory" ? "nexBlue" : "gray"}
                          leftSection={
                            e.type === "directory" ? <IconFolder size={14} /> : <IconFile size={14} />
                          }
                          onClick={() => void openEntry(e)}
                        >
                          {e.name}
                        </Button>
                      </Table.Td>
                      <Table.Td>
                        <Text size="xs" c="dimmed">
                          {e.type === "directory" ? "Folder" : formatBytes(e.size)}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        <Text size="xs" c="dimmed">
                          {e.modified ? relativeTime(e.modified) : "-"}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        <Group gap={4} justify="flex-end" wrap="nowrap">
                          {e.type === "file" && (
                            <Tooltip label="Download" withArrow>
                              <ActionIcon
                                size="sm"
                                variant="subtle"
                                color="gray"
                                disabled={busy}
                                aria-label={`Download ${e.name}`}
                                onClick={() => void downloadEntry(e)}
                              >
                                <IconDownload size={14} aria-hidden="true" />
                              </ActionIcon>
                            </Tooltip>
                          )}
                          {canWrite && (
                            <>
                              <Tooltip label="Rename" withArrow>
                                <ActionIcon
                                  size="sm"
                                  variant="subtle"
                                  color="gray"
                                  disabled={busy}
                                  aria-label={`Rename ${e.name}`}
                                  onClick={() => {
                                    setNameInput(e.name);
                                    setNewDialog({ kind: "rename", target: e });
                                  }}
                                >
                                  <IconEdit size={14} aria-hidden="true" />
                                </ActionIcon>
                              </Tooltip>
                              <Tooltip label="Delete" withArrow>
                                <ActionIcon
                                  size="sm"
                                  variant="subtle"
                                  color="red"
                                  disabled={busy}
                                  aria-label={`Delete ${e.name}`}
                                  onClick={() => setDeleteTarget(e)}
                                >
                                  <IconDelete size={14} aria-hidden="true" />
                                </ActionIcon>
                              </Tooltip>
                            </>
                          )}
                        </Group>
                      </Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </Table.ScrollContainer>
          )}
        </>
      )}

      <ConfirmModal
        opened={!!conflictPath}
        onClose={() => resolveConflict.current?.("cancel")}
        onConfirm={() => resolveConflict.current?.("replace")}
        title="Replace existing file?"
        description="The current file contents will be permanently replaced."
        targetName={conflictPath}
        confirmLabel="Replace file"
        cancelLabel="Cancel transfer"
      >
        <Button size="xs" variant="subtle" onClick={() => resolveConflict.current?.("skip")}>Skip file</Button>
      </ConfirmModal>

      {/* New folder / file / rename modal */}
      <Modal
        opened={Boolean(newDialog)}
        onClose={() => setNewDialog(null)}
        centered
        size="sm"
        radius="md"
        title={
          newDialog?.kind === "folder"
            ? "Create folder"
            : newDialog?.kind === "file"
              ? "Create text file"
              : "Rename item"
        }
      >
        <Stack gap="sm">
          <TextInput
            label="Name"
            autoFocus
            value={nameInput}
            onChange={(e) => setNameInput(e.currentTarget.value)}
            error={
              nameInput && !fileNameValid(nameInput)
                ? "Enter a valid name without slashes or dot paths."
                : undefined
            }
          />
          <Group justify="flex-end" gap="xs">
            <Button size="xs" variant="default" onClick={() => setNewDialog(null)}>
              Cancel
            </Button>
            <Button
              size="xs"
              color="nexBlue"
              loading={busy}
              disabled={!fileNameValid(nameInput)}
              onClick={() => void submitNewOrRename()}
            >
              {newDialog?.kind === "file" ? "Open editor" : "Confirm"}
            </Button>
          </Group>
        </Stack>
      </Modal>

      {/* UTF-8 Text File Editor Modal */}
      <Modal
        opened={Boolean(editor)}
        onClose={closeEditor}
        closeOnEscape={!busy}
        closeOnClickOutside={!busy}
        centered
        size="xl"
        radius="md"
        title={
          <Group gap="xs">
            <IconLogs size={16} />
            <Text size="sm" fw={700} ff="monospace">
              {editor?.path}
            </Text>
            {editor && editor.text !== editor.original && (
              <Badge size="xs" color="orange" variant="light">
                Unsaved
              </Badge>
            )}
          </Group>
        }
      >
        {editor && (
          <Stack gap="sm">
            <Textarea
              aria-label={`Contents of ${editor.path}`}
              minRows={16}
              maxRows={24}
              autosize
              readOnly={!canWrite || busy}
              spellCheck={false}
              styles={{ input: { fontFamily: "var(--mantine-font-family-monospace)", fontSize: 12 } }}
              value={editor.text}
              onKeyDown={event => {
                if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "s") {
                  event.preventDefault();
                  if (!editor.identity || editor.text !== editor.original) void saveEditor();
                }
              }}
              onChange={(e) =>
                setEditor({
                  ...editor,
                  text: fileTextWithLineEnding(e.currentTarget.value, editor.ending),
                })
              }
            />
            <Group justify="space-between" align="center" wrap="wrap" gap="xs">
              <Text size="xs" c="dimmed">
                {new TextEncoder().encode(editor.text).length.toLocaleString()} / 262,144 bytes ·
                UTF-8
              </Text>
              <Group gap="xs">
                <Button size="xs" variant="default" disabled={busy} onClick={closeEditor}>
                  Close
                </Button>
                {canWrite && (
                  <Button
                    size="xs"
                    color="nexBlue"
                    loading={busy}
                    disabled={Boolean(editor.identity) && editor.text === editor.original}
                    onClick={() => void saveEditor()}
                  >
                    {editor.identity ? "Save changes" : "Create file"}
                  </Button>
                )}
              </Group>
            </Group>
          </Stack>
        )}
      </Modal>

      {/* Delete file confirmation */}
      {deleteTarget && (
        <ConfirmModal
          opened={Boolean(deleteTarget)}
          onClose={() => setDeleteTarget(null)}
          onConfirm={confirmDeleteFile}
          title={`Delete ${deleteTarget.name}?`}
          description={`Permanently deletes "${deleteTarget.name}" from ${volume}/${path || ""}. Folders must be empty. There is no undo.`}
          targetName={deleteTarget.name}
          confirmLabel="Delete permanently"
          confirmColor="red"
          busy={busy}
        />
      )}
    </Stack>
  );
}

// Process listings (GET hosts/{id}/apps/processes?task=) require app.console.

function AppProcessesPanel({
  api,
  copies,
  reportBlock,
  hosts,
  canConsole,
  hostName,
}: {
  reportBlock: string;
  api: ShellContext["api"];
  copies: AppCopy[];
  hosts: Host[];
  canConsole: boolean;
  hostName: (id: string) => string;
}) {
  const apiRef = useRef(api);
  apiRef.current = api;

  const [selectedTask, setSelectedTask] = useState("");
  const [data, setData] = useState<AppProcesses | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const labels = useMemo(() => copyLabels(copies, hostName), [copies, hostName]);
  const chosen = copies.find((c) => c.task === selectedTask) ?? copies[0];
  const host = chosen ? hosts.find((h) => h.id === chosen.host_id) : undefined;
  const hostProblem = !chosen
    ? ""
    : !host || host.revoked || host.connection !== "fresh"
      ? `${hostName(chosen.host_id)} is not reporting now, so processes cannot be read.`
      : "";

  const chosenHostID = chosen?.host_id ?? "";
  const chosenTask = chosen?.task ?? "";

  useEffect(() => {
    setData(null);
    setError("");
    if (!canConsole || reportBlock || !chosenHostID || !chosenTask || hostProblem) return;
    let stopped = false;
    const abort = new AbortController();
    const path = `hosts/${encodeURIComponent(chosenHostID)}/apps/processes?task=${encodeURIComponent(chosenTask)}`;

    const fetchProcs = async () => {
      if (stopped || document.visibilityState !== "visible") return;
      setLoading(true);
      try {
        const res = await apiRef.current<AppProcesses>(
          path,
          "GET",
          undefined,
          undefined,
          undefined,
          abort.signal
        );
        if (!stopped) {
          setData({ ...res, processes: res.processes ?? [] });
          setError("");
        }
      } catch (e) {
        if (!stopped) setError(errorText(e));
      } finally {
        if (!stopped) setLoading(false);
      }
    };

    void fetchProcs();
    const timer = window.setInterval(() => void fetchProcs(), 5000);
    return () => {
      stopped = true;
      abort.abort();
      window.clearInterval(timer);
    };
  }, [canConsole, reportBlock, chosenHostID, chosenTask, hostProblem]);

  if (!canConsole) {
    return (
      <EmptyOrStaleState
        variant="stale"
        title="Permission required"
        description="Command lines can include sensitive arguments, so listing container processes requires the Application shell (app.console) permission."
      />
    );
  }

  if (reportBlock) {
    return <EmptyOrStaleState variant="stale" title="Processes unavailable" description={reportBlock} />;
  }

  if (!chosen) {
    return (
      <EmptyOrStaleState
        variant="empty"
        compact
        title="No running copies"
        description="Start the application to inspect live container processes."
      />
    );
  }

  if (hostProblem) {
    return <EmptyOrStaleState variant="stale" title="Processes unavailable" description={hostProblem} />;
  }

  return (
    <Stack gap="sm">
      <Group justify="space-between" wrap="wrap" gap="xs">
        {copies.length > 1 ? (
          <Select
            size="xs"
            w={{ base: "100%", xs: 260 }}
            maw="100%"
            label="Container copy"
            value={chosen.task}
            data={copies.map((c, i) => ({ value: c.task, label: labels[i] }))}
            onChange={(v) => v && setSelectedTask(v)}
          />
        ) : (
          <Text size="xs" fw={600}>
            {labels[0]}
          </Text>
        )}
        <Text size="xs" c="dimmed">
          Refreshes every 5 s from host
        </Text>
      </Group>

      {error && (
        <InlineAlert tone="error">
          {error}
        </InlineAlert>
      )}

      {!data && loading ? (
        <Group justify="center" py="md">
          <Loader size="sm" color="nexBlue" />
          <Text size="xs" c="dimmed">
            Querying host processes…
          </Text>
        </Group>
      ) : data && data.processes.length === 0 ? (
        <EmptyOrStaleState
          variant="empty"
          compact
          title="No processes reported"
          description="This container copy is not reporting any active processes right now."
        />
      ) : (
        data && (
          <ScrollArea>
            <Table className="nex-table" highlightOnHover>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>PID</Table.Th>
                  <Table.Th>UID</Table.Th>
                  <Table.Th>CPU</Table.Th>
                  <Table.Th>Memory</Table.Th>
                  <Table.Th>Runtime</Table.Th>
                  <Table.Th>Command</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {data.processes.map((p) => (
                  <Table.Tr key={p.pid}>
                    <Table.Td>
                      <Code fz="xs">{p.pid}</Code>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs">{p.uid}</Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs">{formatPercent(p.cpu_percent)}</Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs">{formatBytes(p.memory_bytes)}</Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs">{formatDurationSeconds(p.elapsed_seconds)}</Text>
                    </Table.Td>
                    <Table.Td>
                      <Group gap={6} wrap="nowrap">
                        <Text
                          size="xs"
                          ff="monospace"
                          maw={260}
                          truncate
                          title={p.command}
                        >
                          {p.command}
                        </Text>
                        <CopyButton value={p.command}>
                          {({ copied, copy }) => (
                            <ActionIcon
                              size="xs"
                              variant="subtle"
                              color={copied ? "teal" : "gray"}
                              aria-label="Copy command"
                              onClick={copy}
                            >
                              {copied ? (
                                <IconSuccess size={14} aria-hidden="true" />
                              ) : (
                                <IconCopy size={14} aria-hidden="true" />
                              )}
                            </ActionIcon>
                          )}
                        </CopyButton>
                      </Group>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </ScrollArea>
        )
      )}
    </Stack>
  );
}

// Settings and PCI/USB passthrough

function AppHardwareSettingsPanel({
  api,
  clusterID,
  app,
  report,
  form,
  hosts,
  master,
  stale,
  canManage,
  hostName,
  onEdit,
  onNotify,
  onSoon,
}: {
  api: ShellContext["api"];
  clusterID: string;
  app: AppStatus;
  report: AppsReport;
  form: AppForm | null;
  hosts: Host[];
  master?: Host;
  stale: boolean;
  canManage: boolean;
  hostName: (id: string) => string;
  onEdit: () => void;
  onNotify: ControllerPageProps["onNotify"];
  onSoon: () => void;
}) {
  const apiRef = useRef(api);
  apiRef.current = api;

  const s = app.application.settings;
  const savedHardware = s.hardware ?? [];
  const enabledHosts = useMemo(
    () => hosts.filter((h) => report.hosts.some((r) => r.host_id === h.id && r.enabled)),
    [hosts, report.hosts]
  );

  const serviceList = useMemo(
    () => [...new Set([...(form?.services ?? []), ...savedHardware.map((h) => h.service)])],
    [form?.services, savedHardware]
  );

  const [draft, setDraft] = useState<AppHardware[] | null>(null);
  const [selectedService, setSelectedService] = useState("");
  const [chosenHostBySvc, setChosenHostBySvc] = useState<Record<string, string>>({});
  const [hwReport, setHwReport] = useState<HostHardwareResponse | null>(null);
  const [hwLoading, setHwLoading] = useState(false);
  const [hwError, setHwError] = useState("");
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState("");

  const activeService = serviceList.includes(selectedService)
    ? selectedService
    : serviceList[0] ?? "";
  const currentHardware = draft ?? savedHardware;
  const serviceEntry = currentHardware.find((e) => e.service === activeService);
  const deviceHostID =
    serviceEntry?.host_id ||
    chosenHostBySvc[activeService] ||
    currentHost(app) ||
    app.hosts?.[0] ||
    enabledHosts[0]?.id ||
    "";
  const deviceHost = hosts.find((h) => h.id === deviceHostID);
  const hwSupported = Boolean(
    master?.capabilities?.includes(APP_HARDWARE_CAPABILITY) &&
      deviceHost?.capabilities?.includes(APP_HARDWARE_CAPABILITY)
  );

  // Fetch host hardware inventory for the chosen device host
  useEffect(() => {
    setHwReport(null);
    setHwError("");
    if (
      !deviceHost ||
      stale ||
      deviceHost.revoked ||
      deviceHost.connection !== "fresh"
    ) {
      return;
    }
    let active = true;
    setHwLoading(true);
    apiRef.current<HostHardwareResponse>(`hosts/${encodeURIComponent(deviceHost.id)}/hardware`)
      .then((res) => {
        if (active) setHwReport(res);
      })
      .catch((e) => {
        if (active) setHwError(errorText(e));
      })
      .finally(() => {
        if (active) setHwLoading(false);
      });
    return () => {
      active = false;
    };
  }, [deviceHost?.id, deviceHost?.connection, stale]);

  function togglePCI(dev: HostPCIDevice, checked: boolean) {
    if (!activeService || !deviceHostID) return;
    const existing = serviceEntry?.devices ?? [];
    const nextDevices = checked
      ? [
          ...existing.filter((d) => d.address !== dev.address),
          {
            address: dev.address,
            vendor_id: dev.vendor_id,
            device_id: dev.device_id,
            name: [dev.vendor, dev.device].filter(Boolean).join(" ") || dev.address,
          },
        ]
      : existing.filter((d) => d.address !== dev.address);
    const nextEntry: AppHardware = {
      service: activeService,
      host_id: deviceHostID,
      ...(nextDevices.length ? { devices: nextDevices } : {}),
      ...(serviceEntry?.usb_devices?.length ? { usb_devices: serviceEntry.usb_devices } : {}),
    };
    const rest = currentHardware.filter((e) => e.service !== activeService);
    setDraft(
      nextEntry.devices?.length || nextEntry.usb_devices?.length ? [...rest, nextEntry] : rest
    );
  }

  function toggleUSB(dev: HostUSBDevice, checked: boolean) {
    if (!activeService || !deviceHostID) return;
    const existing = serviceEntry?.usb_devices ?? [];
    const matches = (a: NonNullable<AppHardware["usb_devices"]>[number]) =>
      Boolean(
        a.device &&
          a.device.vendor_id === dev.device.vendor_id &&
          a.device.product_id === dev.device.product_id &&
          (!a.device.serial || a.device.serial === dev.device.serial)
      );
    const nextUSB = checked
      ? [
          ...existing.filter((u) => !matches(u)),
          {
            id: crypto.randomUUID(),
            name: dev.name || `${dev.device.vendor_id}:${dev.device.product_id}`,
            device: { ...dev.device },
          },
        ]
      : existing.filter((u) => !matches(u));
    const nextEntry: AppHardware = {
      service: activeService,
      host_id: deviceHostID,
      ...(serviceEntry?.devices?.length ? { devices: serviceEntry.devices } : {}),
      ...(nextUSB.length ? { usb_devices: nextUSB } : {}),
    };
    const rest = currentHardware.filter((e) => e.service !== activeService);
    setDraft(
      nextEntry.devices?.length || nextEntry.usb_devices?.length ? [...rest, nextEntry] : rest
    );
  }

  async function saveHardware() {
    if (!draft) return;
    setSaving(true);
    setSaveError("");
    try {
      // Read full settings from Core describe so saved passwords are never lost
      const freshForm = await apiRef.current<AppForm>(`${appsBase(clusterID)}/describe`, "POST", {
        application_id: app.application.id,
      });
      const sorted = [...draft].sort((a, b) => a.service.localeCompare(b.service));
      const payload = {
        expected_revision: app.application.revision,
        settings: cleanAppSettings({ ...(freshForm.current ?? s), hardware: sorted }),
      };
      const op = await sendApps(
        apiRef.current,
        appBase(clusterID, app.application.id),
        "PATCH",
        payload
      );
      onSoon();
      onNotify(`Hardware passthrough update requested for ${s.name}.`, {
        tone: "info",
        operationID: op || undefined,
      });
      setDraft(null);
    } catch (e) {
      setSaveError(errorText(e));
    } finally {
      setSaving(false);
    }
  }

  const pciList = hwReport?.pci?.devices ?? [];
  const usbList = hwReport?.usb?.devices ?? [];

  return (
    <Stack gap="md">
      {/* Settings Summary Card */}
      <Card className="nex-card" padding="sm" radius="md">
        <Group justify="space-between" mb="xs">
          <Text size="xs" fw={700}>
            Environment &amp; network settings
          </Text>
          {canManage && (
            <Button
              size="compact-xs"
              variant="light"
              color="nexBlue"
              disabled={stale || Boolean(app.application.backup_hold)}
              leftSection={<IconEdit size={14} />}
              onClick={onEdit}
            >
              Edit settings
            </Button>
          )}
        </Group>

        <Stack gap={6}>
          <Group justify="space-between">
            <Text size="xs" c="dimmed">
              Primary network
            </Text>
            <Text size="xs" fw={500}>
              {s.primary_network
                ? networkName(form, s.primary_network, report?.swarm_networks)
                : "Default"}
            </Text>
          </Group>
          <Group justify="space-between">
            <Text size="xs" c="dimmed">
              Host port publishing
            </Text>
            <Text size="xs" fw={500}>
              {/* Unset follows the network's default, which Core reports in the form. */}
              {(s.publish_ports ?? form?.current?.publish_ports) === undefined
                ? "—"
                : (s.publish_ports ?? form?.current?.publish_ports)
                  ? "On"
                  : "Off"}
            </Text>
          </Group>
          {(s.networks ?? []).map((n, idx) => (
            <Group key={idx} justify="space-between">
              <Text size="xs" c="dimmed">
                {networkName(form, n.network_id, report?.swarm_networks)}
              </Text>
              <Text size="xs">{attachmentText(n)}</Text>
            </Group>
          ))}
          {(s.swarm_networks ?? []).map((sn, idx) => {
            const label = networkName(form, sn.network_id, report?.swarm_networks);
            const primaryService =
              form?.primary_service || app.primary_service || form?.services?.[0] || "";
            const isPrimary =
              sn.network_id === s.primary_network &&
              (!sn.service || sn.service === primaryService);
            const details = [
              isPrimary ? "Primary app network" : "Additional app network",
              sn.service ? `service ${sn.service}` : "",
              sn.aliases?.length ? `aliases: ${sn.aliases.join(", ")}` : "",
            ]
              .filter(Boolean)
              .join(" · ");
            return (
              <Group key={`swarm-${idx}`} justify="space-between">
                <Text size="xs" c="dimmed">
                  {label}
                </Text>
                <Text size="xs">{details}</Text>
              </Group>
            );
          })}
          <Group justify="space-between">
            <Text size="xs" c="dimmed">
              Allowed hosts
            </Text>
            <Text size="xs">
              {s.host_ids?.length ? s.host_ids.map(hostName).join(", ") : "Any Host"}
            </Text>
          </Group>
          <Group justify="space-between">
            <Text size="xs" c="dimmed">
              Copies
            </Text>
            <Text size="xs">{s.copies}</Text>
          </Group>
          {redundancyRows(s.redundancy).map(([label, words]) => (
            <Group key={label} justify="space-between" wrap="nowrap" gap="md">
              <Text size="xs" c="dimmed" style={{ flexShrink: 0 }}>
                {label}
              </Text>
              <Text size="xs" ta="right">
                {words}
              </Text>
            </Group>
          ))}
          {form?.fields
            .filter((f) => f.kind !== "storage")
            .map((f) => (
              <Group key={f.variable} justify="space-between" wrap="nowrap">
                <Text size="xs" c="dimmed" truncate>
                  {friendlyFieldLabel(f)}
                </Text>
                <Text size="xs" fw={500} truncate>
                  {f.kind === "password"
                    ? "Set (masked)"
                    : f.kind === "bool"
                      ? s.answers?.[f.variable] === "true"
                        ? "On"
                        : "Off"
                      : s.answers?.[f.variable] || f.default || "-"}
                </Text>
              </Group>
            ))}
        </Stack>
      </Card>

      {/* Hardware Passthrough Editor */}
      <Card className="nex-card" padding="sm" radius="md">
        <Stack gap="sm">
          <Group justify="space-between" align="center">
            <Group gap={6}>
              <IconPassthrough size={15} />
              <Text size="xs" fw={700}>
                GPU, PCI &amp; USB hardware passthrough
              </Text>
            </Group>
            {draft !== null && (
              <Badge size="xs" color="orange" variant="light">
                Unsaved changes
              </Badge>
            )}
          </Group>

          {!canManage && (
            <InlineAlert tone="info">
              <Text size="xs">{refusal("change application hardware")}</Text>
            </InlineAlert>
          )}
          {!hwSupported && (
            <InlineAlert tone="warn">
              <Text size="xs">
                The application runtime on the cluster master or the device host cannot pass
                hardware through to applications.
              </Text>
            </InlineAlert>
          )}
          {currentHardware.length > 0 && s.copies !== 1 && (
            <InlineAlert tone="warn">
              <Text size="xs">
                Hardware passthrough requires the application to run 1 copy.
              </Text>
            </InlineAlert>
          )}

          <SimpleGrid cols={{ base: 1, sm: serviceList.length > 1 ? 2 : 1 }} spacing="xs">
            {serviceList.length > 1 && (
              <Select
                size="xs"
                label="Service"
                value={activeService}
                data={serviceList}
                onChange={(v) => v && setSelectedService(v)}
              />
            )}
            <Select
              size="xs"
              label="Device host"
              value={deviceHostID}
              disabled={!canManage || stale}
              data={enabledHosts.map((h) => ({ value: h.id, label: h.hostname }))}
              onChange={(val) => {
                if (!val) return;
                setChosenHostBySvc((prev) => ({ ...prev, [activeService]: val }));
                setDraft(currentHardware.filter((e) => e.service !== activeService));
              }}
            />
          </SimpleGrid>

          {hwError && (
            <InlineAlert tone="error">
              {hwError}
            </InlineAlert>
          )}
          {saveError && (
            <InlineAlert tone="error">
              {saveError}
            </InlineAlert>
          )}

          {hwLoading ? (
            <Group gap="xs" py="sm">
              <Loader size="xs" color="nexBlue" />
              <Text size="xs" c="dimmed">
                Reading host PCI &amp; USB inventory…
              </Text>
            </Group>
          ) : (
            <Stack gap="sm">
              <Box>
                <Text size="xs" fw={600} mb={4}>
                  PCI / GPU devices ({serviceEntry?.devices?.length ?? 0} assigned)
                </Text>
                {pciList.length === 0 ? (
                  <Text size="xs" c="dimmed">
                    No PCI devices reported on this host.
                  </Text>
                ) : (
                  <Stack gap={4}>
                    {pciList
                      .filter(
                        (d) =>
                          d.application_assignable ||
                          serviceEntry?.devices?.some((x) => x.address === d.address)
                      )
                      .map((d) => {
                        const checked =
                          serviceEntry?.devices?.some((x) => x.address === d.address) ?? false;
                        const inUseByOther = Boolean(
                          d.assigned_vm_id ||
                            (d.assigned_application_id &&
                              (d.assigned_application_id !== app.application.id ||
                                d.assigned_application_service !== activeService))
                        );
                        return (
                          <Checkbox
                            key={d.address}
                            size="xs"
                            checked={checked}
                            disabled={
                              !canManage ||
                              stale ||
                              !hwSupported ||
                              (inUseByOther && !checked)
                            }
                            onChange={(e) => togglePCI(d, e.currentTarget.checked)}
                            label={`${d.vendor} ${d.device} (${d.address})${
                              inUseByOther ? " · In use" : ""
                            }`}
                          />
                        );
                      })}
                  </Stack>
                )}
              </Box>

              <Divider />

              <Box>
                <Text size="xs" fw={600} mb={4}>
                  USB devices ({serviceEntry?.usb_devices?.length ?? 0} assigned)
                </Text>
                {usbList.length === 0 ? (
                  <Text size="xs" c="dimmed">
                    No assignable USB devices reported on this host.
                  </Text>
                ) : (
                  <Stack gap={4}>
                    {usbList
                      .filter(
                        (u) =>
                          u.assignable ||
                          serviceEntry?.usb_devices?.some(
                            (x) =>
                              x.device?.vendor_id === u.device.vendor_id &&
                              x.device?.product_id === u.device.product_id
                          )
                      )
                      .map((u, idx) => {
                        const checked =
                          serviceEntry?.usb_devices?.some(
                            (x) =>
                              x.device?.vendor_id === u.device.vendor_id &&
                              x.device?.product_id === u.device.product_id
                          ) ?? false;
                        return (
                          <Checkbox
                            key={`${u.device.vendor_id}:${u.device.product_id}:${idx}`}
                            size="xs"
                            checked={checked}
                            disabled={!canManage || stale || !hwSupported || (!u.assignable && !checked)}
                            onChange={(e) => toggleUSB(u, e.currentTarget.checked)}
                            label={`${u.name || "USB device"} (${u.device.vendor_id}:${u.device.product_id})`}
                          />
                        );
                      })}
                  </Stack>
                )}
              </Box>
            </Stack>
          )}

          {draft !== null && (
            <Group justify="flex-end" gap="xs">
              <Button
                size="xs"
                variant="default"
                disabled={saving}
                onClick={() => {
                  setDraft(null);
                  setSaveError("");
                }}
              >
                Discard
              </Button>
              <Button
                size="xs"
                color="nexBlue"
                loading={saving}
                disabled={saving || stale || !hwSupported || (draft.length > 0 && s.copies !== 1)}
                onClick={() => void saveHardware()}
              >
                Save hardware
              </Button>
            </Group>
          )}
        </Stack>
      </Card>
    </Stack>
  );
}

// Backups and restores

export function AppBackupsPanel({
  refreshVersion,
  api,
  cluster,
  app,
  access,
  place,
  stale,
  form,
  hostName,
  onNotify,
  onSoon,
}: {
  refreshVersion?: number;
  api: ShellContext["api"];
  cluster?: Cluster;
  app: AppStatus;
  access: ShellContext["access"];
  place: ReturnType<typeof clusterPlace>;
  stale: boolean;
  form: AppForm | null;
  hostName: (id: string) => string;
  onNotify: ControllerPageProps["onNotify"];
  onSoon: () => void;
}) {
  const apiRef = useRef(api);
  apiRef.current = api;

  const clusterID = cluster?.id ?? "";
  const canReadHistory = allows(access, "config.read", place);
  const canBrowseCatalog = allows(access, "backup.configure", place);
  const canReadApp = allows(access, "app.read", place);
  const canRunBackup = allows(access, "backup.run", place) && canReadApp;
  const canRestoreOverwrite = canBrowseCatalog && canReadApp && allows(access, "restore.overwrite", place);
  const appID = app.application.id;
  const appReady = Boolean(clusterID) && !stale && !app.application.backup_hold;

  const [repos, setRepos] = useState<BackupRepository[]>([]);
  // null until Core has answered: a failed read must not look like an empty list.
  const [runs, setRuns] = useState<BackupRun[] | null>(null);
  const [points, setPoints] = useState<BackupRecoveryPoint[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [refreshTick, setRefreshTick] = useState(0);

  const [backupOpen, setBackupOpen] = useState(false);
  const [backupRepos, setBackupRepos] = useState<BackupRepository[] | null>(null);
  const [backupJob, setBackupJob] = useState<BackupPolicy | null>(null);
  const [folders, setFolders] = useState<AppBackupFolder[] | null>(null);
  const [ticks, setTicks] = useState<Record<string, boolean>>({});
  const [selectedRepo, setSelectedRepo] = useState("");
  const [consistency, setConsistency] = useState("crash");
  const [backupBusy, setBackupBusy] = useState(false);
  const [backupError, setBackupError] = useState("");
  const [backupAttempt, setBackupAttempt] = useState(0);

  const [restorePoint, setRestorePoint] = useState<BackupRecoveryPoint | null>(null);
  const [restorePreview, setRestorePreview] = useState<{ key: string; plan?: AppBackupPoint; error?: string } | null>(null);
  const [restoreAttempt, setRestoreAttempt] = useState(0);
  const [restoreBusy, setRestoreBusy] = useState(false);
  const [restoreError, setRestoreError] = useState("");
  const previewKey = JSON.stringify([
    clusterID, appID, app.application.revision, restorePoint?.repository_id, restorePoint?.id, restoreAttempt,
  ]);
  const preview = restorePreview?.key === previewKey ? restorePreview : null;
  const restoreReady = appReady && canRestoreOverwrite && Boolean(preview?.plan && !preview.plan.refusal);

  useEffect(() => {
    if (!clusterID) return;
    const reads = new AbortController();
    const base = `clusters/${encodeURIComponent(clusterID)}`;
    const get = <T,>(path: string) => apiRef.current<T>(path, "GET", undefined, undefined, undefined, reads.signal);
    const readRuns = async () => {
      const path = `${base}/backup-runs?app_id=${encodeURIComponent(appID)}`;
      return collectBackupPageItems(await get<BackupRunPage>(path), (cursor, generation) =>
        get<BackupRunPage>(pageURL(path, cursor, generation))
      );
    };

    // A failed read leaves its rows as they were. A refused one is not a failure.
    let failure = "";
    const show = <T,>(read: Promise<T>, apply: (value: T) => void) =>
      read.then(
        (value) => { if (!reads.signal.aborted) apply(value); },
        (e) => { if (e.status !== 403) failure ||= errorText(e); },
      );
    void Promise.all([
      show(get<BackupRepository[]>(`${base}/backup-repositories`), (list) => setRepos(list ?? [])),
      canReadHistory && show(readRuns(), (list) =>
        setRuns(list.sort((a, b) => b.updated_at.localeCompare(a.updated_at)))
      ),
      canBrowseCatalog && show(loadRecoveryPoints(apiRef.current, clusterID, { app_id: appID }, reads.signal), (list) =>
        setPoints(
          list
            .filter((p) => p.source_kind === "app")
            .sort((a, b) => b.captured_at.localeCompare(a.captured_at))
        )
      ),
    ]).then(() => {
      if (reads.signal.aborted) return;
      setError(failure && `Could not read backups. ${failure}`);
      setLoading(false);
    });

    return () => reads.abort();
  }, [clusterID, appID, canReadHistory, canBrowseCatalog, refreshTick, refreshVersion]);

  useEffect(() => {
    if (!backupOpen || !canRunBackup) return;
    let active = true;
    const base = `clusters/${encodeURIComponent(clusterID)}`;
    Promise.all([
      apiRef.current<BackupRepository[]>(`${base}/backup-repositories`),
      apiRef.current<BackupPolicy[]>(`${base}/backup-policies`),
      apiRef.current<AppBackupFolder[]>(`${appBase(clusterID, appID)}/backup-folders`),
    ]).then(([repositories, policies, list]) => {
      if (!active) return;
      const available = repositories ?? [];
      const job = (policies ?? []).find((policy) => policy.apps?.some((item) => item.app_id === appID));
      const decisions = job?.apps?.find((item) => item.app_id === appID)?.folders;
      setBackupJob(job ?? null);
      setBackupRepos(available);
      setSelectedRepo(job?.repository_id ?? (available.length === 1 ? available[0].id : ""));
      setTicks(backUpNowTicks(list ?? [], decisions));
      setFolders(list ?? []);
    }).catch((e) => {
      if (active) setBackupError(errorText(e));
    });
    return () => { active = false; };
  }, [backupOpen, canRunBackup, clusterID, appID, backupAttempt]);

  useEffect(() => {
    if (!restorePoint || !appReady || !canRestoreOverwrite) {
      setRestorePreview(null);
      return;
    }
    const read = new AbortController();
    void apiRef.current<AppBackupPoint>(`${appsBase(clusterID)}/backup-point`, "POST", {
      repository_id: restorePoint.repository_id,
      recovery_point_id: restorePoint.id,
      application_id: appID,
    }, undefined, undefined, read.signal).then((plan) => {
      if (read.signal.aborted) return;
      setRestorePreview(plan?.application?.id === appID
        ? { key: previewKey, plan }
        : { key: previewKey, error: "Core did not return a restore plan for this application." });
    }).catch((e) => {
      if (!read.signal.aborted) setRestorePreview({ key: previewKey, error: errorText(e) });
    });
    return () => read.abort();
  }, [clusterID, appID, restorePoint, appReady, canRestoreOverwrite, previewKey]);

  function openBackupModal() {
    setBackupError("");
    setBackupRepos(null);
    setBackupJob(null);
    setFolders(null);
    setSelectedRepo("");
    setConsistency("crash");
    setBackupOpen(true);
  }

  const backupReady = appReady && canRunBackup && folders !== null &&
    Boolean(backupRepos?.some((repo) => repo.id === selectedRepo));

  async function submitBackup() {
    if (!backupReady || backupBusy) return;
    setBackupBusy(true);
    setBackupError("");
    try {
      const op = await sendApps(
        apiRef.current,
        `${appBase(clusterID, appID)}/backup`,
        "POST",
        { repository_id: selectedRepo, consistency, folders: ticks }
      );
      onSoon();
      onNotify(`Backup requested for ${app.application.settings.name}.`, {
        tone: "info",
        operationID: op || undefined,
      });
      setBackupOpen(false);
      setRefreshTick((n) => n + 1);
    } catch (e) {
      setBackupError(errorText(e));
    } finally {
      setBackupBusy(false);
    }
  }

  async function confirmRestoreOverApp() {
    if (!restorePoint || !restoreReady || restoreBusy) return;
    setRestoreBusy(true);
    setRestoreError("");
    try {
      const op = await sendApps(
        apiRef.current,
        `clusters/${encodeURIComponent(clusterID)}/app-restore-replace`,
        "POST",
        {
          app_id: appID,
          repository_id: restorePoint.repository_id,
          recovery_point_id: restorePoint.id,
          confirm_replace: true,
        }
      );
      onSoon();
      onNotify(`Restore requested for ${app.application.settings.name}.`, {
        tone: "info",
        operationID: op || undefined,
      });
      setRestorePoint(null);
      setRefreshTick((n) => n + 1);
    } catch (e) {
      setRestoreError(errorText(e));
    } finally {
      setRestoreBusy(false);
    }
  }

  if (!cluster) {
    return (
      <EmptyOrStaleState
        variant="stale"
        title="Application backups unavailable"
        description="This application's cluster is not known to Nex Controller."
      />
    );
  }

  const repoName = (id: string) => repos.find((r) => r.id === id)?.name ?? id;
  const folderLabel = (variable: string) =>
    form?.fields.find((f) => f.variable === variable)?.label ?? variable;

  return (
    <Stack gap="md">
      <Group justify="space-between" wrap="wrap" gap="xs">
        <Group gap="xs">
          <Button
            size="xs"
            color="nexBlue"
            disabled={!canRunBackup || !appReady}
            leftSection={<IconStart size={14} />}
            onClick={openBackupModal}
          >
            Back up now
          </Button>
          <Button
            size="xs"
            variant="default"
            loading={loading}
            leftSection={<IconRefresh size={14} />}
            onClick={() => {
              setLoading(true);
              setRefreshTick((n) => n + 1);
            }}
          >
            Refresh
          </Button>
        </Group>
        <Text size="xs" c="dimmed">
          Core-owned backups (survive Controller replacement)
        </Text>
      </Group>

      {error && (
        <InlineAlert tone="error">
          {error}
        </InlineAlert>
      )}

      {/* Verified Recovery Points */}
      <Card className="nex-card" padding="sm" radius="md">
        <Text size="xs" fw={700} mb="xs">
          Recovery points{points && ` (${points.length})`}
        </Text>
        {!canBrowseCatalog ? (
          <Text size="xs" c="dimmed">
            Configure backups permission (`backup.configure`) is required to browse recovery points.
          </Text>
        ) : !points ? (
          <Text size="xs" c="dimmed">
            {loading ? "Loading recovery points…" : "Recovery points are not available."}
          </Text>
        ) : points.length === 0 ? (
          <Text size="xs" c="dimmed">
            No recovery points recorded for this application yet.
          </Text>
        ) : (
          <Table.ScrollContainer minWidth={480}>
            <Table className="nex-table" highlightOnHover>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Captured</Table.Th>
                  <Table.Th>Repository</Table.Th>
                  <Table.Th>Consistency</Table.Th>
                  <Table.Th>Size</Table.Th>
                  <Table.Th ta="right">Action</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {points.map((p) => (
                  <Table.Tr key={p.id}>
                    <Table.Td>
                      <Text size="xs" fw={600}>
                        {relativeTime(p.captured_at)}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs">{repoName(p.repository_id)}</Text>
                    </Table.Td>
                    <Table.Td>
                      <Badge size="xs" variant="light" color="gray">
                        {captureWords(p.consistency)}
                      </Badge>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs">{formatBytes(p.size_bytes)}</Text>
                    </Table.Td>
                    <Table.Td ta="right">
                      <Button
                        size="compact-xs"
                        variant="light"
                        color="orange"
                        disabled={!canRestoreOverwrite || !appReady}
                        onClick={() => {
                          setRestorePreview(null);
                          setRestoreError("");
                          setRestorePoint(p);
                        }}
                      >
                        Restore…
                      </Button>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        )}
      </Card>

      {/* Recent Backup Runs */}
      <Card className="nex-card" padding="sm" radius="md">
        <Text size="xs" fw={700} mb="xs">
          Recent backup runs{runs && ` (${runs.length})`}
        </Text>
        {!canReadHistory ? (
          <Text size="xs" c="dimmed">
            Read configuration permission (`config.read`) is required to view backup runs.
          </Text>
        ) : !runs ? (
          <Text size="xs" c="dimmed">
            {loading ? "Loading backup runs…" : "Backup runs are not available."}
          </Text>
        ) : runs.length === 0 ? (
          <Text size="xs" c="dimmed">
            No backup runs recorded for this application yet.
          </Text>
        ) : (
          <Table.ScrollContainer minWidth={480}>
            <Table className="nex-table" highlightOnHover>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>When</Table.Th>
                  <Table.Th>Repository</Table.Th>
                  <Table.Th>Status</Table.Th>
                  <Table.Th>Notes</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {runs.slice(0, 15).map((run) => {
                  const r = backupOutcome(run);
                  const res = appRunResult(r);
                  const notes = appRunNotes(r, folderLabel).join(" · ");
                  return (
                    <Table.Tr key={r.operation_id}>
                      <Table.Td>
                        <Text size="xs">{relativeTime(r.updated_at)}</Text>
                      </Table.Td>
                      <Table.Td>
                        <Text size="xs">{repoName(r.repository_id)}</Text>
                      </Table.Td>
                      <Table.Td>
                        <StatusBadge status={r.status} label={res.label} size="xs" />
                      </Table.Td>
                      <Table.Td>
                        <Text size="xs" c="dimmed">
                          {r.error || notes || "-"}
                        </Text>
                      </Table.Td>
                    </Table.Tr>
                  );
                })}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        )}
      </Card>

      {/* Back up now modal */}
      <Modal
        opened={backupOpen}
        onClose={backupBusy ? () => {} : () => setBackupOpen(false)}
        centered
        size="lg"
        radius="md"
        title={`Back up ${app.application.settings.name} now`}
      >
        <Stack gap="md">
          {backupError && (
            <InlineAlert tone="error">
              <Group justify="space-between" align="center" gap="xs" wrap="wrap">
                <Text size="xs">{backupError}</Text>
                {folders === null && (
                  <Button size="compact-xs" variant="subtle" onClick={() => {
                    setBackupError("");
                    setBackupAttempt((n) => n + 1);
                  }}>Retry</Button>
                )}
              </Group>
            </InlineAlert>
          )}
          {backupRepos?.length === 0 ? (
            <InlineAlert tone="warn">
              Register a backup repository in Backups before backing up this application.
            </InlineAlert>
          ) : backupRepos && (
            <Select
              label="Backup repository"
              required
              disabled={backupBusy}
              data={backupRepos.map((r) => ({
                value: r.id,
                label: `${r.name} · ${repositoryTarget(r)}`,
              }))}
              value={selectedRepo}
              onChange={(v) => setSelectedRepo(v ?? "")}
            />
          )}

          <AppCapture value={consistency} disabled={backupBusy} onChange={setConsistency} />

          {backupJob && (
            <Text size="xs" c="dimmed">
              The repository and folder selections start from {backupJob.name}. You can change them for this backup.
            </Text>
          )}
          {folders === null ? !backupError && (
            <Group gap="xs">
              <Loader size="xs" color="nexBlue" />
              <Text size="xs" c="dimmed">
                Reading backup defaults and application folders from Core…
              </Text>
            </Group>
          ) : folders.length > 0 ? (
            <Stack gap="xs">
              <Text size="xs" fw={700}>
                Folders to include
              </Text>
              {folders.map((f) => (
                <Checkbox
                  key={f.variable}
                  size="xs"
                  disabled={backupBusy}
                  checked={Boolean(ticks[f.variable])}
                  onChange={(e) =>
                    setTicks((prev) => ({ ...prev, [f.variable]: e.currentTarget.checked }))
                  }
                  label={`${f.label || f.variable}: ${folderLocation(f, hostName)} (${
                    f.size_unknown ? "Size unknown" : formatBytes(f.size)
                  })`}
                />
              ))}
            </Stack>
          ) : (
            <Text size="xs" c="dimmed">
              This application maps no persistent folders; backup captures its settings only.
            </Text>
          )}

          <Group justify="flex-end" gap="xs">
            <Button
              size="xs"
              variant="default"
              disabled={backupBusy}
              onClick={() => setBackupOpen(false)}
            >
              Cancel
            </Button>
            <Button
              size="xs"
              color="nexBlue"
              loading={backupBusy}
              disabled={!backupReady}
              leftSection={<IconStart size={14} />}
              onClick={() => void submitBackup()}
            >
              Start backup
            </Button>
          </Group>
        </Stack>
      </Modal>

      {/* Restore overwrite confirmation modal */}
      {restorePoint && (
        <ConfirmModal
          opened={Boolean(restorePoint)}
          onClose={() => setRestorePoint(null)}
          onConfirm={confirmRestoreOverApp}
          title={`Restore ${app.application.settings.name} from backup?`}
          description={`Stops ${app.application.settings.name} to restore the recovery point captured ${relativeTime(restorePoint.captured_at)}. Changes made after that backup will be lost in folders marked for replacement.`}
          targetName={app.application.settings.name}
          targetNoun="application"
          confirmLabel="Restore & overwrite"
          confirmColor="red"
          busy={restoreBusy}
          disabled={!restoreReady}
          error={restoreError || undefined}
        >
          {!appReady || !canRestoreOverwrite ? (
            <InlineAlert tone="warn">The restore preview is unavailable for this application.</InlineAlert>
          ) : preview?.error ? (
            <InlineAlert tone="error">
              {preview.error}
              <Button size="compact-xs" variant="subtle" onClick={() => setRestoreAttempt((n) => n + 1)}>
                Retry preview
              </Button>
            </InlineAlert>
          ) : preview?.plan ? (
            <Stack gap="xs">
              {preview.plan.refusal && <InlineAlert tone="error">{preview.plan.refusal}</InlineAlert>}
              {preview.plan.restore?.length ? (
                <Table.ScrollContainer minWidth={420}>
                  <Table>
                    <Table.Thead>
                      <Table.Tr><Table.Th>Folder</Table.Th><Table.Th>Location</Table.Th><Table.Th>What happens</Table.Th></Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {preview.plan.restore.map((folder) => (
                        <Table.Tr key={folder.variable}>
                          <Table.Td>
                            <Text size="xs" fw={600}>{folder.label || folder.variable}</Text>
                            {folder.container_path && <Text size="xs" c="dimmed">{folder.container_path}</Text>}
                          </Table.Td>
                          <Table.Td>{folderLocation(folder, hostName)}</Table.Td>
                          <Table.Td>
                            {restoreActionText(folder)}
                            {folder.kept_on?.length ? (
                              <Text size="xs" c="dimmed">Copies kept on {folder.kept_on.map(hostName).join(", ")} stay there. A later move there replaces them.</Text>
                            ) : null}
                            {folder.kept_on_unknown?.length ? (
                              <Text size="xs" c="dimmed">Core could not check for kept data on {folder.kept_on_unknown.map(hostName).join(", ")}.</Text>
                            ) : null}
                          </Table.Td>
                        </Table.Tr>
                      ))}
                    </Table.Tbody>
                  </Table>
                </Table.ScrollContainer>
              ) : !preview.plan.refusal && <Text size="xs" c="dimmed">It maps no folders.</Text>}
            </Stack>
          ) : (
            <Text size="xs" role="status">Asking the cluster master what the restore would do…</Text>
          )}
        </ConfirmModal>
      )}
    </Stack>
  );
}

// Updates

function AppUpdatesPanel({
  api,
  clusterID,
  app,
  entry,
  canManage,
  changeBlock,
  onOpenUpdate,
  onNotify,
  onSoon,
}: {
  api: ShellContext["api"];
  clusterID: string;
  app: AppStatus;
  entry?: ReturnType<typeof findEntry>;
  canManage: boolean;
  changeBlock: string;
  onOpenUpdate: () => void;
  onNotify: ControllerPageProps["onNotify"];
  onSoon: () => void;
}) {
  const apiRef = useRef(api);
  apiRef.current = api;
  const [ignoring, setIgnoring] = useState(false);
  const [error, setError] = useState("");

  const currentVersion =
    app.application.source.version &&
    app.application.source.version.toLowerCase() !== "latest"
      ? `v${app.application.source.version}`
      : "Current";

  async function ignoreNow() {
    setIgnoring(true);
    setError("");
    try {
      const op = await sendApps(
        apiRef.current,
        appBase(clusterID, app.application.id),
        "PATCH",
        {
          expected_revision: app.application.revision,
          settings: {
            ...app.application.settings,
            [app.update_images ? "ignored_images" : "ignored_update"]: app.update_digest,
          },
        }
      );
      onSoon();
      onNotify(`${app.application.settings.name} will skip this offered update.`, {
        tone: "info",
        operationID: op || undefined,
      });
    } catch (e) {
      setError(errorText(e));
    } finally {
      setIgnoring(false);
    }
  }

  return (
    <Card className="nex-card" padding="md" radius="md">
      <Stack gap="md">
        <Group justify="space-between" align="center">
          <Group gap="xs">
            {app.update_digest ? (
              <IconAppUpdate size={34} aria-hidden="true" />
            ) : (
              <IconProtected size={34} aria-hidden="true" />
            )}
            <Box>
              <Text size="sm" fw={700}>
                {app.update_digest
                  ? app.update_images
                    ? "Newer container image available"
                    : updateLabel(app.update_version)
                  : "Up to date"}
              </Text>
              <Text size="xs" c="dimmed">
                Installed: {currentVersion}
                {app.update_digest && app.update_version && !app.update_images
                  ? ` → Available: v${app.update_version}`
                  : ""}
              </Text>
            </Box>
          </Group>
          <StatusBadge
            status={app.update_digest ? "updating" : "current"}
            label={app.update_digest ? "Update available" : "Current"}
          />
        </Group>

        {entry?.release_notes_url && /^https?:\/\/[^\s]+$/i.test(entry.release_notes_url) && (
          <Anchor
            href={entry.release_notes_url}
            target="_blank"
            rel="noopener noreferrer"
            size="xs"
          >
            View release notes <IconOpenExternal size={14} style={{ verticalAlign: "middle" }} />
          </Anchor>
        )}

        {error && (
          <InlineAlert tone="error">
            {error}
          </InlineAlert>
        )}

        {app.update_digest ? (
          <Group gap="xs">
            <Button
              size="xs"
              color="nexBlue"
              disabled={!canManage || Boolean(changeBlock)}
              leftSection={<IconAppUpdate size={14} aria-hidden="true" />}
              onClick={onOpenUpdate}
            >
              Review &amp; apply update
            </Button>
            <Button
              size="xs"
              variant="default"
              loading={ignoring}
              disabled={!canManage || Boolean(changeBlock) || ignoring}
              onClick={() => void ignoreNow()}
            >
              {app.update_images ? "Ignore this image" : "Ignore this version"}
            </Button>
          </Group>
        ) : (
          <Text size="xs" c="dimmed">
            This application runs the newest version and images reported by the cluster master.
          </Text>
        )}
      </Stack>
    </Card>
  );
}

// Live and historical metrics (GET hosts/:id/apps/:id/stats)

type AppMetricsRange = MonitorRange | "1y";

const APP_METRICS_REFRESH_MS: Partial<Record<AppMetricsRange, number>> = {
  "10m": 10000,
  "24h": 60000,
};

function AppMetricsPanel({
  api,
  app,
  usageAsk,
  usage,
  stale,
  active,
  hostName,
}: {
  api: ShellContext["api"];
  app: AppStatus;
  usageAsk: string[];
  usage: Record<string, HostUsage>;
  stale: boolean;
  active: boolean;
  hostName: (id: string) => string;
}) {
  const apiRef = useRef(api);
  apiRef.current = api;
  const colorScheme = useComputedColorScheme("light", { getInitialValueInEffect: true });
  const isDark = colorScheme === "dark";

  const [range, setRange] = useState<AppMetricsRange>("10m");
  const [scopeHost, setScopeHost] = useState<string>("all");
  const [loaded, setLoaded] = useState<{ history: StatsHistory | null; failed: number } | null>(
    null
  );
  const [loading, setLoading] = useState(false);
  const [tick, setTick] = useState(0);

  const appID = app.application.id;
  const running = app.application.desired === "running";

  // Keep host selector aligned when available hosts change
  const usageAskKey = usageAsk.join(",");
  useEffect(() => {
    if (scopeHost !== "all" && !usageAsk.includes(scopeHost)) {
      setScopeHost("all");
    }
  }, [scopeHost, usageAskKey]);

  const targetHostIDs = useMemo(
    () => (scopeHost === "all" ? usageAsk : usageAsk.filter((id) => id === scopeHost)),
    [scopeHost, usageAskKey]
  );
  const targetHostKey = targetHostIDs.join(",");

  // Fetch GET hosts/:hostID/apps/:appID/stats?range=<range> for chosen hosts and merge via mergeHistories
  useEffect(() => {
    if (!active) return;
    if (targetHostIDs.length === 0) {
      setLoaded({ history: null, failed: 0 });
      setLoading(false);
      return;
    }

    let stopped = false;
    let inFlight = false;
    const abort = new AbortController();

    async function fetchStats(initial: boolean) {
      if (stopped || inFlight) return;
      if (!initial && document.visibilityState !== "visible") return;
      inFlight = true;
      if (initial) setLoading(true);
      try {
        let failed = 0;
        const replies = await Promise.all(
          targetHostIDs.map((hostID) =>
            apiRef
              .current<StatsHistory>(
                `hosts/${encodeURIComponent(hostID)}/apps/${encodeURIComponent(appID)}/stats?range=${range}`,
                "GET",
                undefined,
                undefined,
                undefined,
                abort.signal
              )
              .then(
                (reply): StatsHistory => ({ ...reply, series: reply?.series ?? [] }),
                (err) => {
                  if (abort.signal.aborted) return null;
                  if ((err as { status?: number })?.status !== 404) failed++;
                  return null;
                }
              )
          )
        );
        if (stopped) return;
        const valid = replies.filter((h): h is StatsHistory => h != null);
        const merged = valid.length === 1 ? valid[0] : mergeHistories(valid);
        setLoaded({ history: merged, failed });
      } finally {
        inFlight = false;
        if (!stopped) setLoading(false);
      }
    }

    setLoaded(null);
    void fetchStats(true);

    const pollMs = APP_METRICS_REFRESH_MS[range];
    const timer = pollMs
      ? window.setInterval(() => {
          if (document.visibilityState === "visible") {
            void fetchStats(false);
          }
        }, pollMs)
      : undefined;

    return () => {
      stopped = true;
      abort.abort();
      if (timer !== undefined) window.clearInterval(timer);
    };
  }, [active, appID, targetHostKey, range, tick]);

  // Live per-copy & host-folder usage (filtered to selected host if narrowed)
  const scopedUsage = useMemo(() => {
    if (scopeHost === "all") return usage;
    return usage[scopeHost] ? { [scopeHost]: usage[scopeHost] } : {};
  }, [usage, scopeHost]);

  const { rows: liveRows, volumes: liveVolumes, totals } = useMemo(
    () => appUsage(appStack(appID), scopedUsage),
    [appID, scopedUsage]
  );

  const missingHosts = useMemo(
    () =>
      Object.entries(scopedUsage).flatMap(([hostID, h]) =>
        "problem" in h
          ? [
              {
                hostID,
                why: h.problem === "stale" ? "it is not reporting" : h.message ?? "it could not be read",
              },
            ]
          : []
      ),
    [scopedUsage]
  );

  const omittedCopies = useMemo(
    () =>
      Object.entries(scopedUsage).flatMap(([hostID, h]) =>
        "usage" in h && h.usage.omitted
          ? [`${h.usage.omitted} on ${hostName(hostID)}`]
          : []
      ),
    [scopedUsage]
  );

  const history = loaded?.history ?? null;

  const cpuSeries = useMemo(() => {
    const list = (history?.series ?? []).filter(
      (s) => s.group === "cpu" && s.values.some((v) => v != null)
    );
    const total = list.find((s) => s.key.endsWith(".total"));
    return total ? [total] : list.slice(0, 3);
  }, [history]);

  const memSeries = useMemo(
    () =>
      (history?.series ?? [])
        .filter((s) => s.group === "memory" && s.values.some((v) => v != null))
        .slice(0, 2),
    [history]
  );

  const netSeries = useMemo(
    () =>
      (history?.series ?? [])
        .filter((s) => s.group === "network" && s.values.some((v) => v != null))
        .slice(0, 4),
    [history]
  );

  const diskSeries = useMemo(
    () =>
      (history?.series ?? [])
        .filter((s) => s.group === "disk" && s.values.some((v) => v != null))
        .slice(0, 4),
    [history]
  );

  const storageSeries = useMemo(
    () =>
      (history?.series ?? [])
        .filter((s) => s.group === "storage" && s.values.some((v) => v != null))
        .slice(0, 2),
    [history]
  );

  const chartPalette = useMemo(
    () =>
      isDark
        ? ["nexBlue.4", "teal.4", "violet.4", "orange.4"]
        : ["nexBlue.6", "teal.6", "violet.6", "orange.6"],
    [isDark]
  );

  const toMetricSeries = (list: StatsSeries[], offset = 0): MetricSeries[] =>
    list.map((s, idx) => ({
      name: s.key,
      label: s.label || s.key,
      color: chartPalette[(idx + offset) % chartPalette.length],
    }));

  const formatTime = (ms: number) => formatAxisTime(ms, range === "1y" ? "30d" : range);

  const cpuData = useMemo(
    () => buildChartRows(history, cpuSeries, formatTime),
    [history, cpuSeries, range]
  );
  const memData = useMemo(
    () => buildChartRows(history, memSeries, formatTime),
    [history, memSeries, range]
  );
  const netData = useMemo(
    () => buildChartRows(history, netSeries, formatTime),
    [history, netSeries, range]
  );
  const diskData = useMemo(
    () => buildChartRows(history, diskSeries, formatTime),
    [history, diskSeries, range]
  );
  const storageData = useMemo(
    () => buildChartRows(history, storageSeries, formatTime),
    [history, storageSeries, range]
  );

  const latestCPU = lastNonNull(cpuSeries[0]?.values) ?? totals.cpu;
  const latestMem = lastNonNull(memSeries[0]?.values) ?? totals.memory;
  const latestNetTotal = netSeries.length
    ? netSeries.reduce((sum, s) => sum + (lastNonNull(s.values) ?? 0), 0)
    : totals.rx != null || totals.tx != null
      ? (totals.rx ?? 0) + (totals.tx ?? 0)
      : null;
  const latestDiskTotal = diskSeries.length
    ? diskSeries.reduce((sum, s) => sum + (lastNonNull(s.values) ?? 0), 0)
    : totals.read != null || totals.write != null
      ? (totals.read ?? 0) + (totals.write ?? 0)
      : null;
  const latestStorage = lastNonNull(storageSeries[0]?.values) ?? totals.storage;

  const hasAnyHistorySeries =
    cpuSeries.length > 0 ||
    memSeries.length > 0 ||
    netSeries.length > 0 ||
    diskSeries.length > 0 ||
    storageSeries.length > 0;

  const hostSelectData = useMemo(() => {
    const copiesByHost = new Map<string, number>();
    for (const c of app.copies ?? []) {
      copiesByHost.set(c.host_id, (copiesByHost.get(c.host_id) ?? 0) + 1);
    }
    return [
      { value: "all", label: `All hosts (${usageAsk.length} reporting)` },
      ...usageAsk.map((id) => {
        const count = copiesByHost.get(id) ?? 0;
        return {
          value: id,
          label:
            count > 0
              ? `${hostName(id)} (${count} ${count === 1 ? "copy" : "copies"})`
              : hostName(id),
        };
      }),
    ];
  }, [usageAsk, app.copies]);

  const formatPair = (
    a?: number | null,
    b?: number | null,
    mode: "bytes" | "network" | "disk" = "disk"
  ) => {
    if (a == null && b == null) return "-";
    if (mode === "bytes") return `${formatBytes(a)} / ${formatBytes(b)}`;
    if (mode === "network") {
      return `${formatRate(a, "network")} / ${formatRate(b, "network")}`;
    }
    return `${formatRate(a, "bytes")} / ${formatRate(b, "bytes")}`;
  };

  return (
    <Stack gap="md">
      {/* Range, Host Scope & Refresh Controls */}
      <Group justify="space-between" align="center" wrap="wrap" gap="xs">
        <SegmentedControl
          aria-label="Metrics time range"
          size="xs"
          color="nexBlue"
          value={range}
          onChange={(val) => setRange(val as AppMetricsRange)}
          data={[
            { value: "10m", label: "10m · Live" },
            { value: "24h", label: "24h" },
            { value: "30d", label: "30d" },
            { value: "1y", label: "1y" },
          ]}
        />

        <Group gap="xs" wrap="wrap">
          {usageAsk.length > 1 && (
            <Select
              size="xs"
              w={{ base: "100%", xs: 210 }}
              maw="100%"
              aria-label="Filter metrics by host"
              value={scopeHost}
              data={hostSelectData}
              onChange={(val) => setScopeHost(val ?? "all")}
            />
          )}
          <Button
            size="xs"
            variant="light"
            color="nexBlue"
            loading={loading}
            leftSection={<IconRefresh size={14} />}
            onClick={() => setTick((t) => t + 1)}
          >
            Refresh
          </Button>
        </Group>
      </Group>

      {/* Missing or incomplete metrics */}
      {!running && (
        <InlineAlert tone="info">
          <Text size="xs">
            This application is stopped, so it uses no live CPU, memory, network, or disk. Its
            folders on hosts still take space, and recorded history stays available below.
          </Text>
        </InlineAlert>
      )}

      {missingHosts.map((m) => (
        <InlineAlert key={m.hostID} tone="warn">
          <Text size="xs">
            Not counted: <strong>{hostName(m.hostID)}</strong>, because {m.why}.
          </Text>
        </InlineAlert>
      ))}

      {loaded && loaded.failed > 0 && (
        <InlineAlert tone="warn">
          <Text size="xs">
            {loaded.failed === 1 ? "One host" : `${loaded.failed} hosts`} could not be read for
            this range, so the charts leave out the copies that ran there.
          </Text>
        </InlineAlert>
      )}

      {omittedCopies.length > 0 && (
        <InlineAlert tone="info">
          <Text size="xs">
            Some copies are not measured because a host measures at most 64:{" "}
            {omittedCopies.join(", ")}.
          </Text>
        </InlineAlert>
      )}

      {/* Live Snapshot Gauges */}
      <SimpleGrid cols={{ base: 2, sm: 4 }} spacing="xs">
        <Paper p="xs" radius="md" className="nex-subtle-box">
          <Text size="xs" fw={600} c="dimmed">
            CPU (live)
          </Text>
          <Text size="sm" fw={700} mt={2}>
            {stale ? "-" : formatPercent(totals.cpu)}
          </Text>
        </Paper>
        <Paper p="xs" radius="md" className="nex-subtle-box">
          <Text size="xs" fw={600} c="dimmed">
            Memory (live)
          </Text>
          <Text size="sm" fw={700} mt={2}>
            {stale ? "-" : formatBytes(totals.memory)}
          </Text>
          {!stale && totals.memory != null && totals.limit ? (
            <Progress
              mt={4}
              size={4}
              radius="sm"
              color="indigo"
              value={Math.min(100, (totals.memory / totals.limit) * 100)}
            />
          ) : null}
        </Paper>
        <Paper p="xs" radius="md" className="nex-subtle-box">
          <Text size="xs" fw={600} c="dimmed">
            Net Rx / Tx
          </Text>
          <Text size="xs" fw={700} mt={4}>
            {stale ? "-" : formatPair(totals.rx, totals.tx, "network")}
          </Text>
        </Paper>
        <Paper p="xs" radius="md" className="nex-subtle-box">
          <Text size="xs" fw={600} c="dimmed">
            Disk R / W
          </Text>
          <Text size="xs" fw={700} mt={4}>
            {stale ? "-" : formatPair(totals.read, totals.write, "disk")}
          </Text>
        </Paper>
      </SimpleGrid>

      {/* Historical telemetry charts */}
      {targetHostIDs.length === 0 ? (
        <EmptyOrStaleState
          variant="stale"
          compact
          title="Live application metrics unavailable"
          description="No reporting host with application usage telemetry is currently reachable for this application."
        />
      ) : loading && !loaded ? (
        <EmptyOrStaleState
          variant="loading"
          compact
          title="Asking the hosts for usage history…"
          description="Fetching application CPU, memory, network, and disk time-series from Nex Core."
        />
      ) : !hasAnyHistorySeries ? (
        <EmptyOrStaleState
          variant="empty"
          compact
          title="No usage history recorded yet"
          description="Usage is recorded by each host while a copy runs. Figures appear a few seconds after a copy starts."
        />
      ) : (
        <Stack gap="sm">
          <Card className="nex-card" padding="sm" radius="md">
            <Group justify="space-between" mb={6}>
              <Group gap={6}>
                <IconProcessor size={14} />
                <Text size="xs" fw={700}>
                  CPU usage
                </Text>
              </Group>
              <Badge size="xs" variant="light" color="nexBlue">
                {formatPercent(latestCPU)}
              </Badge>
            </Group>
            <MetricAreaChart
              data={cpuData}
              series={toMetricSeries(cpuSeries, 0)}
              unit="%"
              height={165}
              live={range === "10m"}
              valueFormatter={(v) => formatPercent(v)}
              emptyMessage="No CPU samples recorded for this timeframe."
            />
          </Card>

          <Card className="nex-card" padding="sm" radius="md">
            <Group justify="space-between" mb={6}>
              <Text size="xs" fw={700}>
                Memory usage
              </Text>
              <Badge size="xs" variant="light" color="indigo">
                {formatBytes(latestMem)}
              </Badge>
            </Group>
            <MetricAreaChart
              data={memData}
              series={toMetricSeries(memSeries, 1)}
              height={165}
              live={range === "10m"}
              valueFormatter={(v) => formatBytes(v)}
              emptyMessage="No memory samples recorded for this timeframe."
            />
          </Card>

          <Card className="nex-card" padding="sm" radius="md">
            <Group justify="space-between" mb={6}>
              <Text size="xs" fw={700}>
                Network I/O
              </Text>
              <Badge size="xs" variant="light" color="violet">
                {latestNetTotal != null ? formatRate(latestNetTotal, "network") : "-"}
              </Badge>
            </Group>
            <MetricAreaChart
              data={netData}
              series={toMetricSeries(netSeries, 2)}
              height={165}
              live={range === "10m"}
              valueFormatter={(v) => formatRate(v, "network")}
              emptyMessage="No network throughput samples recorded for this timeframe."
            />
          </Card>

          <Card className="nex-card" padding="sm" radius="md">
            <Group justify="space-between" mb={6}>
              <Text size="xs" fw={700}>
                Disk I/O
              </Text>
              <Badge size="xs" variant="light" color="teal">
                {latestDiskTotal != null ? formatRate(latestDiskTotal, "bytes") : "-"}
              </Badge>
            </Group>
            <MetricAreaChart
              data={diskData}
              series={toMetricSeries(diskSeries, 1)}
              height={165}
              live={range === "10m"}
              valueFormatter={(v) => formatRate(v, "bytes")}
              emptyMessage="No disk I/O samples recorded for this timeframe."
            />
          </Card>

          {storageSeries.length > 0 && (
            <Card className="nex-card" padding="sm" radius="md">
              <Group justify="space-between" mb={6}>
                <Group gap={6}>
                  <IconStorage size={14} />
                  <Text size="xs" fw={700}>
                    Host folder storage
                  </Text>
                </Group>
                <Badge size="xs" variant="light" color="orange">
                  {formatBytes(latestStorage)}
                </Badge>
              </Group>
              <MetricAreaChart
                data={storageData}
                series={toMetricSeries(storageSeries, 3)}
                height={150}
                live={range === "10m"}
                valueFormatter={(v) => formatBytes(v)}
                emptyMessage="No host folder storage samples recorded."
              />
            </Card>
          )}
        </Stack>
      )}

      {/* Per-Copy Live Resource Breakdown */}
      {liveRows.length > 0 && (
        <Card className="nex-card" padding="sm" radius="md">
          <Text size="xs" fw={700} mb="xs">
            Live copies ({liveRows.length})
          </Text>
          <Table.ScrollContainer minWidth={560}>
            <Table className="nex-table" highlightOnHover>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Service</Table.Th>
                  <Table.Th>Host</Table.Th>
                  <Table.Th>CPU</Table.Th>
                  <Table.Th>Memory</Table.Th>
                  <Table.Th>Net in / out</Table.Th>
                  <Table.Th>Disk R / W</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {liveRows.map((r) => (
                  <Table.Tr key={`${r.host_id}/${r.service}/${r.slot ?? 0}`}>
                    <Table.Td>
                      <Text size="xs" fw={600}>
                        {r.service}
                        {r.slot ? ` #${r.slot}` : ""}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs">{hostName(r.host_id)}</Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" ff="monospace">
                        {formatPercent(r.cpu_percent)}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" ff="monospace">
                        {r.memory_limit_bytes
                          ? formatPair(r.memory_used_bytes, r.memory_limit_bytes, "bytes")
                          : formatBytes(r.memory_used_bytes)}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" ff="monospace">
                        {formatPair(r.net_rx_bytes_per_second, r.net_tx_bytes_per_second, "network")}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" ff="monospace">
                        {formatPair(
                          r.disk_read_bytes_per_second,
                          r.disk_write_bytes_per_second,
                          "disk"
                        )}
                      </Text>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        </Card>
      )}

      {/* Host-Local Folder Sizes */}
      {liveVolumes.length > 0 && (
        <Card className="nex-card" padding="sm" radius="md">
          <Text size="xs" fw={700} mb="xs">
            Folders on hosts ({liveVolumes.length})
          </Text>
          <Table.ScrollContainer minWidth={440}>
            <Table className="nex-table" highlightOnHover>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Folder</Table.Th>
                  <Table.Th>Host</Table.Th>
                  <Table.Th>Used</Table.Th>
                  <Table.Th>Measured</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {liveVolumes.map((v) => (
                  <Table.Tr key={`${v.host_id}/${v.name}`}>
                    <Table.Td>
                      <Text size="xs" ff="monospace">
                        {v.name}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs">{hostName(v.host_id)}</Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" ff="monospace">
                        {formatBytes(v.used_bytes)}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" c="dimmed">
                        {relativeTime(v.measured_at)}
                      </Text>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        </Card>
      )}

      <Text size="11px" c="dimmed">
        Gaps mean no copy ran or the host could not read the value. CPU is in percent of one host
        core; copies across cores or hosts add up. Measured every 5 s by each host; folder sizes
        every 5 min.
      </Text>
    </Stack>
  );
}
