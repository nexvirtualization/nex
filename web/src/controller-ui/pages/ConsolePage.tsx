// SPDX-License-Identifier: AGPL-3.0-only
// Full-screen Console wrapper for VM noVNC (@novnc/novnc),
// Host SSH/serial terminal (@xterm/xterm), and Application container shell.
import { buildChartRows, formatAxisTime, lastNonNull, memoryMarks, useRealtimeStats, useStatsHistory } from "../vm-telemetry";
import {
  lazy,
  Suspense,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type JSX,
  type MutableRefObject,
} from "react";
import {
  ActionIcon,
  Badge,
  Box,
  Button,
  Card,
  Collapse,
  Divider,
  Group,
  Modal,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Text,
  TextInput,
  Tooltip,
} from "@mantine/core";
import {
  IconApplication,
  IconArrowLeft,
  IconConsoleControls,
  IconDark,
  IconDelete,
  IconHosts,
  IconIso,
  IconKey,
  IconLight,
  IconMetrics,
  IconNoPermission,
  IconOpenExternal,
  IconPower,
  IconRefresh,
  IconRestart,
  IconRevoked,
  IconSnapshot,
  IconStart,
  IconStop,
  IconVm,
} from "../../icons";
import {
  ConfirmModal,
  EmptyOrStaleState,
  InlineAlert,
  MetricAreaChart,
  ResizableDrawer,
  StatusBadge,
  type MetricSeries,
  type RouteId,
} from "..";
import { allows, clusterPlace, refusal, vmAllows } from "../../access";
import {
  appsReportBlock,
  appState,
  errorText,
  moving,
  powerApp,
  type Apps,
  type AppsReport,
  type AppStatus,
} from "../../apps-model";
import { hostConsoleBlocker } from "../../host-model";
import type { VM } from "../../managed";
import { consolePageBlocker } from "../../object-actions";
import type { ShellContext } from "../../shell-types";
import type { API, Host, Place, StatsSeries } from "../../types";
import { formatBytes, formatNetworkRate, formatRate } from "../format";
import {
  asleep,
  hostDownReason,
  powerActions,
  powerBlocker,
  powerConfirmText,
  staleNote,
  stateText,
  transitionalState,
  vmStateLabel,
} from "../../vm-state";

const LazyConsole = lazy(() => import("../../console").then((m) => ({ default: m.Console })));
const LazyHostConsole = lazy(() =>
  import("../../host-console").then((m) => ({ default: m.HostConsole })),
);
const LazyAppConsole = lazy(() =>
  import("../../app-console").then((m) => ({ default: m.AppConsole })),
);

export type ConsolePageProps = {
  ctx: ShellContext;
  kind: "vm" | "host" | "app";
  id: string;
  clusterID?: string;
  colorScheme: "light" | "dark";
  onToggleTheme: () => void;
  openVMConsole: (vmID: string) => Promise<string>;
  onBack: () => void;
  onNavigate: (route: RouteId, params?: Record<string, string>) => void;
  notice?: string;
};

type PowerAction = (typeof powerActions)[number];

const TELEMETRY_POLL_MS = 5000;
const DRAWER_POWER_ACTIONS: readonly PowerAction[] = powerActions.filter(
  (item) =>
    item.action === "start" ||
    item.action === "shutdown" ||
    item.action === "reboot" ||
    item.action === "force-stop",
);

function vmConsoleBlocker(vm: VM, host?: Host, unavailable = false): string {
  return (
    consolePageBlocker(vm, host, unavailable) ||
    (vm.state === "running"
      ? ""
      : `The VM is observed ${stateText(vm.state)}. Use Start, wait for the next host report, then connect.`)
  );
}

function vmSnapshotBlocker(
  vm: VM,
  host: Host | undefined,
  unavailable: boolean,
  busy: boolean,
): string {
  if (vm.protected) return "Controller appliance: use its own panel.";
  if (unavailable) return "Controller inventory could not be loaded.";
  if (busy) return "Another task is already in progress.";
  if (!host || host.revoked || host.connection !== "fresh") return hostDownReason(host);
  if (vm.freshness !== "fresh") return "Current VM state is unknown.";
  if (vm.state !== "running" && vm.state !== "shut off") {
    return "The VM must be stopped or running.";
  }
  return "";
}

function snapshotTextIssue(name: string, description: string): string {
  const utf8Bytes = (text: string) => new TextEncoder().encode(text).length;
  if (utf8Bytes(name.trim()) > 64) {
    return "Use a snapshot name of at most 64 bytes in UTF-8.";
  }
  if (utf8Bytes(description.trim()) > 512) {
    return "Use a description of at most 512 bytes in UTF-8.";
  }
  return "";
}

function safeAppOpenURL(app: AppStatus, stale: boolean): string | undefined {
  if (stale) return undefined;
  const candidate = app.web?.[0]?.url;
  return candidate && /^https?:\/\/[^\s]+$/i.test(candidate) ? candidate : undefined;
}

function FactRow({ label, value }: { label: string; value: string | JSX.Element }) {
  return (
    <Group
      justify="space-between"
      align="center"
      py={6}
      px={8}
      wrap="nowrap"
      gap="sm"
      style={{ borderBottom: "1px solid var(--nex-border-subtle)" }}
    >
      <Text size="xs" fw={500} c="dimmed" style={{ flexShrink: 0 }}>
        {label}
      </Text>
      {typeof value === "string" ? (
        <Text size="xs" fw={600} ta="right" truncate>
          {value}
        </Text>
      ) : (
        <Box style={{ display: "flex", justifyContent: "flex-end", minWidth: 0 }}>{value}</Box>
      )}
    </Group>
  );
}

// Live VM telemetry

function VMTelemetryStrip({
  vm,
  online,
  open,
  apiRef,
}: {
  vm: VM;
  online: boolean;
  open: boolean;
  apiRef: MutableRefObject<API>;
}) {
  const [realtime, setRealtime] = useRealtimeStats(open && online);
  const { history, loading, error, reload } = useStatsHistory({
    api: apiRef.current,
    path: online ? `vms/${encodeURIComponent(vm.id)}/stats?range=${realtime ? "live" : "10m"}` : null,
    enabled: open,
    offlineError: "Host is offline or not reporting; live VM telemetry is unavailable.",
    pollMs: realtime ? 1000 : TELEMETRY_POLL_MS,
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
      (history?.series ?? []).filter(
        (s) =>
          s.group === "disk" &&
          s.unit === "bytes_per_second" &&
          s.values.some((v) => v != null),
      ),
    [history],
  );

  const netSeries = useMemo(
    () =>
      (history?.series ?? []).filter(
        (s) =>
          s.group === "network" &&
          s.unit === "bytes_per_second" &&
          s.values.some((v) => v != null),
      ),
    [history],
  );

  const palette = ["var(--nex-chart-cpu)", "var(--nex-chart-memory)", "var(--nex-workload-storage)"];
  const toMetricSeries = (list: StatsSeries[]): MetricSeries[] =>
    list.map((s, idx) => ({
      name: s.key,
      label: s.label || s.key,
      color: palette[idx % palette.length],
    }));

  const cpuData = useMemo(() => buildChartRows(history, cpuSeries, formatAxisTime), [history, cpuSeries]);
  const memData = useMemo(() => buildChartRows(history, memSeries, formatAxisTime), [history, memSeries]);

  const memUnit = memSeries[0]?.unit || "bytes";
  const peak = (list: StatsSeries[]) => Math.max(0, ...list.flatMap((s) => s.values.map((v) => v ?? 0)));
  const percent = (value: number) => `${value.toFixed(value < 10 ? 1 : 0)}%`;
  const percentMarks = [0, 50, 100];
  const charts = [
    { title: "CPU utilization", series: cpuSeries, data: cpuData, inPercent: true, empty: "No CPU samples recorded yet." },
    { title: "Memory usage", series: memSeries, data: memData, inPercent: memUnit === "percent", empty: "No memory samples recorded yet." },
  ];
  const latestDisk = diskSeries.length
    ? diskSeries.reduce((sum, s) => sum + (lastNonNull(s.values) ?? 0), 0)
    : null;
  const latestNet = netSeries.length
    ? netSeries.reduce((sum, s) => sum + (lastNonNull(s.values) ?? 0), 0)
    : null;

  return (
    <Collapse in={open}>
      <Box
        px="md"
        py="xs"
        style={{
          backgroundColor: "var(--nex-surface)",
          borderBottom: "1px solid var(--nex-border)",
          flexShrink: 0,
        }}
      >
        <Stack gap="xs">
          <Group justify="space-between" align="center" wrap="wrap" gap="xs">
            <Group gap="xs" align="center">
              <Text size="xs" fw={700} c="dimmed">
                {realtime ? "Realtime · Last 2 minutes" : "Telemetry · Last 10 minutes"}
              </Text>
              {latestDisk !== null && (
                <Badge size="sm" variant="light" color="gray" tt="none">
                  Disk {formatRate(latestDisk)}
                </Badge>
              )}
              {latestNet !== null && (
                <Badge size="sm" variant="light" color="gray" tt="none">
                  Net {formatNetworkRate(latestNet)}
                </Badge>
              )}
            </Group>
            <Group gap="md" align="center">
              <Switch size="xs" label="Show realtime stats (1-second samples)" checked={realtime}
                disabled={!online} onChange={event => setRealtime(event.currentTarget.checked)} />
              <Button
                type="button"
                size="compact-xs"
                variant="subtle"
                color="nexBlue"
                leftSection={<IconRefresh size={14} aria-hidden="true" />}
                loading={loading}
                disabled={!online}
                onClick={reload}
              >
                Refresh
              </Button>
            </Group>
          </Group>

          {error && (
            <EmptyOrStaleState
              variant={online ? "error" : "stale"}
              compact
              title={online ? "Telemetry unavailable" : "Host not reporting"}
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
              description="Requesting recent 10-minute telemetry from Nex Core."
            />
          )}

          {(!loading || history) && !error && (
            <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
              {charts.map(({ title, series, data, inPercent, empty }) => (
                <Card key={title} className="nex-subtle-box" shadow="none" p="xs">
                  <Group justify="space-between" align="center" wrap="nowrap" gap="sm" mb={10}>
                    <Text size="xs" fw={600}>{title}</Text>
                    <Group gap="4px 14px" justify="flex-end">
                      {toMetricSeries(series).map(({ name, label, color }, i) => {
                        const latest = lastNonNull(series[i].values);
                        return (
                          <Text key={name} size="xs" c="dimmed" style={{ whiteSpace: "nowrap" }}>
                            <Box component="span" aria-hidden="true" mr={6}
                              style={{ display: "inline-block", width: 8, height: 8, borderRadius: "50%", background: color }} />
                            {series.length > 1 && `${label} `}
                            <Text span inherit fw={700} c="var(--nex-text)">
                              {latest === null ? "-" : inPercent ? percent(latest) : formatBytes(latest)}
                            </Text>
                          </Text>
                        );
                      })}
                    </Group>
                  </Group>
                  <MetricAreaChart
                    data={data}
                    series={toMetricSeries(series)}
                    unit={inPercent ? "%" : ""}
                    valueFormatter={inPercent ? undefined : (value) => formatBytes(value)}
                    marks={inPercent ? percentMarks : memoryMarks(peak(series))}
                    height={104}
                    live
                    emptyMessage={empty}
                  />
                </Card>
              ))}
            </SimpleGrid>
          )}
        </Stack>
      </Box>
    </Collapse>
  );
}

// VM, host and app controls

function VMControlsDrawerBody({
  vm,
  host,
  place,
  ctx,
  apiRef,
  onNavigate,
  onCloseDrawer,
}: {
  vm: VM;
  host?: Host;
  place: Place;
  ctx: ShellContext;
  apiRef: MutableRefObject<API>;
  onNavigate: (route: RouteId, params?: Record<string, string>) => void;
  onCloseDrawer: () => void;
}) {
  const { data, access, reload, busy, unavailable, onNotice } = ctx;
  const cluster = data.clusters.find((c) => c.id === vm.cluster_id);
  const hostFresh = Boolean(host && !host.revoked && host.connection === "fresh");
  const vmKnown = !unavailable && hostFresh && vm.freshness === "fresh";
  const transition = vmKnown ? transitionalState(vm.id, data.operations) : "";

  // Power action state
  const [confirmAction, setConfirmAction] = useState<PowerAction | null>(null);
  const [powerWorking, setPowerWorking] = useState(false);
  const [powerError, setPowerError] = useState("");
  const powerRequests = useRef<Record<string, string>>({});

  // Quick snapshot state
  const [snapName, setSnapName] = useState("");
  const [snapDesc, setSnapDesc] = useState("");
  const [snapBusy, setSnapBusy] = useState(false);
  const [snapError, setSnapError] = useState("");

  const powerBaseWhy = unavailable
    ? "Controller inventory could not be loaded, so the VM's current state is unknown. Retry loading it first."
    : powerBlocker(vm, host);

  const powerReason = (item: PowerAction): string => {
    if (!vmAllows(access, item.permission, place, vm.protected)) {
      return refusal("change VM power");
    }
    if (powerBaseWhy) return powerBaseWhy;
    if (!item.when(vm.state)) {
      return `Not available while the VM is ${vmStateLabel(vm, vmKnown).toLowerCase()}.`;
    }
    return "";
  };

  async function submitPower(item: PowerAction) {
    setPowerWorking(true);
    setPowerError("");
    powerRequests.current[item.action] ??= crypto.randomUUID();
    try {
      const res = await apiRef.current<{ operation?: { id?: string } }>(
        `vms/${encodeURIComponent(vm.id)}/power`,
        "POST",
        {
          request_id: powerRequests.current[item.action],
          action: item.action,
        },
      );
      delete powerRequests.current[item.action];
      onNotice(`${item.label} queued for ${vm.name}.`, res?.operation?.id);
      setConfirmAction(null);
      await reload().catch(() =>
        onNotice(
          `${item.label} queued for ${vm.name}, but inventory could not be refreshed.`,
          res?.operation?.id,
        ),
      );
    } catch (err) {
      setPowerError(err instanceof Error ? err.message : String(err));
    } finally {
      setPowerWorking(false);
    }
  }

  const requiresTypedConfirm = (item: PowerAction | null): boolean =>
    Boolean(item && (item.action === "force-stop" || item.action === "force-reboot" || vm.protected));

  const canMedia = vmAllows(access, "vm.media", place, vm.protected);
  const mediaControls = ctx.media.controls(vm);

  const snapDenied = vmAllows(access, "snapshot.create", place, vm.protected)
    ? ""
    : refusal("take snapshots");
  const snapBlock = snapDenied || vmSnapshotBlocker(vm, host, unavailable, busy);
  const snapValidation = snapshotTextIssue(snapName, snapDesc);

  async function submitSnapshot(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (snapBusy || snapBlock || snapValidation) return;
    setSnapBusy(true);
    setSnapError("");
    try {
      const reply = await ctx.vmOps.snapshot(vm.id, snapName.trim(), snapDesc.trim());
      setSnapName("");
      setSnapDesc("");
      onNotice(`${vm.name}: snapshot create requested.`, reply.operation?.id);
      await reload().catch(() =>
        onNotice(
          `${vm.name}: snapshot requested, but inventory could not be refreshed.`,
          reply.operation?.id,
        ),
      );
    } catch (err) {
      setSnapError(err instanceof Error ? err.message : String(err));
    } finally {
      setSnapBusy(false);
    }
  }

  const guestAddresses = vmKnown
    ? vm.guest?.addresses?.map((a) => a.address).filter(Boolean).join(", ")
    : "";

  const powerIcon = (action: PowerAction["action"]) => {
    if (action === "start") return <IconStart size={14} aria-hidden="true" />;
    if (action === "shutdown") return <IconPower size={14} aria-hidden="true" />;
    if (action === "reboot" || action === "force-reboot") return <IconRestart size={14} aria-hidden="true" />;
    return <IconStop size={14} aria-hidden="true" />;
  };

  return (
    <Stack gap="md">
      {!vmKnown && (
        <EmptyOrStaleState
          variant="stale"
          compact
          title="Observed state unknown"
          description={staleNote(vm, host)}
        />
      )}

      <Card className="nex-subtle-box" shadow="none" p="xs">
        <FactRow
          label="State"
          value={
            !vmKnown ? (
              <StatusBadge status="unknown" label="Unknown" size="xs" />
            ) : transition ? (
              <StatusBadge status="starting" label={transition} size="xs" />
            ) : (
              <StatusBadge
                status={vm.state === "shut off" ? "stopped" : vm.state === asleep ? "paused" : vm.state}
                label={vmStateLabel(vm, true)}
                size="xs"
              />
            )
          }
        />
        {cluster && <FactRow label="Cluster" value={cluster.name} />}
        {host && <FactRow label="Host" value={host.hostname || host.id} />}
        {vm.spec?.cpu?.count ? <FactRow label="vCPUs" value={String(vm.spec.cpu.count)} /> : null}
        {vm.spec?.memory?.size_mib ? (
          <FactRow
            label="Memory"
            value={`${Number((vm.spec.memory.size_mib / 1024).toFixed(1))} GiB`}
          />
        ) : null}
        {guestAddresses ? <FactRow label="Guest IPs" value={guestAddresses} /> : null}
      </Card>

      <Stack gap="xs">
        <Text size="xs" fw={700} c="dimmed">
          Power
        </Text>
        {powerError && !confirmAction && (
          <InlineAlert tone="error">{powerError}</InlineAlert>
        )}
        <SimpleGrid cols={2} spacing="xs">
          {DRAWER_POWER_ACTIONS.map((item) => {
            const why = powerReason(item);
            const isDanger = item.action === "force-stop";
            const disabled = busy || powerWorking || unavailable || Boolean(why);
            return (
              <Tooltip
                key={item.action}
                label={why || item.label}
                disabled={!why}
                withArrow
                multiline
                maw={260}
              >
                <Button
                  type="button"
                  size="xs"
                  variant={isDanger ? "light" : item.action === "start" ? "filled" : "default"}
                  color={isDanger ? "red" : "nexBlue"}
                  leftSection={powerIcon(item.action)}
                  disabled={disabled}
                  onClick={() => {
                    setPowerError("");
                    if (powerConfirmText(item, vm)) {
                      setConfirmAction(item);
                    } else {
                      void submitPower(item);
                    }
                  }}
                >
                  {item.label}
                </Button>
              </Tooltip>
            );
          })}
        </SimpleGrid>
      </Stack>

      <Divider />

      <Stack gap="xs">
        <Group gap={6} align="center">
          <IconIso size={14} aria-hidden="true" />
          <Text size="xs" fw={700} c="dimmed">
            CD/DVD media
          </Text>
        </Group>
        {!canMedia ? (
          <InlineAlert tone="info" color="gray" icon={<IconNoPermission size={16} aria-hidden="true" />}>
            {refusal("change VM media")}
          </InlineAlert>
        ) : mediaControls.drives.length === 0 ? (
          <Text size="xs" c="dimmed">
            No CD/DVD drives are attached to this VM.
          </Text>
        ) : (
          <Stack gap="xs">
            {mediaControls.drives.map((drive) => (
              <Card key={drive.drive} className="nex-subtle-box" shadow="none" p="xs">
                <Stack gap={6}>
                  <Group justify="space-between" align="center" wrap="nowrap">
                    <Text size="xs" fw={600}>
                      {drive.label}
                    </Text>
                    <Text size="xs" truncate c="dimmed">
                      {drive.currentName || "Empty"}
                    </Text>
                  </Group>
                  <Group gap="xs" wrap="nowrap">
                    <Select
                      size="xs"
                      flex={1}
                      placeholder={drive.currentID ? "Change ISO…" : "Insert ISO…"}
                      aria-label={`Attach ISO to ${drive.label}`}
                      value={null}
                      data={mediaControls.options.map((o) => ({ value: o.id, label: o.name }))}
                      disabled={busy || unavailable || Boolean(mediaControls.busy) || !mediaControls.options.length}
                      searchable
                      onChange={(value) => {
                        if (value) drive.onInsert(value);
                      }}
                    />
                    <Button
                      type="button"
                      size="xs"
                      variant="default"
                      disabled={busy || unavailable || Boolean(mediaControls.busy) || !drive.currentID}
                      onClick={drive.onEject}
                    >
                      Eject
                    </Button>
                  </Group>
                </Stack>
              </Card>
            ))}
            {mediaControls.note && (
              <Text size="xs" role="status" c="dimmed">
                {mediaControls.note}
              </Text>
            )}
          </Stack>
        )}
      </Stack>

      <Divider />

      <Stack gap="xs">
        <Group gap={6} align="center">
          <IconSnapshot size={14} aria-hidden="true" />
          <Text size="xs" fw={700} c="dimmed">
            Quick snapshot
          </Text>
        </Group>
        {snapDenied ? (
          <InlineAlert tone="info" color="gray" icon={<IconNoPermission size={16} aria-hidden="true" />}>
            {snapDenied}
          </InlineAlert>
        ) : (
          <form onSubmit={(e) => void submitSnapshot(e)}>
            <Stack gap="xs">
              <TextInput
                size="xs"
                label="Snapshot name (optional)"
                placeholder="Named after the time it is taken"
                value={snapName}
                onChange={(e) => setSnapName(e.currentTarget.value)}
                disabled={snapBusy || Boolean(snapBlock)}
              />
              <TextInput
                size="xs"
                label="Description (optional)"
                placeholder="Short note before making changes"
                value={snapDesc}
                onChange={(e) => setSnapDesc(e.currentTarget.value)}
                disabled={snapBusy || Boolean(snapBlock)}
              />
              {snapValidation && (
                <Text size="xs" c="orange" role="status">
                  {snapValidation}
                </Text>
              )}
              {snapBlock && (
                <Text size="xs" role="status" c="dimmed">
                  {snapBlock}
                </Text>
              )}
              {snapError && (
                <InlineAlert tone="error">{snapError}</InlineAlert>
              )}
              <Button
                type="submit"
                size="xs"
                variant="light"
                color="nexBlue"
                leftSection={<IconSnapshot size={14} aria-hidden="true" />}
                loading={snapBusy}
                disabled={Boolean(snapBlock) || Boolean(snapValidation)}
              >
                Take snapshot
              </Button>
            </Stack>
          </form>
        )}
      </Stack>

      <Divider />

      <Button
        type="button"
        variant="default"
        size="sm"
        rightSection={<IconOpenExternal size={14} aria-hidden="true" />}
        onClick={() => {
          onCloseDrawer();
          onNavigate("vms", { drawer: vm.id, drawerKind: "vm", cluster: vm.cluster_id });
        }}
      >
        Open full VM Inspector
      </Button>

      {confirmAction && requiresTypedConfirm(confirmAction) && (
        <ConfirmModal
          opened
          onClose={() => {
            if (!powerWorking) {
              setConfirmAction(null);
              setPowerError("");
            }
          }}
          onConfirm={() => submitPower(confirmAction)}
          title={`${confirmAction.label} ${vm.name}?`}
          description={powerConfirmText(confirmAction, vm)}
          targetName={vm.name}
          targetNoun="VM"
          confirmLabel={confirmAction.label}
          confirmColor="red"
          busy={powerWorking}
          error={powerError || undefined}
        />
      )}

      {confirmAction && !requiresTypedConfirm(confirmAction) && (
        <Modal
          opened
          onClose={() => {
            if (!powerWorking) {
              setConfirmAction(null);
              setPowerError("");
            }
          }}
          title={`${confirmAction.label} ${vm.name}?`}
          centered
          radius="md"
        >
          <Stack gap="md">
            <Text size="sm" c="dimmed">
              {powerConfirmText(confirmAction, vm)}
            </Text>
            {powerError && (
              <InlineAlert tone="error">{powerError}</InlineAlert>
            )}
            <Group justify="flex-end" gap="sm">
              <Button
                type="button"
                variant="default"
                disabled={powerWorking}
                onClick={() => {
                  setConfirmAction(null);
                  setPowerError("");
                }}
              >
                Cancel
              </Button>
              <Button
                type="button"
                color="nexBlue"
                loading={powerWorking}
                onClick={() => void submitPower(confirmAction)}
              >
                Confirm {confirmAction.label.toLowerCase()}
              </Button>
            </Group>
          </Stack>
        </Modal>
      )}
    </Stack>
  );
}

function HostControlsDrawerBody({
  host,
  place,
  ctx,
  onNavigate,
  onCloseDrawer,
}: {
  host: Host;
  place: Place;
  ctx: ShellContext;
  onNavigate: (route: RouteId, params?: Record<string, string>) => void;
  onCloseDrawer: () => void;
}) {
  const { data, access, busy, unavailable } = ctx;
  const cluster = data.clusters.find((c) => c.id === host.cluster_id);
  const isMaster = cluster?.master_host_id === host.id;
  const sharesCluster = data.hosts.some((h) => h.id !== host.id && h.cluster_id === host.cluster_id);

  const canRefresh = allows(access, "host.maintenance", place);
  const canRevoke = allows(access, "host.remove", place);
  const canEnroll = allows(access, "host.enroll", place);

  const refreshWhy = !canRefresh
    ? refusal("refresh host inventory")
    : unavailable
      ? "Inventory is unavailable."
      : host.revoked
        ? "Access revoked; this host is not reporting."
        : "";

  const revokeWhy = !canRevoke
    ? refusal("revoke host access")
    : unavailable
      ? "Inventory is unavailable."
      : host.revoked
        ? "Host access is already revoked."
        : "";

  const removeWhy = !canRevoke
    ? refusal("remove this host")
    : sharesCluster
      ? "Eject this host from its cluster before removing it."
      : "";

  const reenrollWhy = !canEnroll ? refusal("re-enroll this host") : "";

  const hostStatus = host.revoked
    ? { status: "revoked", label: "Revoked" }
    : unavailable
      ? { status: "unknown", label: "Unknown" }
      : host.connection === "fresh"
        ? { status: "online", label: "Online" }
        : host.connection === "stale"
          ? { status: "stale", label: "Stale" }
          : { status: "unknown", label: "Unknown" };

  return (
    <Stack gap="md">
      {(host.revoked || unavailable || host.connection !== "fresh") && (
        <EmptyOrStaleState
          variant={host.revoked ? "error" : "stale"}
          compact
          title={host.revoked ? "Host access revoked" : "Host connection not current"}
          description={
            host.revoked
              ? "Management access for this host was revoked; it is no longer reporting."
              : unavailable
                ? "Controller inventory could not be loaded; current host and workload state is unknown."
                : "The host is not reporting fresh data; current workload execution is unknown."
          }
        />
      )}

      <Card className="nex-subtle-box" shadow="none" p="xs">
        <FactRow
          label="State"
          value={<StatusBadge status={hostStatus.status} label={hostStatus.label} size="xs" />}
        />
        {cluster && <FactRow label="Cluster" value={cluster.name} />}
        {host.cluster_id && <FactRow label="Role" value={isMaster ? "Master" : "Member"} />}
        {host.inventory?.os_version && (
          <FactRow
            label="Nex Core"
            value={host.inventory.os_version.replace(/^Nex Core\s+/i, "")}
          />
        )}
        {host.inventory && (
          <FactRow
            label="Capacity"
            value={`${host.inventory.cpu_count} cores · ${formatBytes(host.inventory.memory_bytes)}`}
          />
        )}
      </Card>

      <Stack gap="xs">
        <Text size="xs" fw={700} c="dimmed">
          Host actions
        </Text>

        <Tooltip label={refreshWhy} disabled={!refreshWhy} withArrow multiline maw={260}>
          <Button
            type="button"
            size="sm"
            variant="light"
            color="nexBlue"
            leftSection={<IconRefresh size={14} aria-hidden="true" />}
            disabled={busy || Boolean(refreshWhy)}
            onClick={() => ctx.dialogs.refreshHost(host.id)}
          >
            Refresh inventory
          </Button>
        </Tooltip>

        {!host.revoked ? (
          <Tooltip label={revokeWhy} disabled={!revokeWhy} withArrow multiline maw={260}>
            <Button
              type="button"
              size="sm"
              variant="light"
              color="red"
              leftSection={<IconRevoked size={14} aria-hidden="true" />}
              disabled={busy || Boolean(revokeWhy)}
              onClick={() => ctx.dialogs.revokeHost(host.id)}
            >
              Revoke access…
            </Button>
          </Tooltip>
        ) : (
          <Stack gap="xs">
            <Tooltip label={reenrollWhy} disabled={!reenrollWhy} withArrow multiline maw={260}>
              <Button
                type="button"
                size="sm"
                variant="light"
                color="nexBlue"
                leftSection={<IconKey size={14} aria-hidden="true" />}
                disabled={busy || unavailable || Boolean(reenrollWhy)}
                onClick={() => ctx.dialogs.reenrollHost(host.id)}
              >
                Re-enroll host…
              </Button>
            </Tooltip>
            <Tooltip label={removeWhy} disabled={!removeWhy} withArrow multiline maw={260}>
              <Button
                type="button"
                size="sm"
                variant="light"
                color="red"
                leftSection={<IconDelete size={14} aria-hidden="true" />}
                disabled={busy || unavailable || Boolean(removeWhy)}
                onClick={() => ctx.dialogs.removeHost(host.id)}
              >
                Remove host…
              </Button>
            </Tooltip>
          </Stack>
        )}
      </Stack>

      <Divider />

      <Button
        type="button"
        variant="default"
        size="sm"
        rightSection={<IconOpenExternal size={14} aria-hidden="true" />}
        onClick={() => {
          onCloseDrawer();
          onNavigate("hosts", { drawer: host.id, drawerKind: "host", cluster: host.cluster_id });
        }}
      >
        Open full Host Inspector
      </Button>
    </Stack>
  );
}

function AppControlsDrawerBody({
  app,
  clusterID,
  report,
  apps,
  reportBlock,
  place,
  ctx,
  apiRef,
  onNavigate,
  onCloseDrawer,
}: {
  app: AppStatus;
  clusterID: string;
  report: AppsReport;
  apps: Apps;
  reportBlock: string;
  place: Place;
  ctx: ShellContext;
  apiRef: MutableRefObject<API>;
  onNavigate: (route: RouteId, params?: Record<string, string>) => void;
  onCloseDrawer: () => void;
}) {
  const { data, access, busy, onNotice } = ctx;
  const cluster = data.clusters.find((c) => c.id === clusterID);
  const stale = Boolean(reportBlock);
  const state = appState(app, stale);
  const openURL = safeAppOpenURL(app, stale);
  const canOperate = allows(access, "app.operate", place);
  const running = app.application.desired === "running";

  const [working, setWorking] = useState<"" | "start" | "stop" | "restart">("");
  const [actionError, setActionError] = useState("");

  const baseWhy = !canOperate
    ? refusal("operate applications")
    : stale
      ? reportBlock
      : !report.orchestration
        ? report.detail || "Applications cannot be changed now."
        : moving(app)
          ? "It is migrating to another host."
          : "";

  async function runPower(action: "start" | "stop" | "restart") {
    if (working || baseWhy) return;
    setWorking(action);
    setActionError("");
    try {
      await powerApp(apiRef.current, apps, clusterID, app, action, onNotice);
    } catch (err) {
      setActionError(errorText(err));
    } finally {
      setWorking("");
    }
  }

  const hostNames = (app.hosts ?? [])
    .map((hid) => data.hosts.find((h) => h.id === hid)?.hostname || hid)
    .join(", ");

  return (
    <Stack gap="md">
      {stale && (
        <EmptyOrStaleState
          variant="stale"
          compact
          title="Application state unknown"
          description={reportBlock}
        />
      )}

      <Card className="nex-subtle-box" shadow="none" p="xs">
        <FactRow
          label="State"
          value={
            <StatusBadge
              status={stale ? "unknown" : app.state}
              label={state.label}
              size="xs"
            />
          }
        />
        {cluster && <FactRow label="Cluster" value={cluster.name} />}
        <FactRow
          label="Copies"
          value={stale ? "Unknown" : `${app.running} / ${app.wanted}`}
        />
        {!stale && hostNames ? <FactRow label="Hosts" value={hostNames} /> : null}
      </Card>

      {openURL && (
        <Button
          component="a"
          href={openURL}
          target="_blank"
          rel="noopener noreferrer"
          size="sm"
          variant="light"
          color="nexBlue"
          leftSection={<IconOpenExternal size={14} aria-hidden="true" />}
        >
          Open web interface
        </Button>
      )}

      <Stack gap="xs">
        <Text size="xs" fw={700} c="dimmed">
          Application power
        </Text>
        {!canOperate && (
          <InlineAlert tone="info" color="gray" icon={<IconNoPermission size={16} aria-hidden="true" />}>
            {refusal("operate applications")}
          </InlineAlert>
        )}
        {actionError && (
          <InlineAlert tone="error">{actionError}</InlineAlert>
        )}
        <SimpleGrid cols={3} spacing="xs">
          <Tooltip
            label={baseWhy || (running ? "It is already set to run." : "Start application")}
            disabled={!baseWhy && !running}
            withArrow
          >
            <Button
              type="button"
              size="xs"
              variant="filled"
              color="nexBlue"
              leftSection={<IconStart size={14} aria-hidden="true" />}
              loading={working === "start"}
              disabled={busy || Boolean(working) || Boolean(baseWhy) || running}
              onClick={() => void runPower("start")}
            >
              Start
            </Button>
          </Tooltip>

          <Tooltip
            label={baseWhy || (!running ? "It is already stopped." : "Stop application")}
            disabled={!baseWhy && running}
            withArrow
          >
            <Button
              type="button"
              size="xs"
              variant="default"
              leftSection={<IconStop size={14} aria-hidden="true" />}
              loading={working === "stop"}
              disabled={busy || Boolean(working) || Boolean(baseWhy) || !running}
              onClick={() => void runPower("stop")}
            >
              Stop
            </Button>
          </Tooltip>

          <Tooltip
            label={baseWhy || (!running ? "Start it before restarting." : "Restart application")}
            disabled={!baseWhy && running}
            withArrow
          >
            <Button
              type="button"
              size="xs"
              variant="default"
              leftSection={<IconRestart size={14} aria-hidden="true" />}
              loading={working === "restart"}
              disabled={busy || Boolean(working) || Boolean(baseWhy) || !running}
              onClick={() => void runPower("restart")}
            >
              Restart
            </Button>
          </Tooltip>
        </SimpleGrid>
      </Stack>

      <Divider />

      <Button
        type="button"
        variant="default"
        size="sm"
        rightSection={<IconOpenExternal size={14} aria-hidden="true" />}
        onClick={() => {
          onCloseDrawer();
          onNavigate("apps", {
            drawer: app.application.id,
            drawerKind: "app",
            cluster: clusterID,
          });
        }}
      >
        Open full App Inspector
      </Button>
    </Stack>
  );
}

// Full-screen console

export function ConsolePage({
  ctx,
  kind,
  id,
  clusterID,
  colorScheme,
  onToggleTheme,
  openVMConsole,
  onBack,
  onNavigate,
  notice,
}: ConsolePageProps): JSX.Element {
  const { data, access, unavailable, loading } = ctx;
  const apiRef = useRef<API>(ctx.api);
  apiRef.current = ctx.api;

  const [telemetryOpen, setTelemetryOpen] = useState(false);
  const [controlsOpen, setControlsOpen] = useState(false);

  // Resolve target object and cluster scope
  const vm =
    kind === "vm"
      ? (clusterID
          ? data.vms.find((v) => v.id === id && v.cluster_id === clusterID)
          : undefined) ?? data.vms.find((v) => v.id === id)
      : undefined;

  const host =
    kind === "host"
      ? (clusterID
          ? data.hosts.find((h) => h.id === id && h.cluster_id === clusterID)
          : undefined) ?? data.hosts.find((h) => h.id === id)
      : undefined;

  // For apps, locate the cluster report even if clusterID was omitted in the URL
  const appClusterID = useMemo(() => {
    if (kind !== "app") return "";
    if (clusterID) return clusterID;
    const reports = ctx.apps?.reports ?? {};
    for (const [cid, rep] of Object.entries(reports)) {
      if (rep?.applications.some((a) => a.application.id === id)) return cid;
    }
    return "";
  }, [kind, clusterID, ctx.apps?.reports, id]);

  const effectiveClusterID =
    kind === "vm"
      ? vm?.cluster_id || clusterID || ""
      : kind === "host"
        ? host?.cluster_id || clusterID || ""
        : appClusterID;

  const place = clusterPlace(data, effectiveClusterID);
  const canReadApp = kind === "app" && allows(access, "app.read", place);
  const appReport = kind === "app" && effectiveClusterID ? ctx.apps?.reports[effectiveClusterID] : undefined;
  const app = canReadApp ? appReport?.applications.find((a) => a.application.id === id) : undefined;
  const appReportBlock = appsReportBlock(
    appReport,
    unavailable || Boolean(effectiveClusterID && ctx.apps?.errors[effectiveClusterID]),
  );

  const vmHost = vm ? data.hosts.find((h) => h.id === vm.host_id) : undefined;
  const vmHostFresh = Boolean(vmHost && !vmHost.revoked && vmHost.connection === "fresh");
  const vmKnown = Boolean(vm && !unavailable && vmHostFresh && vm.freshness === "fresh");

  // Header metadata
  const kindMeta =
    kind === "vm"
      ? { label: "VM", icon: <IconVm size={14} aria-hidden="true" /> }
      : kind === "host"
        ? { label: "Host", icon: <IconHosts size={14} aria-hidden="true" /> }
        : { label: "App", icon: <IconApplication size={14} aria-hidden="true" /> };

  const targetName =
    kind === "vm"
      ? vm?.name || "VM Console"
      : kind === "host"
        ? host?.hostname || host?.id || "Host Console"
        : app?.application.settings.name || "App Console";

  const statusBadge = (() => {
    if (kind === "vm" && vm) {
      if (!vmKnown) return <StatusBadge status="unknown" label="Unknown" size="sm" />;
      const transition = transitionalState(vm.id, data.operations);
      if (transition) return <StatusBadge status="starting" label={transition} size="sm" />;
      return (
        <StatusBadge
          status={vm.state === "shut off" ? "stopped" : vm.state === asleep ? "paused" : vm.state}
          label={vmStateLabel(vm, true)}
          size="sm"
        />
      );
    }
    if (kind === "host" && host) {
      if (host.revoked) return <StatusBadge status="revoked" label="Revoked" size="sm" />;
      if (unavailable) return <StatusBadge status="unknown" label="Unknown" size="sm" />;
      if (host.connection === "fresh") return <StatusBadge status="online" label="Online" size="sm" />;
      if (host.connection === "stale") return <StatusBadge status="stale" label="Stale" size="sm" />;
      return <StatusBadge status="unknown" label="Unknown" size="sm" />;
    }
    if (kind === "app" && app) {
      const st = appState(app, Boolean(appReportBlock));
      return <StatusBadge status={appReportBlock ? "unknown" : app.state} label={st.label} size="sm" />;
    }
    return null;
  })();

  const hasTarget = Boolean((kind === "vm" && vm) || (kind === "host" && host) || (kind === "app" && app));

  // Console canvas rendering
  const consoleFallback = (
    <Box p="xl">
      <EmptyOrStaleState
        variant="loading"
        title="Loading console…"
        description="Initializing embedded console session."
      />
    </Box>
  );

  let canvas: JSX.Element;
  if (kind === "app" && !canReadApp) {
    canvas = (
      <Box p="xl" maw={560} mx="auto" w="100%">
        <InlineAlert
          tone="error"
          title="Permission required"
          icon={<IconNoPermission size={18} aria-hidden="true" />}
        >
          <Stack gap="sm">
            <Text size="sm">{refusal("read applications")}</Text>
            <Group>
              <Button type="button" size="xs" variant="default" leftSection={<IconArrowLeft size={14} aria-hidden="true" />} onClick={onBack}>
                Back
              </Button>
            </Group>
          </Stack>
        </InlineAlert>
      </Box>
    );
  } else if (!hasTarget) {
    canvas = (
      <Box p="xl" maw={560} mx="auto" w="100%">
        {loading || (kind === "app" && canReadApp && !appReport && effectiveClusterID && !ctx.apps?.errors[effectiveClusterID]) ? (
          <EmptyOrStaleState
            variant="loading"
            title="Loading console target…"
            description="Waiting for cluster inventory from Nex Core."
          />
        ) : (
          <EmptyOrStaleState
            variant="empty"
            title="Console target not found"
            description="This resource is unavailable or no longer reported by its cluster."
            actionLabel="Go back"
            onAction={onBack}
          />
        )}
      </Box>
    );
  } else if (kind === "vm" && vm) {
    const canConsole = vmAllows(access, "vm.console", place, vm.protected);
    const canMedia = vmAllows(access, "vm.media", place, vm.protected);
    canvas = !canConsole ? (
      <Box p="xl" maw={560} mx="auto" w="100%">
        <InlineAlert
          tone="error"
          title="Permission required"
          icon={<IconNoPermission size={18} aria-hidden="true" />}
        >
          {refusal("open a VM console")}
        </InlineAlert>
      </Box>
    ) : (
      <Suspense fallback={consoleFallback}>
        <LazyConsole
          key={vm.id}
          name={vm.name}
          guest={vm.guest}
          media={canMedia ? ctx.media.controls(vm) : undefined}
          open={() => openVMConsole(vm.id)}
          disabled={vmConsoleBlocker(vm, vmHost, unavailable)}
        />
      </Suspense>
    );
  } else if (kind === "host" && host) {
    const canConsole = allows(access, "host.console", place);
    canvas = !canConsole ? (
      <Box p="xl" maw={560} mx="auto" w="100%">
        <InlineAlert
          tone="error"
          title="Permission required"
          icon={<IconNoPermission size={18} aria-hidden="true" />}
        >
          {refusal("open a host console")}
        </InlineAlert>
      </Box>
    ) : (
      <Suspense fallback={consoleFallback}>
        <LazyHostConsole
          key={host.id}
          host={host}
          open={ctx.openHostConsole}
          disabled={unavailable ? "Inventory is unavailable." : hostConsoleBlocker(host)}
        />
      </Suspense>
    );
  } else if (kind === "app" && app) {
    const canAppConsole = allows(access, "app.console", place);
    canvas = !canAppConsole ? (
      <Box p="xl" maw={560} mx="auto" w="100%">
        <InlineAlert
          tone="error"
          title="Permission required"
          icon={<IconNoPermission size={18} aria-hidden="true" />}
        >
          {refusal("open an application console")}
        </InlineAlert>
      </Box>
    ) : (
      <Suspense fallback={consoleFallback}>
        <LazyAppConsole
          key={app.application.id}
          api={ctx.api}
          data={data}
          clusterID={effectiveClusterID}
          app={app}
          reportBlock={appReportBlock}
        />
      </Suspense>
    );
  } else {
    canvas = (
      <Box p="xl" maw={560} mx="auto" w="100%">
        <EmptyOrStaleState
          variant="empty"
          title="Console target unavailable"
          actionLabel="Go back"
          onAction={onBack}
        />
      </Box>
    );
  }

  return (
    <Box
      component="main"
      className="console-page"
      data-theme={colorScheme}
      style={{
        height: "100dvh",
        minHeight: "100vh",
        width: "100%",
        display: "flex",
        flexDirection: "column",
        overflow: "hidden",
        backgroundColor: "var(--nex-canvas)",
        fontFamily: "var(--mantine-font-family)",
      }}
    >
      {/* Minimal console header bar that wraps cleanly on narrow mobile viewports */}
      <Box
        component="header"
        style={{
          minHeight: 48,
          flexShrink: 0,
          backgroundColor: "var(--nex-topbar)",
          borderBottom: "1px solid var(--nex-border)",
          padding: "6px 12px",
          display: "flex",
          flexWrap: "wrap",
          alignItems: "center",
          justifyContent: "space-between",
          gap: "6px 12px",
        }}
      >
        <Group gap="xs" wrap="nowrap" style={{ minWidth: 0, flex: "1 1 200px" }}>
          <Button
            type="button"
            variant="subtle"
            color="gray"
            size="compact-sm"
            leftSection={<IconArrowLeft size={15} aria-hidden="true" />}
            onClick={onBack}
          >
            Back
          </Button>
          <Badge
            size="sm"
            variant="light"
            color="nexBlue"
            radius="sm"
            leftSection={kindMeta.icon}
            style={{ flexShrink: 0 }}
          >
            {kindMeta.label}
          </Badge>
          <Text
            component="h1"
            m={0}
            size="sm"
            fw={600}
            truncate
            style={{ minWidth: 0 }}
            title={targetName}
          >
            {targetName}
          </Text>
          {statusBadge && <Box style={{ flexShrink: 0 }}>{statusBadge}</Box>}
        </Group>

        <Group gap="xs" wrap="wrap" style={{ flexShrink: 0 }}>
          {kind === "vm" && vm && (
            <Button
              type="button"
              size="compact-sm"
              variant={telemetryOpen ? "filled" : "light"}
              color="nexBlue"
              leftSection={<IconMetrics size={14} aria-hidden="true" />}
              aria-expanded={telemetryOpen}
              onClick={() => setTelemetryOpen((open) => !open)}
            >
              Telemetry
            </Button>
          )}

          <Tooltip
            label={colorScheme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
            withArrow
          >
            <ActionIcon
              type="button"
              variant="subtle"
              color="gray"
              size="md"
              aria-label={colorScheme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
              onClick={onToggleTheme}
            >
              {colorScheme === "dark" ? (
                <IconLight size={16} aria-hidden="true" />
              ) : (
                <IconDark size={16} aria-hidden="true" />
              )}
            </ActionIcon>
          </Tooltip>

          <Button
            type="button"
            size="compact-sm"
            variant={controlsOpen ? "filled" : "default"}
            color="nexBlue"
            leftSection={<IconConsoleControls size={14} aria-hidden="true" />}
            aria-expanded={controlsOpen}
            disabled={!hasTarget}
            onClick={() => setControlsOpen((open) => !open)}
          >
            Controls
          </Button>
        </Group>
      </Box>

      {notice && (
        <Box
          role="status"
          px="md"
          py={6}
          style={{
            backgroundColor: "var(--nex-surface-subtle)",
            borderBottom: "1px solid var(--nex-border)",
            flexShrink: 0,
          }}
        >
          <Text size="xs" fw={500}>
            {notice}
          </Text>
        </Box>
      )}

      {kind === "vm" && vm && (
        <VMTelemetryStrip key={vm.id} vm={vm} online={vmKnown} open={telemetryOpen} apiRef={apiRef} />
      )}

      {/* Full-viewport embedded console canvas */}
      <Box
        component="section"
        aria-label={`${targetName} console`}
        style={{
          flex: 1,
          minHeight: 0,
          overflow: "hidden",
          display: "flex",
          flexDirection: "column",
        }}
      >
        {canvas}
      </Box>

      {/* Slide-out Controls Drawer */}
      <ResizableDrawer
        opened={controlsOpen && hasTarget}
        onClose={() => setControlsOpen(false)}
        position="right"
        size="md"
        storageKey="nex.controller.console-drawer.width"
        title={
          <Text size="sm" fw={700}>
            {targetName} controls
          </Text>
        }
      >
        {kind === "vm" && vm && (
          <VMControlsDrawerBody
            key={vm.id}
            vm={vm}
            host={vmHost}
            place={place}
            ctx={ctx}
            apiRef={apiRef}
            onNavigate={onNavigate}
            onCloseDrawer={() => setControlsOpen(false)}
          />
        )}
        {kind === "host" && host && (
          <HostControlsDrawerBody
            key={host.id}
            host={host}
            place={place}
            ctx={ctx}
            onNavigate={onNavigate}
            onCloseDrawer={() => setControlsOpen(false)}
          />
        )}
        {kind === "app" && app && appReport && ctx.apps && (
          <AppControlsDrawerBody
            key={`${effectiveClusterID}:${app.application.id}`}
            app={app}
            clusterID={effectiveClusterID}
            report={appReport}
            apps={ctx.apps}
            reportBlock={appReportBlock}
            place={place}
            ctx={ctx}
            apiRef={apiRef}
            onNavigate={onNavigate}
            onCloseDrawer={() => setControlsOpen(false)}
          />
        )}
      </ResizableDrawer>
    </Box>
  );
}

export default ConsolePage;
