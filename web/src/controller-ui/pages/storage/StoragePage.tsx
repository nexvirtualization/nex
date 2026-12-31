// SPDX-License-Identifier: AGPL-3.0-only
// Dedicated top-level Storage page.
// Includes 4-up KPI strip, capacity bar chart, repository cards & table,
// ISO library with live upload & Core URL download progress, StorageDrawer, and Modals.
import { useEffect, useMemo, useRef, useState } from "react";
import {
  ActionIcon,
  Anchor,
  Badge,
  Box,
  Button,
  Card,
  Code,
  Group,
  Loader,
  Progress,
  SegmentedControl,
  SimpleGrid,
  Stack,
  Table,
  Tabs,
  Text,
  Title,
  Tooltip,
  UnstyledButton,
} from "@mantine/core";
import {
  IconClose,
  IconDelete,
  IconDownload,
  IconFolder,
  IconImportVms,
  IconIso,
  IconPlus,
  IconRefresh,
  IconShow,
  IconStorage,
  IconSuccess,
  IconUpload,
  IconWaiting,
  IconZfsPool,
} from "../../../icons";
import {
  ConfirmModal,
  EmptyOrStaleState,
  HostLoadBarChart,
  KpiCard,
  StatusBadge,
  statusTone,
  type ControllerPageProps,
  type StackedBarItem,
} from "../..";
import { allows, clusterPlace, refusal } from "../../../access";
import { relativeTime, statusLabel } from "../../../labels";
import type { Media, Storage, StorageInitialization } from "../../../managed";
import type { ISODownloadProgress } from "../../../types";
import { StorageDrawer } from "./StorageDrawer";
import {
  CreateZFSPoolModal,
  DeleteISOModal,
  DeleteStorageModal,
  DownloadISOModal,
  RegisterStorageModal,
  UploadISOModal,
  defaultLocalStorage,
  formatBytes,
  formatRate,
  formatTimeLeft,
  hostStorageInitializations,
  hostZFSProvisionOutcomes,
  isSharedStorage,
  iscsiInitializationAbandonable,
  mediaDiscardable,
  mediaRemovable,
  storageAccessStatus,
  storageBlockedReason,
  storageBrowsable,
  storageCheckedLabel,
  storageKindMeta,
  storageLifecycleReady,
  storageOwnerFresh,
  storagePathsDegraded,
  storageScopeBadge,
  storageSourceLabel,
} from "./StorageModals";
import { ImportVMsModal, storageImportVMsBlocker } from "./StorageImportModal";
import { storageCapacity } from "../../../storage-model";

// ISO download progress between samples uses the measured transfer rate.

function LiveCoreDownloadRow({
  name,
  hostName,
  download,
}: {
  name: string;
  hostName: string;
  download: ISODownloadProgress;
}) {
  const sampleRef = useRef({
    done: download.received_bytes,
    total: download.total_bytes,
    at: Date.now(),
  });
  const shownRef = useRef(download.received_bytes);

  if (
    sampleRef.current.done !== download.received_bytes ||
    sampleRef.current.total !== download.total_bytes
  ) {
    if (
      download.received_bytes < sampleRef.current.done ||
      download.total_bytes !== sampleRef.current.total
    ) {
      shownRef.current = download.received_bytes;
    }
    sampleRef.current = {
      done: download.received_bytes,
      total: download.total_bytes,
      at: Date.now(),
    };
  }

  const [now, setNow] = useState(() => Date.now());
  const moving = Boolean(download.bytes_per_second && download.bytes_per_second > 0);

  useEffect(() => {
    if (!moving) return;
    const timer = window.setInterval(() => setNow(Date.now()), 500);
    return () => window.clearInterval(timer);
  }, [moving]);

  const elapsed = Math.min(20_000, Math.max(0, now - sampleRef.current.at));
  const extrapolated =
    download.received_bytes + ((download.bytes_per_second || 0) * elapsed) / 1000;
  const clamped = download.total_bytes
    ? Math.min(download.total_bytes, extrapolated)
    : extrapolated;
  shownRef.current = moving ? Math.max(shownRef.current, clamped) : download.received_bytes;

  const done = shownRef.current;
  const total = download.total_bytes;
  const percent = total && total > 0 ? Math.min(100, Math.floor((done / total) * 100)) : undefined;
  const rate = download.bytes_per_second || 0;

  return (
    <Card className="nex-card" radius="md" padding="sm">
      <Stack gap={6}>
        <Group justify="space-between" wrap="wrap" gap="xs">
          <Group gap="xs">
            <IconDownload size={26} />
            <Box>
              <Text size="xs" fw={700}>
                Downloading {name}
              </Text>
              <Text size="11px" c="dimmed">
                Host {hostName} · Core URL download
              </Text>
            </Box>
          </Group>
          <Group gap="xs">
            {rate > 0 && (
              <Badge size="xs" variant="light" color="nexBlue">
                {formatRate(rate)}
              </Badge>
            )}
            <Badge size="xs" variant="filled" color="nexBlue">
              {percent !== undefined ? `${percent}%` : "Downloading"}
            </Badge>
          </Group>
        </Group>

        {percent !== undefined ? (
          <Progress value={percent} size="sm" radius="sm" color="nexBlue" animated />
        ) : (
          <Group gap="xs" role="status" aria-label={`Downloading ${name}`}>
            <Loader size="xs" color="nexBlue" />
            <Text size="xs" c="dimmed">
              In progress
            </Text>
          </Group>
        )}

        <Group justify="space-between">
          <Text size="11px" c="dimmed">
            {total
              ? `${formatBytes(done)} of ${formatBytes(total)}`
              : formatBytes(done)}
          </Text>
          {moving && total && total > done && (
            <Text size="11px" c="dimmed">
              {formatTimeLeft((total - done) / rate)}
            </Text>
          )}
        </Group>
      </Stack>
    </Card>
  );
}


export function StoragePage(props: ControllerPageProps) {
  return <ScopedStoragePage key={props.clusterID} {...props} />;
}

function ScopedStoragePage({
  ctx,
  clusterID,
  searchQuery,
  routeParams,
  onNavigate,
  onNotify,
  drawerTarget,
  onOpenDrawer,
}: ControllerPageProps) {
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;
  const reloadRef = useRef(ctx.reload);
  reloadRef.current = ctx.reload;

  const isAllClusters = !clusterID || clusterID === "*";
  const selectedCluster = isAllClusters
    ? undefined
    : ctx.data.clusters.find((c) => c.id === clusterID);

  // Active tab syncs with routeParams (?tab=isos)
  const initialTab = routeParams.get("tab") === "isos" ? "isos" : "repositories";
  const [activeTab, setActiveTab] = useState<string>(initialTab);
  const [repoView, setRepoView] = useState<"cards" | "table">("cards");
  useEffect(() => {
    const param = routeParams.get("tab");
    if (param === "isos" || param === "repositories") setActiveTab(param);
  }, [routeParams]);

  function selectTab(tab: string) {
    if (tab === activeTab) return;
    setActiveTab(tab);
    void ctx.reload();
  }

  // Modal states
  const [registerOpen, setRegisterOpen] = useState(false);
  const [editTarget, setEditTarget] = useState<Storage | null>(null);
  const [zfsOpen, setZfsOpen] = useState(false);
  const [zfsAddHostTarget, setZfsAddHostTarget] = useState<{
    repositoryID: string;
    clusterID: string;
    name: string;
    hostID: string;
  } | null>(null);
  const [deleteStorageTarget, setDeleteStorageTarget] = useState<Storage | null>(null);
  const [importVMsTargetID, setImportVMsTargetID] = useState<string | null>(null);
  const [uploadISOOpen, setUploadISOOpen] = useState(false);
  const [downloadISOOpen, setDownloadISOOpen] = useState(false);
  const [deleteISOTarget, setDeleteISOTarget] = useState<Media | null>(null);
  const [abandonTarget, setAbandonTarget] = useState<StorageInitialization | null>(null);
  const [abandonBusy, setAbandonBusy] = useState(false);
  const [abandonError, setAbandonError] = useState("");

  // Scoped datasets
  const scopedHosts = useMemo(
    () =>
      ctx.data.hosts.filter(
        (h) => !h.revoked && (isAllClusters || h.cluster_id === clusterID),
      ),
    [ctx.data.hosts, isAllClusters, clusterID],
  );

  const staleHosts = useMemo(
    () => scopedHosts.filter((h) => h.connection !== "fresh"),
    [scopedHosts],
  );

  const scopedStorage = useMemo(
    () =>
      ctx.data.storage.filter(
        (s) => (isAllClusters || s.cluster_id === clusterID) && Boolean(s.id || s.operation_id),
      ),
    [ctx.data.storage, isAllClusters, clusterID],
  );

  const scopedMedia = useMemo(
    () =>
      ctx.data.media.filter((m) => isAllClusters || m.cluster_id === clusterID),
    [ctx.data.media, isAllClusters, clusterID],
  );

  const unfinishedInitializations = useMemo(() => {
    const masters = ctx.data.clusters
      .filter((c) => isAllClusters || c.id === clusterID)
      .map((c) => ctx.data.hosts.find((h) => h.id === c.master_host_id))
      .filter((h): h is NonNullable<typeof h> => Boolean(h));
    return masters.flatMap((m) =>
      hostStorageInitializations(m).filter((init) => init.host_id === m.id),
    );
  }, [ctx.data.clusters, ctx.data.hosts, isAllClusters, clusterID]);

  // Search filter
  const q = searchQuery.trim().toLowerCase();
  const filteredStorage = useMemo(() => {
    if (!q) return scopedStorage;
    return scopedStorage.filter((s) => {
      const host = ctx.data.hosts.find((h) => h.id === s.host_id)?.hostname || "";
      const cluster = ctx.data.clusters.find((c) => c.id === s.cluster_id)?.name || "";
      return [
        s.name,
        s.kind || "local",
        s.path,
        storageSourceLabel(s),
        host,
        cluster,
        s.status,
      ]
        .join(" ")
        .toLowerCase()
        .includes(q);
    });
  }, [scopedStorage, q, ctx.data.hosts, ctx.data.clusters]);

  const filteredMedia = useMemo(() => {
    if (!q) return scopedMedia;
    return scopedMedia.filter((m) => {
      const store = ctx.data.storage.find((s) => s.id === m.storage_id)?.name || "";
      const host = ctx.data.hosts.find((h) => h.id === m.host_id)?.hostname || "";
      return [m.name, store, host, m.status].join(" ").toLowerCase().includes(q);
    });
  }, [scopedMedia, q, ctx.data.storage, ctx.data.hosts]);

  const awaitingStores = useMemo(
    () => filteredStorage.filter((s) => Boolean(s.id && s.recovery_manifest?.pending?.length)),
    [filteredStorage],
  );
  const totalAwaitingVMs = useMemo(
    () =>
      awaitingStores.reduce((sum, s) => sum + (s.recovery_manifest?.pending?.length || 0), 0),
    [awaitingStores],
  );
  const importVMsTarget = importVMsTargetID
    ? ctx.data.storage.find((s) => s.id === importVMsTargetID) || null
    : null;
  const importVMsCluster = importVMsTarget
    ? ctx.data.clusters.find((c) => c.id === importVMsTarget.cluster_id)
    : undefined;

  // Live Core ISO downloads from host.inventory.managed.iso_downloads
  const activeCoreDownloads = useMemo(() => {
    const rows: { key: string; name: string; hostName: string; download: ISODownloadProgress }[] = [];
    for (const host of scopedHosts) {
      if (host.connection !== "fresh") continue;
      const list = host.inventory?.managed?.iso_downloads || [];
      for (const dl of list) {
        const media = ctx.data.media.find((m) => m.operation_id === dl.operation_id);
        rows.push({
          key: `${host.id}:${dl.operation_id}`,
          name: media?.name || `ISO download (${dl.operation_id.slice(0, 8)})`,
          hostName: host.hostname,
          download: dl,
        });
      }
    }
    return rows;
  }, [scopedHosts, ctx.data.media]);

  // Permissions for top-level actions
  const actionPlace = selectedCluster
    ? { cluster_id: selectedCluster.id, site_id: selectedCluster.site_id }
    : undefined;
  const canManageAny = allows(ctx.access, "storage.manage", actionPlace);
  const canEraseAny =
    canManageAny && allows(ctx.access, "storage.erase", actionPlace);
  const canManageMediaAny = allows(ctx.access, "media.manage", actionPlace);

  // KPI metrics (only count fresh observations for capacity so stale hosts never masquerade as live)
  const kpis = useMemo(() => {
    let healthyCount = 0;
    let attentionCount = 0;
    let sharedCount = 0;
    let localCount = 0;
    let totalBytes = 0;
    let usedBytes = 0;
    let reportedCount = 0;

    for (const s of scopedStorage) {
      const fresh = storageOwnerFresh(s, ctx.data.hosts);
      const state = fresh ? storageAccessStatus(s) : "stale";
      if (statusTone(state) === "ok") healthyCount += 1;
      else attentionCount += 1;

      if (isSharedStorage(s)) sharedCount += 1;
      else localCount += 1;

      const capacity = storageCapacity(s, ctx.data.hosts);
      if (capacity > 0) {
        totalBytes += capacity;
        usedBytes += Math.max(0, capacity - (s.access?.available_bytes ?? 0));
        reportedCount += 1;
      }
    }

    const usedPct = totalBytes > 0 ? Math.round((usedBytes / totalBytes) * 100) : null;
    const readyISOs = scopedMedia.filter((m) => m.status === "succeeded");
    const totalISOBytes = readyISOs.reduce((sum, m) => sum + (m.size_bytes || 0), 0);

    return {
      totalPools: scopedStorage.length,
      healthyCount,
      attentionCount,
      sharedCount,
      localCount,
      totalBytes,
      usedBytes,
      freeBytes: Math.max(0, totalBytes - usedBytes),
      usedPct,
      reportedCount,
      readyISOCount: readyISOs.length,
      totalISOCount: scopedMedia.length,
      totalISOBytes,
    };
  }, [scopedStorage, scopedMedia, ctx.data.hosts]);

  // Capacity chart data (Used % vs Free % per repository with reported capacity, highest usage first)
  const { capacityChartData, totalCapacityRepos } = useMemo(() => {
    const withCapacity = filteredStorage
      .filter(
        (s) =>
          s.access?.total_bytes &&
          s.access.total_bytes > 0 &&
          s.access.available_bytes !== undefined,
      )
      .map((s) => {
        const total = s.access!.total_bytes!;
        const free = Math.max(0, s.access!.available_bytes!);
        const used = Math.max(0, total - free);
        const usedPct = Math.min(100, Math.round((used / total) * 1000) / 10);
        const freePct = Math.max(0, Math.round((100 - usedPct) * 10) / 10);
        return {
          label: s.name.length > 18 ? `${s.name.slice(0, 17)}…` : s.name,
          primary: usedPct,
          secondary: freePct,
        };
      })
      .sort((a, b) => b.primary - a.primary);
    return {
      capacityChartData: withCapacity.slice(0, 12) as StackedBarItem[],
      totalCapacityRepos: withCapacity.length,
    };
  }, [filteredStorage]);

  const notify = (message: string, tone: "info" | "success" | "warning" | "error" = "info") => {
    onNotify(message, { tone });
  };

  async function handleAbandonInitialization() {
    if (!abandonTarget || abandonBusy || ctx.unavailable) return;
    setAbandonBusy(true);
    setAbandonError("");
    try {
      const outcome = await apiRef.current<{ status: string; error?: string }>(
        "storage/abandon-initialization",
        "POST",
        {
          request_id: abandonTarget.operation_id,
          cluster_id: abandonTarget.cluster_id,
          host_id: abandonTarget.host_id,
        },
      );
      if (outcome.status !== "succeeded") {
        throw new Error(outcome.error || "Core did not abandon this initialization.");
      }
      await reloadRef.current();
      notify(
        `Initialization of ${abandonTarget.name} abandoned. The LUN is free again.`,
        "success",
      );
      setAbandonTarget(null);
    } catch (e) {
      setAbandonError((e as Error).message);
    } finally {
      setAbandonBusy(false);
    }
  }

  const scopeSummary = selectedCluster
    ? `Cluster ${selectedCluster.name} · ${scopedHosts.length} ${scopedHosts.length === 1 ? "host" : "hosts"}`
    : `All clusters (${ctx.data.clusters.length}) · ${scopedHosts.length} ${scopedHosts.length === 1 ? "host" : "hosts"}`;

  const uploadBannerVisible = Boolean(
    ctx.upload &&
      (ctx.upload.state === "uploading" ||
        ctx.upload.state === "failed" ||
        ctx.upload.state === "cancelled"),
  );

  // Initial loading / unavailable error states
  if (ctx.loading && ctx.data.storage.length === 0 && ctx.data.hosts.length === 0) {
    return (
      <Stack gap="md">
        <Title order={2} fz={22} fw={700}>
          Storage
        </Title>
        <EmptyOrStaleState
          variant="loading"
          title="Loading cluster storage inventory…"
          description="Reading storage repositories, host access observations, and ISO media from Nex Core."
        />
      </Stack>
    );
  }

  return (
    <Stack gap="md">
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <Box>
          <Title order={2} fz={22} fw={700} lh={1.2}>
            Storage
          </Title>
          <Text size="xs" mt={3} c="dimmed">
            {scopeSummary} · Cluster storage pools, shared repositories, and ISO library
          </Text>
        </Box>

        <Group gap="xs" wrap="wrap">
          <Button
            size="xs"
            variant="default"
            leftSection={<IconRefresh size={14} />}
            loading={ctx.busy}
            onClick={() => void ctx.reload()}
          >
            Refresh
          </Button>
          <Tooltip
            label={
              !canEraseAny
                ? refusal("create ZFS storage pools (requires storage.manage and storage.erase)")
                : !ctx.data.clusters.length
                  ? "Enroll a host first"
                  : "Provision a new local ZFS pool from host disks"
            }
            withArrow
          >
            <Button
              size="xs"
              variant="light"
              color="nexBlue"
              leftSection={<IconZfsPool size={14} />}
              disabled={!canEraseAny || ctx.unavailable || ctx.data.clusters.length === 0}
              onClick={() => {
                setZfsAddHostTarget(null);
                setZfsOpen(true);
              }}
            >
              Create ZFS pool
            </Button>
          </Tooltip>
          <Tooltip
            label={
              !canManageAny
                ? refusal("register storage")
                : !ctx.data.clusters.length
                  ? "Enroll a host first"
                  : "Register Local, External NFS, SMB3, Shared iSCSI, or existing ZFS storage"
            }
            withArrow
          >
            <Button
              size="xs"
              color="nexBlue"
              leftSection={<IconPlus size={14} />}
              disabled={!canManageAny || ctx.unavailable || ctx.data.clusters.length === 0}
              onClick={() => {
                setEditTarget(null);
                setRegisterOpen(true);
              }}
            >
              Register storage
            </Button>
          </Tooltip>
        </Group>
      </Group>

      {ctx.unavailable && (
        <EmptyOrStaleState
          variant="error"
          compact
          title="Controller inventory unavailable"
          description="Storage state and capacity could not be refreshed. Actions are disabled until inventory reloads."
          actionLabel="Retry"
          busy={ctx.busy}
          onAction={() => void ctx.reload()}
        />
      )}

      {!ctx.unavailable && staleHosts.length > 0 && (
        <EmptyOrStaleState
          variant="stale"
          compact
          title={`${staleHosts.length} ${staleHosts.length === 1 ? "host is" : "hosts are"} not reporting`}
          description={`Hosts ${staleHosts.map((h) => h.hostname).join(", ")} are offline or stale. Storage access and capacity from those hosts show last-reported values as Unknown. Local storage remains host-scoped and is never portrayed as shared.`}
          actionLabel="Refresh inventory"
          busy={ctx.busy}
          onAction={() => void ctx.reload()}
        />
      )}

      {/* 4-Up KPI Strip */}
      <SimpleGrid cols={{ base: 1, xs: 2, lg: 4 }} spacing="sm">
        <KpiCard
          label="Storage Pools"
          value={kpis.totalPools}
          badge="CLUSTER"
          badgeColor="nexBlue"
          delta={
            kpis.attentionCount > 0
              ? `${kpis.attentionCount} attention`
              : kpis.totalPools > 0
                ? "All healthy"
                : undefined
          }
          deltaTone={kpis.attentionCount > 0 ? "negative" : "positive"}
          caption={`${kpis.healthyCount} healthy · ${kpis.localCount} local/per-host`}
          onClick={() => selectTab("repositories")}
        />
        <KpiCard
          label="Shared Repositories"
          value={kpis.sharedCount}
          badge="SHARED"
          badgeColor="nexBlue"
          caption={
            kpis.sharedCount > 0
              ? "NFS, SMB & shared iSCSI LVM"
              : "No shared storage registered"
          }
          onClick={() => selectTab("repositories")}
        />
        <KpiCard
          label="Total Capacity"
          value={kpis.totalBytes > 0 ? formatBytes(kpis.totalBytes) : "Unknown"}
          badge="CAPACITY"
          badgeColor="nexBlue"
          delta={kpis.usedPct !== null ? `${kpis.usedPct}% used` : undefined}
          deltaTone={
            kpis.usedPct !== null && kpis.usedPct >= 85 ? "negative" : "neutral"
          }
          caption={
            kpis.totalBytes > 0
              ? `${formatBytes(kpis.usedBytes)} used · ${formatBytes(kpis.freeBytes)} free`
              : "Waiting for fresh host reports"
          }
        />
        <KpiCard
          label="ISO Images"
          value={kpis.readyISOCount}
          badge="MEDIA"
          badgeColor="nexBlue"
          delta={
            activeCoreDownloads.length > 0 || ctx.upload?.state === "uploading"
              ? `${activeCoreDownloads.length + (ctx.upload?.state === "uploading" ? 1 : 0)} active`
              : undefined
          }
          deltaTone="positive"
          caption={
            kpis.readyISOCount > 0
              ? `${formatBytes(kpis.totalISOBytes)} ready · ${kpis.totalISOCount} total records`
              : "Upload or download installer ISOs"
          }
          onClick={() => selectTab("isos")}
        />
      </SimpleGrid>

      {/* Main Storage Tabs */}
      <Tabs
        value={activeTab}
        onChange={(val) => selectTab(val || "repositories")}
        variant="pills"
        color="nexBlue"
        radius="md"
      >
        <Tabs.List className="nex-card" w="fit-content" maw="100%" p={4} mb="md" style={{ gap: 4 }}>
          <Tabs.Tab value="repositories" leftSection={<IconStorage size={14} />}>
            Repositories &amp; Pools ({filteredStorage.length})
          </Tabs.Tab>
          <Tabs.Tab value="isos" leftSection={<IconIso size={14} />}>
            ISO Library ({filteredMedia.length})
          </Tabs.Tab>
        </Tabs.List>

        {/* Tab 1: Repositories & Pools */}
        <Tabs.Panel value="repositories">
          <Stack gap="md">
            {filteredStorage.length === 0 ? (
              <EmptyOrStaleState
                variant="empty"
                title={
                  searchQuery
                    ? `No storage repositories match "${searchQuery}"`
                    : "No storage repositories registered"
                }
                description={
                  searchQuery
                    ? "Try searching by repository name, kind (NFS, iSCSI, ZFS, Local), source path, or host name."
                    : "Register a local directory, External NFS export, SMB3 share, Shared iSCSI LUN, or provision a new local ZFS pool."
                }
                actionLabel={!searchQuery && canManageAny ? "Register storage" : undefined}
                onAction={
                  !searchQuery && canManageAny
                    ? () => {
                        setEditTarget(null);
                        setRegisterOpen(true);
                      }
                    : undefined
                }
              />
            ) : (
              <>
                <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                  <Box>
                    <Text fw={700} size="sm">
                      Cluster storage registrations
                    </Text>
                    <Text size="11.5px" c="dimmed">
                      Inspect host access, browse files or volumes, recheck reachability, or detach
                      registrations
                    </Text>
                  </Box>
                  <Group gap="xs" wrap="wrap">
                    <Badge size="xs" variant="light" color="nexBlue">
                      {filteredStorage.length}{" "}
                      {filteredStorage.length === 1 ? "repository" : "repositories"}
                    </Badge>
                    <SegmentedControl
                      size="xs"
                      color="nexBlue"
                      aria-label="Storage repository view"
                      value={repoView}
                      onChange={(val) => setRepoView(val === "table" ? "table" : "cards")}
                      data={[
                        { value: "cards", label: "Cards" },
                        { value: "table", label: "Table" },
                      ]}
                    />
                  </Group>
                </Group>

                {repoView === "cards" ? (
                  /* Responsive 2-Column Storage Repository Cards */
                  <SimpleGrid cols={{ base: 1, md: 2 }} spacing="md">
                    {filteredStorage.map((s) => {
                      const ownerFresh = storageOwnerFresh(s, ctx.data.hosts);
                      const status = ownerFresh ? storageAccessStatus(s) : "stale";
                      const kindMeta = storageKindMeta(s.kind);
                      const scopeMeta = storageScopeBadge(s, ctx.data.hosts);
                      const total = s.access?.total_bytes ?? 0;
                      const free = s.access?.available_bytes;
                      const hasCap = total > 0 && free !== undefined && free >= 0;
                      const used = hasCap ? Math.max(0, total - free!) : 0;
                      const pct = hasCap ? Math.min(100, Math.round((used / total) * 100)) : 0;
                      const barColor = pct >= 90 ? "red" : pct >= 75 ? "orange" : kindMeta.color;
                      const vmCount = ctx.data.vms.filter(
                        (vm) =>
                          vm.cluster_id === s.cluster_id &&
                          vm.spec?.disks?.some((d) => d.storage_id === s.id),
                      ).length;
                      const pendingImportCount = s.recovery_manifest?.pending?.length || 0;
                      const clusterName =
                        ctx.data.clusters.find((c) => c.id === s.cluster_id)?.name || s.cluster_id;
                      const openStore = () => {
                        if (s.id) {
                          onOpenDrawer({
                            kind: "storage",
                            id: s.id,
                            clusterID: s.cluster_id,
                            tab: "summary",
                          });
                        }
                      };

                      return (
                        <Card
                          key={s.id || `op:${s.operation_id}`}
                          className="nex-card nex-card-hover"
                          radius="md"
                          padding="md"
                          style={{ cursor: s.id ? "pointer" : undefined }}
                          onClick={openStore}
                        >
                          <Stack gap="sm">
                            <Group justify="space-between" align="flex-start" wrap="nowrap" gap="xs">
                              <Group gap={8} wrap="nowrap" style={{ minWidth: 0 }}>
                                <IconStorage size={30} aria-hidden="true" />
                                <Box style={{ minWidth: 0 }}>
                                  {s.id ? (
                                    <UnstyledButton
                                      type="button"
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        openStore();
                                      }}
                                      style={{
                                        display: "block",
                                        maxWidth: "100%",
                                        textAlign: "left",
                                        borderRadius: "var(--mantine-radius-xs)",
                                      }}
                                    >
                                      <Text fw={700} size="sm" truncate>
                                        {s.name}
                                      </Text>
                                    </UnstyledButton>
                                  ) : (
                                    <Text fw={700} size="sm" truncate>
                                      {s.name}
                                    </Text>
                                  )}
                                  <Text size="11px" truncate c="dimmed">
                                    Cluster {clusterName} · {storageSourceLabel(s)}
                                  </Text>
                                </Box>
                              </Group>
                              <StatusBadge
                                status={status}
                                label={ownerFresh ? undefined : "Unknown"}
                                size="xs"
                              />
                            </Group>

                            <Group gap={6} wrap="wrap">
                              <Badge size="xs" variant="light" color={kindMeta.color} radius="sm">
                                {kindMeta.label}
                              </Badge>
                              <Badge size="xs" variant="light" color={scopeMeta.color} radius="sm">
                                {scopeMeta.label}
                              </Badge>
                              {pendingImportCount > 0 && (
                                <Badge size="xs" variant="light" color="orange" radius="sm">
                                  {pendingImportCount} awaiting import
                                </Badge>
                              )}
                              {s.recovery_manifest?.error && (
                                <Badge size="xs" variant="light" color="orange" radius="sm">
                                  Recovery record problem
                                </Badge>
                              )}
                              {storagePathsDegraded(s, ctx.data.hosts) && (
                                <Badge size="xs" variant="light" color="orange" radius="sm">
                                  Paths degraded
                                </Badge>
                              )}
                            </Group>

                            <Box>
                              <Group justify="space-between" mb={5}>
                                <Text size="xs" fw={600}>
                                  {hasCap
                                    ? `${ownerFresh ? "" : "Last: "}${formatBytes(used)} / ${formatBytes(total)}`
                                    : "Capacity not reported"}
                                </Text>
                                {hasCap && (
                                  <Text size="xs" fw={600} c="dimmed">
                                    {pct}% used
                                  </Text>
                                )}
                              </Group>
                              <Progress value={hasCap ? pct : 0} size="md" radius="sm" color={barColor} />
                            </Box>

                            <Group
                              className="nex-subtle-box"
                              justify="space-between"
                              wrap="wrap"
                              gap="xs"
                              px="xs"
                              py={5}
                              style={{ borderRadius: "var(--mantine-radius-sm)" }}
                            >
                              <Group gap={5} wrap="nowrap">
                                {ownerFresh && statusTone(status) === "ok" ? (
                                  <IconSuccess size={14} aria-hidden="true" />
                                ) : (
                                  <IconWaiting size={14} aria-hidden="true" />
                                )}
                                <Text size="11px" c="dimmed">
                                  {s.access?.observed_at &&
                                  storageCheckedLabel(s.access.observed_at) !== "Not checked"
                                    ? `Checked ${relativeTime(s.access.observed_at)}`
                                    : "Not checked"}{" "}
                                  · {vmCount} {vmCount === 1 ? "VM" : "VMs"}
                                </Text>
                              </Group>
                              {s.access?.error && (
                                <Text size="11px" c="red" truncate maw={240} title={s.access.error}>
                                  {s.access.error}
                                </Text>
                              )}
                            </Group>
                          </Stack>
                        </Card>
                      );
                    })}
                  </SimpleGrid>
                ) : (
                  /* Clean Table of Cluster Storage Registrations */
                  <Card className="nex-card" radius="md" padding="md">
                    <Table.ScrollContainer minWidth={780}>
                      <Table className="nex-table" highlightOnHover verticalSpacing="xs">
                        <Table.Thead>
                          <Table.Tr>
                            <Table.Th>Name &amp; source</Table.Th>
                            <Table.Th>Kind</Table.Th>
                            <Table.Th>Scope &amp; reachability</Table.Th>
                            <Table.Th w={180}>Capacity</Table.Th>
                            <Table.Th>Status</Table.Th>
                            <Table.Th ta="right">Actions</Table.Th>
                          </Table.Tr>
                        </Table.Thead>
                        <Table.Tbody>
                          {filteredStorage.map((s) => {
                            const place = clusterPlace(ctx.data, s.cluster_id);
                            const canManage = allows(ctx.access, "storage.manage", place);
                            const canDelete = allows(ctx.access, "storage.delete", place);
                            const ownerFresh = storageOwnerFresh(s, ctx.data.hosts);
                            const cluster = ctx.data.clusters.find((c) => c.id === s.cluster_id);
                            const master = cluster
                              ? ctx.data.hosts.find((h) => h.id === cluster.master_host_id)
                              : undefined;
                            const lifecycleReady = storageLifecycleReady(s);
                            const lifecycleWhy = !ownerFresh
                              ? storageBlockedReason(s, ctx.data.hosts)
                              : !lifecycleReady
                                ? "Wait for this repository to finish setting up."
                                : "";
                            const canBrowse =
                              Boolean(s.id) &&
                              canManage &&
                              storageBrowsable(s) &&
                              ownerFresh &&
                              lifecycleReady &&
                              !s.tombstone;
                            const browseTitle = !canManage
                              ? refusal("browse files")
                              : !storageBrowsable(s)
                                ? "Block iSCSI storage uses Volumes tab instead of Files"
                                : lifecycleWhy || "Browse files";

                            const kindMeta = storageKindMeta(s.kind);
                            const scopeMeta = storageScopeBadge(s, ctx.data.hosts);
                            const status = ownerFresh ? storageAccessStatus(s) : "stale";

                            const total = s.access?.total_bytes ?? 0;
                            const free = s.access?.available_bytes;
                            const hasCap = total > 0 && free !== undefined && free >= 0;
                            const used = hasCap ? Math.max(0, total - free!) : 0;
                            const pct = hasCap
                              ? Math.min(100, Math.round((used / total) * 100))
                              : 0;
                            const barColor =
                              pct >= 90 ? "red" : pct >= 75 ? "orange" : "nexBlue";

                            const recheckDisabled =
                              ctx.busy ||
                              ctx.unavailable ||
                              !s.id ||
                              !canManage ||
                              Boolean(lifecycleWhy);
                            const detachDisabled =
                              ctx.busy ||
                              ctx.unavailable ||
                              !s.id ||
                              !canDelete ||
                              s.tombstone ||
                              defaultLocalStorage(s) ||
                              Boolean(lifecycleWhy);
                            const pendingImportCount = s.recovery_manifest?.pending?.length || 0;
                            const importVMsBlocker = storageImportVMsBlocker(
                              s,
                              master,
                              canManage ? "" : refusal("change storage"),
                            );
                            const importVMsDisabled =
                              ctx.busy ||
                              ctx.unavailable ||
                              !s.id ||
                              Boolean(importVMsBlocker);

                            return (
                              <Table.Tr key={s.id || `op:${s.operation_id}`}>
                                <Table.Td>
                                  <Text size="xs" fw={600}>
                                    {s.name}
                                  </Text>
                                  <Text
                                    size="11px"
                                    truncate
                                    maw={260}
                                    c="dimmed"
                                  >
                                    {storageSourceLabel(s)}
                                  </Text>
                                </Table.Td>
                                <Table.Td>
                                  <Badge size="xs" variant="light" color={kindMeta.color} radius="sm">
                                    {kindMeta.label}
                                  </Badge>
                                </Table.Td>
                                <Table.Td>
                                  <Group gap={4} wrap="wrap">
                                    <Badge size="xs" variant="light" color={scopeMeta.color} radius="sm">
                                      {scopeMeta.label}
                                    </Badge>
                                    {s.recovery_manifest?.error && (
                                      <Badge size="xs" variant="light" color="orange" radius="sm">
                                        Recovery record problem
                                      </Badge>
                                    )}
                                    {storagePathsDegraded(s, ctx.data.hosts) && (
                                      <Badge size="xs" variant="light" color="orange" radius="sm">
                                        Paths degraded
                                      </Badge>
                                    )}
                                  </Group>
                                </Table.Td>
                                <Table.Td>
                                  {hasCap ? (
                                    <Stack gap={3}>
                                      <Group justify="space-between" gap={4}>
                                        <Text size="11px" fw={600}>
                                          {formatBytes(used)} / {formatBytes(total)}
                                        </Text>
                                        <Text size="11px" c="dimmed">
                                          {pct}%
                                        </Text>
                                      </Group>
                                      <Progress value={pct} size="xs" radius="sm" color={barColor} />
                                    </Stack>
                                  ) : (
                                    <Text size="xs" c="dimmed">
                                      Not reported
                                    </Text>
                                  )}
                                </Table.Td>
                                <Table.Td>
                                  <StatusBadge
                                    status={status}
                                    label={ownerFresh ? undefined : "Unknown"}
                                    size="xs"
                                  />
                                  {s.access?.error && (
                                    <Text size="11px" c="red" truncate maw={240} title={s.access.error}>
                                      {s.access.error}
                                    </Text>
                                  )}
                                </Table.Td>
                                <Table.Td>
                                  <Group gap={4} justify="flex-end" wrap="nowrap">
                                    {pendingImportCount > 0 && (
                                      <Tooltip
                                        label={
                                          importVMsBlocker ||
                                          `Import ${pendingImportCount} awaiting VM${pendingImportCount === 1 ? "" : "s"}`
                                        }
                                        withArrow
                                      >
                                        <ActionIcon
                                          size="sm"
                                          variant="subtle"
                                          color="nexBlue"
                                          aria-label={`Import VMs from ${s.name}`}
                                          disabled={importVMsDisabled}
                                          onClick={() => setImportVMsTargetID(s.id)}
                                        >
                                          <IconImportVms size={15} aria-hidden="true" />
                                        </ActionIcon>
                                      </Tooltip>
                                    )}
                                    <Tooltip label="Inspect storage" withArrow>
                                      <ActionIcon
                                        size="sm"
                                        variant="subtle"
                                        color="nexBlue"
                                        aria-label={`Inspect ${s.name}`}
                                        disabled={!s.id}
                                        onClick={() =>
                                          onOpenDrawer({
                                            kind: "storage",
                                            id: s.id,
                                            clusterID: s.cluster_id,
                                            tab: "summary",
                                          })
                                        }
                                      >
                                        <IconShow size={15} aria-hidden="true" />
                                      </ActionIcon>
                                    </Tooltip>
                                    <Tooltip label={browseTitle} withArrow>
                                      <ActionIcon
                                        size="sm"
                                        variant="subtle"
                                        color="nexBlue"
                                        aria-label={`Browse files on ${s.name}`}
                                        disabled={!canBrowse}
                                        onClick={() =>
                                          onOpenDrawer({
                                            kind: "storage",
                                            id: s.id,
                                            clusterID: s.cluster_id,
                                            tab: "files",
                                          })
                                        }
                                      >
                                        <IconFolder size={15} aria-hidden="true" />
                                      </ActionIcon>
                                    </Tooltip>
                                    <Tooltip
                                      label={
                                        !canManage
                                          ? refusal("recheck storage")
                                          : lifecycleWhy || "Recheck access"
                                      }
                                      withArrow
                                    >
                                      <ActionIcon
                                        size="sm"
                                        variant="subtle"
                                        color="gray"
                                        aria-label={`Recheck access for ${s.name}`}
                                        disabled={recheckDisabled}
                                        onClick={() => ctx.dialogs.recheckStorage(s.id)}
                                      >
                                        <IconRefresh size={15} aria-hidden="true" />
                                      </ActionIcon>
                                    </Tooltip>
                                    <Tooltip
                                      label={
                                        !canDelete
                                          ? refusal("detach storage")
                                          : defaultLocalStorage(s)
                                            ? "Default host storage cannot be detached"
                                            : lifecycleWhy || "Detach storage"
                                      }
                                      withArrow
                                    >
                                      <ActionIcon
                                        size="sm"
                                        variant="subtle"
                                        color="red"
                                        aria-label={`Detach ${s.name}`}
                                        disabled={detachDisabled}
                                        onClick={() => setDeleteStorageTarget(s)}
                                      >
                                        <IconDelete size={15} aria-hidden="true" />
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

                {/* Capacity bar chart */}
                {capacityChartData.length > 0 && (
                  <Card className="nex-card" radius="md" padding="md">
                    <Group justify="space-between" align="center" mb="sm" wrap="wrap" gap="xs">
                      <Box>
                        <Text fw={700} size="sm">
                          Storage capacity utilization (%)
                        </Text>
                        <Text size="11.5px" c="dimmed">
                          Sorted by highest usage percentage across reporting repositories
                          {totalCapacityRepos > 12
                            ? ` (showing top 12 of ${totalCapacityRepos})`
                            : ""}
                        </Text>
                      </Box>
                      <Badge size="xs" variant="light" color="nexBlue">
                        {totalCapacityRepos > 12
                          ? `Top 12 of ${totalCapacityRepos}`
                          : `${capacityChartData.length} ${capacityChartData.length === 1 ? "repository" : "repositories"}`}
                      </Badge>
                    </Group>
                    <HostLoadBarChart
                      data={capacityChartData}
                      primaryLabel="Used (%)"
                      secondaryLabel="Free (%)"
                      unit="%"
                      height={210}
                    />
                  </Card>
                )}
              </>
            )}

            {/* VMs awaiting import from imported shared storage repositories */}
            {awaitingStores.length > 0 && (
              <Card className="nex-card" radius="md" padding="md">
                <Stack gap="sm">
                  <Group justify="space-between" wrap="wrap" gap="xs">
                    <Box>
                      <Text fw={700} size="sm">
                        VMs awaiting import
                      </Text>
                      <Text size="11.5px" c="dimmed">
                        VMs recorded on imported shared storage that are not in this cluster yet.
                        Map networks and choose host placement before importing; imported VMs stay
                        stopped.{" "}
                        {selectedCluster && (
                          <Anchor
                            component="button"
                            type="button"
                            size="xs"
                            fw={600}
                            onClick={() =>
                              onNavigate("activity", {
                                tab: "recovery",
                                cluster: selectedCluster.id,
                              })
                            }
                          >
                            Recover these VMs instead
                          </Anchor>
                        )}
                      </Text>
                    </Box>
                    <Badge size="xs" variant="light" color="orange">
                      {totalAwaitingVMs} {totalAwaitingVMs === 1 ? "VM" : "VMs"} awaiting
                    </Badge>
                  </Group>
                  <Table.ScrollContainer minWidth={600}>
                    <Table className="nex-table" verticalSpacing="xs">
                      <Table.Thead>
                        <Table.Tr>
                          <Table.Th>Repository</Table.Th>
                          <Table.Th>Awaiting VMs</Table.Th>
                          <Table.Th ta="right">Action</Table.Th>
                        </Table.Tr>
                      </Table.Thead>
                      <Table.Tbody>
                        {awaitingStores.map((s) => {
                          const pending = s.recovery_manifest?.pending || [];
                          const cluster = ctx.data.clusters.find((c) => c.id === s.cluster_id);
                          const master = cluster
                            ? ctx.data.hosts.find((h) => h.id === cluster.master_host_id)
                            : undefined;
                          const place = clusterPlace(ctx.data, s.cluster_id);
                          const manageWhy = allows(ctx.access, "storage.manage", place)
                            ? ""
                            : refusal("change storage");
                          const blocker = storageImportVMsBlocker(s, master, manageWhy);
                          return (
                            <Table.Tr key={s.id}>
                              <Table.Td>
                                <Text size="xs" fw={600}>
                                  {s.name}
                                </Text>
                                <Text size="11px" c="dimmed">
                                  Cluster {cluster?.name || s.cluster_id} · {storageSourceLabel(s)}
                                </Text>
                              </Table.Td>
                              <Table.Td>
                                <Group gap={6} wrap="wrap">
                                  {pending.slice(0, 6).map((vm) => (
                                    <Badge
                                      key={vm.vm_id}
                                      size="xs"
                                      variant="light"
                                      color={
                                        vm.error || vm.needs_snapshot_settlement
                                          ? "orange"
                                          : "nexBlue"
                                      }
                                    >
                                      {vm.name}
                                    </Badge>
                                  ))}
                                  {pending.length > 6 && (
                                    <Badge size="xs" variant="light" color="gray">
                                      +{pending.length - 6} more
                                    </Badge>
                                  )}
                                </Group>
                                {blocker && (
                                  <Text size="11px" c="orange" mt={4}>
                                    {blocker}
                                  </Text>
                                )}
                              </Table.Td>
                              <Table.Td ta="right">
                                <Tooltip
                                  label={
                                    blocker ||
                                    `Map networks and import ${pending.length} awaiting VM${pending.length === 1 ? "" : "s"}`
                                  }
                                  withArrow
                                >
                                  <Button
                                    size="compact-xs"
                                    color="nexBlue"
                                    leftSection={<IconImportVms size={14} />}
                                    disabled={ctx.busy || ctx.unavailable || Boolean(blocker)}
                                    onClick={() => setImportVMsTargetID(s.id)}
                                  >
                                    Import VMs ({pending.length})
                                  </Button>
                                </Tooltip>
                              </Table.Td>
                            </Table.Tr>
                          );
                        })}
                      </Table.Tbody>
                    </Table>
                  </Table.ScrollContainer>
                </Stack>
              </Card>
            )}

            {/* Unfinished iSCSI initializations (if any exist on cluster masters) */}
            {unfinishedInitializations.length > 0 && (
              <Card className="nex-card" radius="md" padding="md">
                <Stack gap="sm">
                  <Group justify="space-between" wrap="wrap">
                    <Box>
                      <Text fw={700} size="sm">
                        Unfinished iSCSI initializations
                      </Text>
                      <Text size="11.5px" c="dimmed">
                        Cluster master records of unresolved LUN initializations. Do not
                        re-initialize the same LUN before resolving.
                      </Text>
                    </Box>
                    <Badge size="xs" variant="light" color="orange">
                      {unfinishedInitializations.length}
                    </Badge>
                  </Group>
                  <Table.ScrollContainer minWidth={600}>
                    <Table className="nex-table" verticalSpacing="xs">
                      <Table.Thead>
                        <Table.Tr>
                          <Table.Th>Name &amp; Target</Table.Th>
                          <Table.Th>LUN / WWID</Table.Th>
                          <Table.Th>Capacity</Table.Th>
                          <Table.Th>Status</Table.Th>
                          <Table.Th ta="right">Action</Table.Th>
                        </Table.Tr>
                      </Table.Thead>
                      <Table.Tbody>
                        {unfinishedInitializations.map((init) => {
                          const p = clusterPlace(ctx.data, init.cluster_id);
                          const canDelete = allows(ctx.access, "storage.delete", p);
                          const abandonable = iscsiInitializationAbandonable(init);
                          return (
                            <Table.Tr key={init.operation_id}>
                              <Table.Td>
                                <Text size="xs" fw={600}>{init.name}</Text>
                                <Code fz="xs">
                                  {init.source.iscsi?.portal} · {init.source.iscsi?.target_iqn}
                                </Code>
                              </Table.Td>
                              <Table.Td>
                                <Text size="xs">LUN {init.source.iscsi?.lun}</Text>
                                <Code fz="xs">{init.source.iscsi?.wwid}</Code>
                              </Table.Td>
                              <Table.Td>
                                <Text size="xs">{formatBytes(init.expected_size_bytes)}</Text>
                              </Table.Td>
                              <Table.Td>
                                <StatusBadge status={init.status} size="xs" />
                                {init.error && (
                                  <Text size="11px" c="red" mt={2}>
                                    {init.error}
                                  </Text>
                                )}
                              </Table.Td>
                              <Table.Td ta="right">
                                {abandonable && (
                                  <Button
                                    size="compact-xs"
                                    color="red"
                                    variant="light"
                                    disabled={!canDelete || ctx.unavailable}
                                    onClick={() => {
                                      setAbandonError("");
                                      setAbandonTarget(init);
                                    }}
                                  >
                                    Abandon
                                  </Button>
                                )}
                              </Table.Td>
                            </Table.Tr>
                          );
                        })}
                      </Table.Tbody>
                    </Table>
                  </Table.ScrollContainer>
                </Stack>
              </Card>
            )}
          </Stack>
        </Tabs.Panel>

        {/* Tab 2: ISO Library */}
        <Tabs.Panel value="isos">
          <Stack gap="md">
            {/* ISO Action Bar */}
            <Group justify="space-between" wrap="wrap" gap="xs">
              <Box>
                <Text fw={700} size="sm">
                  ISO media library
                </Text>
                <Text size="11.5px" c="dimmed">
                  Installer and driver ISO images stored on ISO-capable cluster repositories
                </Text>
              </Box>
              <Group gap="xs">
                <Tooltip
                  label={
                    !canManageMediaAny
                      ? refusal("download ISO images")
                      : "Download an ISO directly to a host from a public HTTP/HTTPS URL"
                  }
                  withArrow
                >
                  <Button
                    size="xs"
                    variant="light"
                    color="nexBlue"
                    leftSection={<IconDownload size={14} />}
                    disabled={!canManageMediaAny || ctx.unavailable}
                    onClick={() => setDownloadISOOpen(true)}
                  >
                    Download from URL
                  </Button>
                </Tooltip>
                <Tooltip
                  label={
                    !canManageMediaAny
                      ? refusal("upload ISO images")
                      : ctx.upload?.state === "uploading"
                        ? "Wait for the current upload to finish or cancel it first"
                        : "Upload an ISO image from your computer"
                  }
                  withArrow
                >
                  <Button
                    size="xs"
                    color="nexBlue"
                    leftSection={<IconUpload size={14} />}
                    disabled={
                      !canManageMediaAny ||
                      ctx.unavailable ||
                      ctx.upload?.state === "uploading"
                    }
                    onClick={() => setUploadISOOpen(true)}
                  >
                    Upload ISO
                  </Button>
                </Tooltip>
              </Group>
            </Group>

            {/* Live Browser-to-Controller Upload Progress */}
            {uploadBannerVisible && ctx.upload && (
              <Card className="nex-card" radius="md" padding="sm">
                <Stack gap={6}>
                  <Group justify="space-between" wrap="wrap" gap="xs">
                    <Group gap="xs">
                      <IconUpload size={26} />
                      <Box>
                        <Text size="xs" fw={700}>
                          {ctx.upload.state === "uploading"
                            ? `Uploading ${ctx.upload.name}`
                            : `${ctx.upload.name} · ${statusLabel(ctx.upload.state)}`}
                        </Text>
                        <Text size="11px" c="dimmed">
                          {ctx.upload.message ||
                            (ctx.upload.state === "uploading"
                              ? "Browser-to-Controller transfer in progress"
                              : "Browser upload ended")}
                        </Text>
                      </Box>
                    </Group>

                    <Group gap="xs">
                      {ctx.upload.state === "uploading" && ctx.upload.rate > 0 && (
                        <Badge size="xs" variant="light" color="nexBlue">
                          {formatRate(ctx.upload.rate)}
                        </Badge>
                      )}
                      <Badge
                        size="xs"
                        variant="filled"
                        color={
                          ctx.upload.state === "uploading"
                            ? "nexBlue"
                            : ctx.upload.state === "failed"
                              ? "red"
                              : "orange"
                        }
                      >
                        {ctx.upload.percent}%
                      </Badge>
                      {ctx.upload.state === "uploading" && (
                        <Button
                          size="compact-xs"
                          variant="light"
                          color="red"
                          leftSection={<IconClose size={12} />}
                          onClick={ctx.onCancelUpload}
                        >
                          Cancel
                        </Button>
                      )}
                    </Group>
                  </Group>

                  <Progress
                    value={ctx.upload.percent}
                    size="sm"
                    radius="sm"
                    color={
                      ctx.upload.state === "uploading"
                        ? "nexBlue"
                        : ctx.upload.state === "failed"
                          ? "red"
                          : "orange"
                    }
                    animated={ctx.upload.state === "uploading"}
                  />

                  <Text size="11px" c="dimmed">
                    {formatBytes(ctx.upload.loaded)} of {formatBytes(ctx.upload.total)}
                  </Text>
                </Stack>
              </Card>
            )}

            {/* Live Core URL Download Progress */}
            {activeCoreDownloads.length > 0 && (
              <Stack gap="xs">
                {activeCoreDownloads.map((item) => (
                  <LiveCoreDownloadRow
                    key={item.key}
                    name={item.name}
                    hostName={item.hostName}
                    download={item.download}
                  />
                ))}
              </Stack>
            )}

            {/* ISO Media Table */}
            {filteredMedia.length === 0 ? (
              <EmptyOrStaleState
                variant="empty"
                title={
                  searchQuery
                    ? `No ISO images match "${searchQuery}"`
                    : "No ISO images in library"
                }
                description={
                  searchQuery
                    ? "Try searching by ISO filename, storage repository, host, or status."
                    : "Upload an ISO, download one from a public URL, or place .iso files on a registered storage share."
                }
                actionLabel={!searchQuery && canManageMediaAny ? "Upload ISO" : undefined}
                onAction={
                  !searchQuery && canManageMediaAny ? () => setUploadISOOpen(true) : undefined
                }
              />
            ) : (
              <Card className="nex-card" radius="md" padding="md">
                <Table.ScrollContainer minWidth={640}>
                  <Table className="nex-table" highlightOnHover verticalSpacing="xs">
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>ISO Name</Table.Th>
                        <Table.Th>Storage</Table.Th>
                        <Table.Th>Host</Table.Th>
                        <Table.Th ta="right">Size</Table.Th>
                        <Table.Th>Status</Table.Th>
                        <Table.Th ta="right">Actions</Table.Th>
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {filteredMedia.map((iso) => {
                        const store = ctx.data.storage.find((s) => s.id === iso.storage_id);
                        const host = ctx.data.hosts.find((h) => h.id === iso.host_id);
                        const hostFresh = Boolean(
                          host && !host.revoked && host.connection === "fresh",
                        );
                        const place = clusterPlace(ctx.data, iso.cluster_id);
                        const canManageMedia = allows(ctx.access, "media.manage", place);
                        const removable = mediaRemovable(iso);
                        const discardable = mediaDiscardable(iso);
                        const canDeleteISO =
                          canManageMedia && !ctx.unavailable && (removable || discardable);

                        const badgeStatus =
                          iso.status === "succeeded" && !hostFresh ? "stale" : iso.status;
                        const badgeLabel =
                          iso.status === "succeeded" && !hostFresh
                            ? "Unknown (host offline)"
                            : undefined;

                        return (
                          <Table.Tr key={iso.id}>
                            <Table.Td>
                              <Group gap={6} wrap="nowrap">
                                <IconIso size={15} style={{ flexShrink: 0 }} />
                                <Box style={{ minWidth: 0 }}>
                                  <Text size="xs" fw={600} truncate>
                                    {iso.name}
                                  </Text>
                                  {iso.file && iso.file !== iso.name && (
                                    <Text size="11px" c="dimmed" truncate maw={280}>
                                      {iso.file}
                                    </Text>
                                  )}
                                  {iso.error && (
                                    <Text size="11px" c="red" truncate maw={280}>
                                      {iso.error}
                                    </Text>
                                  )}
                                </Box>
                              </Group>
                            </Table.Td>
                            <Table.Td>
                              <Text size="xs">{store?.name || iso.storage_id}</Text>
                            </Table.Td>
                            <Table.Td>
                              <Text size="xs" c="dimmed">
                                {host?.hostname || iso.host_id}
                              </Text>
                            </Table.Td>
                            <Table.Td ta="right">
                              <Text size="xs" fw={600}>
                                {iso.size_bytes > 0 ? formatBytes(iso.size_bytes) : "-"}
                              </Text>
                            </Table.Td>
                            <Table.Td>
                              <StatusBadge
                                status={badgeStatus}
                                label={badgeLabel}
                                size="xs"
                              />
                            </Table.Td>
                            <Table.Td ta="right">
                              <Tooltip
                                label={
                                  !canManageMedia
                                    ? refusal("delete ISO images")
                                    : discardable
                                      ? "Discard failed import"
                                      : removable
                                        ? "Delete ISO"
                                        : "Wait for transfer to finish before removing"
                                }
                                withArrow
                              >
                                <ActionIcon
                                  size="sm"
                                  variant="subtle"
                                  color="red"
                                  aria-label={`${discardable ? "Discard" : "Delete"} ${iso.name}`}
                                  disabled={!canDeleteISO}
                                  onClick={() => setDeleteISOTarget(iso)}
                                >
                                  <IconDelete size={15} aria-hidden="true" />
                                </ActionIcon>
                              </Tooltip>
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
        </Tabs.Panel>
      </Tabs>

      {/* Storage Inspector Drawer */}
      <StorageDrawer
        key={JSON.stringify([drawerTarget?.clusterID, drawerTarget?.id])}
        ctx={ctx}
        drawerTarget={drawerTarget}
        onClose={() => onOpenDrawer(null)}
        onOpenVM={(vmID, vmClusterID) => {
          onNavigate("vms", {
            drawer: vmID,
            drawerKind: "vm",
            cluster: vmClusterID,
            tab: "summary",
          });
        }}
        onEditStorage={(store) => {
          setEditTarget(store);
          setRegisterOpen(true);
        }}
        onDeleteStorage={(store) => setDeleteStorageTarget(store)}
        onImportVMs={(store) => setImportVMsTargetID(store.id)}
        onAddZFSHost={(store, hostID) => {
          setZfsAddHostTarget({
            repositoryID: store.id,
            clusterID: store.cluster_id,
            name: store.name,
            hostID,
          });
          setZfsOpen(true);
        }}
        onNotify={notify}
      />

      {/* Register / Edit Storage Modal */}
      <RegisterStorageModal
        opened={registerOpen}
        onClose={() => {
          setRegisterOpen(false);
          setEditTarget(null);
        }}
        clusters={ctx.data.clusters}
        operations={ctx.data.operations}
        defaultClusterID={selectedCluster?.id || ctx.data.clusters[0]?.id || ""}
        hosts={ctx.data.hosts}
        storage={ctx.data.storage}
        access={ctx.access}
        api={ctx.api}
        reload={ctx.reload}
        unavailable={ctx.unavailable}
        onNotify={notify}
        editTarget={editTarget}
      />

      {/* Create ZFS Pool Modal */}
      <CreateZFSPoolModal
        opened={zfsOpen}
        onClose={() => {
          setZfsOpen(false);
          setZfsAddHostTarget(null);
        }}
        clusters={ctx.data.clusters}
        defaultClusterID={
          zfsAddHostTarget
            ? zfsAddHostTarget.clusterID
            : selectedCluster?.id || ctx.data.clusters[0]?.id || ""
        }
        hosts={ctx.data.hosts}
        access={ctx.access}
        api={ctx.api}
        reload={ctx.reload}
        unavailable={ctx.unavailable}
        onNotify={notify}
        repositoryID={zfsAddHostTarget?.repositoryID}
        initialName={zfsAddHostTarget?.name}
        initialHostID={zfsAddHostTarget?.hostID}
        excludeHostIDs={
          zfsAddHostTarget
            ? hostZFSProvisionOutcomes(
                ctx.data.hosts,
                zfsAddHostTarget.clusterID,
              )
                .filter((item) => item.repository_id === zfsAddHostTarget.repositoryID)
                .map((item) => item.host_id)
            : []
        }
      />

      {/* Detach Storage ConfirmModal */}
      <DeleteStorageModal
        key={deleteStorageTarget?.id}
        target={deleteStorageTarget}
        hosts={ctx.data.hosts}
        api={ctx.api}
        reload={ctx.reload}
        unavailable={ctx.unavailable || (deleteStorageTarget !== null &&
          !allows(ctx.access, "storage.delete", clusterPlace(ctx.data, deleteStorageTarget.cluster_id)))}
        onClose={() => setDeleteStorageTarget(null)}
        onNotify={notify}
      />

      {/* Import Existing VMs Modal */}
      <ImportVMsModal
        opened={Boolean(importVMsTargetID && importVMsTarget)}
        store={importVMsTarget}
        cluster={importVMsCluster}
        hosts={ctx.data.hosts}
        networks={ctx.data.networks}
        access={ctx.access}
        api={ctx.api}
        reload={ctx.reload}
        unavailable={ctx.unavailable}
        onClose={() => setImportVMsTargetID(null)}
        onNotify={notify}
        onOpenRecovery={(cid) =>
          onNavigate("activity", {
            tab: "recovery",
            cluster: cid,
          })
        }
      />

      {/* Upload ISO Modal */}
      <UploadISOModal
        opened={uploadISOOpen}
        onClose={() => setUploadISOOpen(false)}
        storage={scopedStorage}
        hosts={ctx.data.hosts}
        clusters={ctx.data.clusters}
        access={ctx.access}
        upload={ctx.upload}
        startIsoUpload={ctx.startIsoUpload}
        reload={ctx.reload}
        unavailable={ctx.unavailable}
        onNotify={notify}
      />

      {/* Download ISO from URL Modal */}
      <DownloadISOModal
        opened={downloadISOOpen}
        onClose={() => setDownloadISOOpen(false)}
        storage={scopedStorage}
        hosts={ctx.data.hosts}
        clusters={ctx.data.clusters}
        access={ctx.access}
        api={ctx.api}
        reload={ctx.reload}
        unavailable={ctx.unavailable}
        onNotify={notify}
      />

      {/* Delete / Discard ISO ConfirmModal */}
      <DeleteISOModal
        key={deleteISOTarget?.id}
        target={deleteISOTarget}
        storageName={ctx.data.storage.find((s) => s.id === deleteISOTarget?.storage_id)?.name || ""}
        api={ctx.api}
        reload={ctx.reload}
        unavailable={ctx.unavailable || (deleteISOTarget !== null &&
          !allows(ctx.access, "media.manage", clusterPlace(ctx.data, deleteISOTarget.cluster_id)))}
        onClose={() => setDeleteISOTarget(null)}
        onNotify={notify}
      />

      {/* Abandon Unfinished iSCSI Initialization ConfirmModal */}
      <ConfirmModal
        opened={Boolean(abandonTarget)}
        onClose={() => {
          if (!abandonBusy) setAbandonTarget(null);
        }}
        onConfirm={handleAbandonInitialization}
        title={
          abandonTarget
            ? `Abandon initialization of ${abandonTarget.name}?`
            : "Abandon initialization?"
        }
        targetName={abandonTarget?.name || ""}
        targetNoun="initialization"
        confirmLabel="Abandon initialization"
        confirmColor="red"
        busy={abandonBusy}
        disabled={ctx.unavailable}
        error={abandonError || undefined}
        description="Nex Core checks that the LUN is the right one and unused before releasing it. Cleanup removes only what this initialization created, and stops if it finds other data."
      />
    </Stack>
  );
}
