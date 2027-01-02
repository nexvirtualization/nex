// SPDX-License-Identifier: AGPL-3.0-only
// Storage page: a summary line, the repository list, the ISO library, and their drawer and dialogs.
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Button, Code, Group, Stack, Tabs, Title } from "@mantine/core";
import {
  IconDownload,
  IconIso,
  IconPlus,
  IconRefresh,
  IconStorage,
  IconSuccess,
  IconUpload,
  IconWarning,
  IconZfsPool,
} from "../../../icons";
import { ConfirmModal, EmptyOrStaleState, type ControllerPageProps } from "../..";
import { allows, clusterPlace, refusal } from "../../../access";
import type { Media, Storage, StorageInitialization } from "../../../managed";
import { formatBytes } from "../../format";
import { StorageDrawer } from "./StorageDrawer";
import {
  CreateZFSPoolModal,
  DeleteISOModal,
  DeleteStorageModal,
  DownloadISOModal,
  RegisterStorageModal,
  UploadISOModal,
  hostStorageInitializations,
  hostZFSProvisionOutcomes,
  iscsiInitializationAbandonable,
  storageBrowsable,
} from "./StorageModals";
import { ImportVMsModal } from "./StorageImportModal";
import { ISOLibrary, type ISODownload } from "./ISOLibrary";
import { RepositoryList, type RepositoryActions } from "./RepositoryList";
import { GatedButton, StatusText } from "./StorageListParts";
import {
  NO_ISO_FILTERS,
  NO_REPOSITORY_FILTERS,
  attentionItems,
  capacitySummary,
  isoRows,
  readStorageView,
  repositoryRows,
  writeStorageView,
  type ISOSortKey,
  type Sort,
} from "./storage-view";
import "./StoragePage.css";

export function StoragePage(props: ControllerPageProps) {
  return <ScopedStoragePage key={props.clusterID} {...props} />;
}

function ScopedStoragePage({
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
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;
  const reloadRef = useRef(ctx.reload);
  reloadRef.current = ctx.reload;
  const recheckStorageRef = useRef(ctx.dialogs.recheckStorage);
  recheckStorageRef.current = ctx.dialogs.recheckStorage;
  const onNavigateRef = useRef(onNavigate);
  onNavigateRef.current = onNavigate;
  const onOpenDrawerRef = useRef(onOpenDrawer);
  onOpenDrawerRef.current = onOpenDrawer;

  const isAllClusters = !clusterID || clusterID === "*";
  const selectedCluster = isAllClusters ? undefined : ctx.data.clusters.find((c) => c.id === clusterID);
  const activeTab = routeParams.get("tab") === "isos" ? "isos" : "repositories";

  const [view, setView] = useState(readStorageView);
  const [filters, setFilters] = useState(NO_REPOSITORY_FILTERS);
  const [isoFilters, setISOFilters] = useState(NO_ISO_FILTERS);
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(new Set());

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
  const [droppedISO, setDroppedISO] = useState<File | null>(null);
  const [downloadISOOpen, setDownloadISOOpen] = useState(false);
  const [deleteISOTarget, setDeleteISOTarget] = useState<Media | null>(null);
  const [abandonTarget, setAbandonTarget] = useState<StorageInitialization | null>(null);
  const [abandonBusy, setAbandonBusy] = useState(false);
  const [abandonError, setAbandonError] = useState("");

  const scopedHosts = useMemo(
    () => ctx.data.hosts.filter((h) => !h.revoked && (isAllClusters || h.cluster_id === clusterID)),
    [ctx.data.hosts, isAllClusters, clusterID],
  );
  const staleHosts = scopedHosts.filter((h) => h.connection !== "fresh");
  const scopedStorage = useMemo(
    () =>
      ctx.data.storage.filter(
        (s) => (isAllClusters || s.cluster_id === clusterID) && Boolean(s.id || s.operation_id),
      ),
    [ctx.data.storage, isAllClusters, clusterID],
  );
  const rows = useMemo(
    () =>
      repositoryRows(
        { vms: ctx.data.vms, hosts: ctx.data.hosts, clusters: ctx.data.clusters },
        scopedStorage,
        ctx.unavailable,
      ),
    [ctx.data.vms, ctx.data.hosts, ctx.data.clusters, scopedStorage, ctx.unavailable],
  );
  const scopedMedia = useMemo(
    () => ctx.data.media.filter((m) => isAllClusters || m.cluster_id === clusterID),
    [ctx.data.media, isAllClusters, clusterID],
  );
  const isos = useMemo(
    () =>
      activeTab === "isos"
        ? isoRows({ storage: ctx.data.storage, hosts: ctx.data.hosts }, scopedMedia, ctx.unavailable)
        : [],
    [activeTab, ctx.data.storage, ctx.data.hosts, scopedMedia, ctx.unavailable],
  );
  const capacity = useMemo(() => capacitySummary(rows), [rows]);
  const attention = useMemo(() => attentionItems(rows), [rows]);

  const initializations = useMemo(
    () =>
      ctx.data.clusters
        .filter((c) => isAllClusters || c.id === clusterID)
        .flatMap((c) =>
          hostStorageInitializations(ctx.data.hosts.find((h) => h.id === c.master_host_id)).filter(
            (init) => init.host_id === c.master_host_id,
          ),
        ),
    [ctx.data.clusters, ctx.data.hosts, isAllClusters, clusterID],
  );

  const downloads = useMemo(
    () =>
      scopedHosts.flatMap((host): ISODownload[] =>
        host.connection !== "fresh"
          ? []
          : (host.inventory?.managed?.iso_downloads || []).map((download) => ({
              key: `${host.id}:${download.operation_id}`,
              name:
                ctx.data.media.find((m) => m.operation_id === download.operation_id)?.name ||
                `ISO download (${download.operation_id.slice(0, 8)})`,
              hostName: host.hostname,
              download,
            })),
      ),
    [scopedHosts, ctx.data.media],
  );
  const transfers = downloads.length + (ctx.upload?.state === "uploading" ? 1 : 0);

  const importVMsTarget = ctx.data.storage.find((s) => s.id && s.id === importVMsTargetID) || null;
  const importVMsCluster = ctx.data.clusters.find((c) => c.id === importVMsTarget?.cluster_id);

  const actionPlace = selectedCluster
    ? { cluster_id: selectedCluster.id, site_id: selectedCluster.site_id }
    : undefined;
  const canManageAny = allows(ctx.access, "storage.manage", actionPlace);
  const canEraseAny = canManageAny && allows(ctx.access, "storage.erase", actionPlace);
  const unavailableWhy = ctx.unavailable ? "Storage inventory is unavailable." : "";
  const setupWhy = unavailableWhy || (ctx.data.clusters.length ? "" : "Enroll a host first.");
  const registerWhy = (canManageAny ? "" : refusal("register storage")) || setupWhy;
  const zfsWhy = (canEraseAny ? "" : refusal("create ZFS pools")) || setupWhy;
  const canManageMedia = allows(ctx.access, "media.manage", actionPlace);
  const downloadWhy = (canManageMedia ? "" : refusal("download ISO images")) || unavailableWhy;
  const uploadWhy =
    (canManageMedia ? "" : refusal("upload ISO images")) ||
    unavailableWhy ||
    (ctx.upload?.state === "uploading" ? "Wait for the current upload to finish, or cancel it." : "");

  const query = searchQuery.trim().toLowerCase();

  useEffect(() => writeStorageView(view), [view]);

  const setISOSort = useCallback(
    (isoSort: Sort<ISOSortKey>) => setView((prev) => ({ ...prev, isoSort })),
    [],
  );

  const selectTab = useCallback(
    (tab: string | null) => {
      if (!tab || tab === activeTab) return;
      onNavigateRef.current("storage", { tab, cluster: clusterID || "*" });
      void reloadRef.current();
    },
    [activeTab, clusterID],
  );

  const toggleExpanded = useCallback((key: string) => {
    setExpanded((current) => {
      const next = new Set(current);
      if (!next.delete(key)) next.add(key);
      return next;
    });
  }, []);

  function clearFilters() {
    if (activeTab === "isos") setISOFilters(NO_ISO_FILTERS);
    else setFilters(NO_REPOSITORY_FILTERS);
    if (searchQuery) onSearchChange("");
  }

  const showingAttention = (flag: string) =>
    activeTab === "repositories" && filters.status.length === 1 && filters.status[0] === flag;

  function filterAttention(flag: string) {
    setFilters({ ...NO_REPOSITORY_FILTERS, status: showingAttention(flag) ? [] : [flag] });
    selectTab("repositories");
  }

  const openRegister = useCallback((target: Storage | null) => {
    setEditTarget(target);
    setRegisterOpen(true);
  }, []);

  const actions = useMemo<RepositoryActions>(() => {
    const openDrawer = (store: Storage, tab: string) =>
      onOpenDrawerRef.current({ kind: "storage", id: store.id, clusterID: store.cluster_id, tab });
    return {
      inspect: (store) => openDrawer(store, "summary"),
      browse: (store) => openDrawer(store, storageBrowsable(store) ? "files" : "volumes"),
      recheck: (store) => recheckStorageRef.current(store.id),
      edit: openRegister,
      detach: setDeleteStorageTarget,
      importVMs: (store) => setImportVMsTargetID(store.id),
      recoverVMs: (store) =>
        onNavigateRef.current("activity", { tab: "recovery", cluster: store.cluster_id }),
      showISOs: (store) => {
        setISOFilters({ ...NO_ISO_FILTERS, repository: [store.id] });
        selectTab("isos");
      },
    };
  }, [openRegister, selectTab]);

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

  if (ctx.loading && ctx.data.storage.length === 0 && ctx.data.hosts.length === 0) {
    return (
      <Stack gap="md">
        <Title order={2} fz={22} fw={700}>
          Storage
        </Title>
        <EmptyOrStaleState
          variant="loading"
          title="Loading storage…"
          description="Reading repositories, host access and ISO images from Nex Core."
        />
      </Stack>
    );
  }

  return (
    <div className="st-page">
      <header className="st-header">
        <Title order={2} fz={22} fw={700} lh={1.2}>
          Storage
        </Title>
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
          {activeTab === "repositories" ? (
            <>
              <GatedButton
                variant="default"
                leftSection={<IconZfsPool size={14} />}
                tip="Create a pool from unused host disks"
                blocker={zfsWhy}
                onClick={() => {
                  setZfsAddHostTarget(null);
                  setZfsOpen(true);
                }}
              >
                Create ZFS pool
              </GatedButton>
              <GatedButton
                leftSection={<IconPlus size={14} />}
                tip="Add local, NFS, SMB, iSCSI or existing ZFS storage"
                blocker={registerWhy}
                onClick={() => openRegister(null)}
              >
                Register storage
              </GatedButton>
            </>
          ) : (
            <>
              <GatedButton
                variant="default"
                leftSection={<IconDownload size={14} />}
                tip="A host downloads the ISO from a public URL"
                blocker={downloadWhy}
                onClick={() => setDownloadISOOpen(true)}
              >
                Download from URL
              </GatedButton>
              <GatedButton
                leftSection={<IconUpload size={14} />}
                tip="Upload an ISO from this computer"
                blocker={uploadWhy}
                onClick={() => setUploadISOOpen(true)}
              >
                Upload ISO
              </GatedButton>
            </>
          )}
        </Group>
      </header>

      {ctx.unavailable && (
        <EmptyOrStaleState
          variant="error"
          compact
          title="Storage inventory is unavailable"
          description="Showing what was last reported. Actions are off until the inventory loads again."
          actionLabel="Retry"
          busy={ctx.busy}
          onAction={() => void ctx.reload()}
        />
      )}
      {!ctx.unavailable && staleHosts.length > 0 && (
        <EmptyOrStaleState
          variant="stale"
          compact
          title={`${staleHosts.map((h) => h.hostname).join(", ")} ${staleHosts.length === 1 ? "is" : "are"} not reporting`}
          description={`${staleHosts.length === 1 ? "Its" : "Their"} storage shows the last reported space and is left out of the totals.`}
        />
      )}

      {rows.length > 0 && (
        <div className="st-summary" role="group" aria-label="Storage summary">
          <span>
            {capacity.total > 0 ? (
              <>
                <b>{formatBytes(capacity.free)} free</b> of {formatBytes(capacity.total)}
              </>
            ) : (
              <b>Free space unknown</b>
            )}
          </span>
          <span>
            {rows.length} {rows.length === 1 ? "repository" : "repositories"}
            {capacity.total > 0 && capacity.missing > 0 && `, ${capacity.missing} not in the total`}
          </span>
          {attention.map((item) => (
            <button
              key={item.flag}
              type="button"
              className="st-attention"
              title={item.names}
              aria-pressed={showingAttention(item.flag)}
              onClick={() => filterAttention(item.flag)}
            >
              <IconWarning size={14} />
              {item.label}
            </button>
          ))}
          {attention.length === 0 && initializations.length === 0 && staleHosts.length === 0 && (
            <span className="st-clear-state">
              <IconSuccess size={14} />
              Nothing needs attention
            </span>
          )}
        </div>
      )}

      <Tabs value={activeTab} onChange={selectTab} keepMounted={false} color="nexBlue">
        <Tabs.List>
          <Tabs.Tab value="repositories" leftSection={<IconStorage size={16} />}>
            Repositories <span className="st-muted">{rows.length}</span>
          </Tabs.Tab>
          <Tabs.Tab value="isos" leftSection={<IconIso size={16} />}>
            ISOs <span className="st-muted">{scopedMedia.length}{transfers > 0 && `, ${transfers} transferring`}</span>
          </Tabs.Tab>
        </Tabs.List>
        <Tabs.Panel value="repositories">
          {initializations.length > 0 && (
            <section className="st-initializations">
              <h3>Unfinished iSCSI initializations</h3>
              <p className="st-muted">Resolve these before initializing the same LUN again.</p>
              <ul>
                {initializations.map((init) => {
                  const iscsi = init.source.iscsi;
                  return (
                    <li key={init.operation_id}>
                      <div>
                        <b>{init.name}</b>{" "}
                        <span className="st-muted">
                          {iscsi?.portal} · LUN {iscsi?.lun} · {formatBytes(init.expected_size_bytes)}
                        </span>
                        <Code fz="xs">{iscsi?.target_iqn}</Code>{" "}
                        <Code fz="xs">{iscsi?.wwid}</Code>
                        {init.error && <p className="st-problem">{init.error}</p>}
                      </div>
                      <StatusText status={init.status} />
                      {iscsiInitializationAbandonable(init) && (
                        <GatedButton
                          size="compact-xs"
                          color="red"
                          variant="light"
                          tip="Release this LUN"
                          blocker={
                            allows(ctx.access, "storage.delete", clusterPlace(ctx.data, init.cluster_id))
                              ? unavailableWhy
                              : refusal("abandon this initialization")
                          }
                          onClick={() => {
                            setAbandonError("");
                            setAbandonTarget(init);
                          }}
                        >
                          Abandon
                        </GatedButton>
                      )}
                    </li>
                  );
                })}
              </ul>
            </section>
          )}
          <RepositoryList
            rows={rows}
            ctx={ctx}
            query={query}
            filters={filters}
            onFilters={setFilters}
            onClear={clearFilters}
            view={view}
            onView={setView}
            expanded={expanded}
            onToggle={toggleExpanded}
            actions={actions}
            onRegister={registerWhy ? undefined : () => openRegister(null)}
          />
        </Tabs.Panel>
        <Tabs.Panel value="isos">
          <ISOLibrary
            rows={isos}
            downloads={downloads}
            ctx={ctx}
            query={query}
            filters={isoFilters}
            onFilters={setISOFilters}
            onClear={clearFilters}
            sort={view.isoSort}
            onSort={setISOSort}
            uploadBlocker={uploadWhy}
            onUpload={(file) => {
              setDroppedISO(file);
              setUploadISOOpen(true);
            }}
            onDelete={setDeleteISOTarget}
            onReject={(reason) => notify(reason, "warning")}
          />
        </Tabs.Panel>
      </Tabs>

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
        onEditStorage={actions.edit}
        onDeleteStorage={actions.detach}
        onImportVMs={actions.importVMs}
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

      <UploadISOModal
        opened={uploadISOOpen}
        onClose={() => {
          setUploadISOOpen(false);
          setDroppedISO(null);
        }}
        initialFile={droppedISO}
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
    </div>
  );
}
