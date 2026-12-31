// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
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
  Group,
  Loader,
  Modal,
  Paper,
  Progress,
  SimpleGrid,
  Stack,
  Switch,
  Table,
  Tabs,
  Text,
  TextInput,
  Tooltip,
  UnstyledButton,
} from "@mantine/core";
import {
  IconArrowUp,
  IconCopy,
  IconDelete,
  IconDisk,
  IconEdit,
  IconFile,
  IconFolder,
  IconFolderNew,
  IconImportVms,
  IconRefresh,
  IconReplace,
  IconSearch,
  IconStorage,
  IconSuccess,
  IconZfsPool,
} from "../../../icons";
import { ConfirmModal, EmptyOrStaleState, InlineAlert, ResizableDrawer, StatusBadge, type DrawerTarget } from "../..";
import { allows, clusterPlace, refusal } from "../../../access";
import { relativeTime, sentence, statusLabel } from "../../../labels";
import { formatDate } from "../../format";
import type { Storage, ZFSPoolStatus } from "../../../managed";
import type { ShellContext } from "../../../shell-types";
import {
  confirmMatches as volumeConfirmMatches,
  deletableTotal,
  deleteOutcome,
  kindLabel,
  ownerLabel,
  selectedVolumes,
  visibleVolumes,
  volumeReasonText,
  type DeleteOutcome,
  type StorageVolume,
  type VolumeSort,
} from "../../../storage-volumes-model";
import type { Host } from "../../../types";
import {
  ZFSReplaceDiskModal,
  defaultLocalStorage,
  formatBytes,
  storageAccessStatus,
  storageBlockedReason,
  storageBrowsable,
  storageCheckedLabel,
  storageHostAccessRows,
  storageKindMeta,
  storageLifecycleReady,
  storageObservationFresh,
  storageOwnerFresh,
  storageScopeBadge,
  storageSourceLabel,
  zfsLastScrub,
  zfsPoolSummary,
  zfsReplaceableDevices,
  zfsScanProgress,
} from "./StorageModals";
import { storageImportVMsBlocker } from "./StorageImportModal";

// File browser types and helpers

type FileEntry = {
  name: string;
  type: "file" | "directory" | "other";
  size: number;
  modified?: string;
  identity?: string;
  // Core's own answers: the VM waiting to be recovered from this folder, and the files a
  // detached disk's delete also removes.
  waiting_vm?: { vm_id: string; name: string } | null;
  deletes_with?: string[] | null;
};

type FileActivity = {
  local: string;
  remote: string;
  detail?: string;
};

type StorageFilesReply = {
  entries?: FileEntry[] | null;
  activity?: FileActivity;
  status?: string;
  detail?: string;
};

type FileSort = { by: "name" | "size" | "modified"; desc: boolean };

function joinRepoPath(folder: string, name: string): string {
  return folder ? `${folder}/${name}` : name;
}

function isNexManagedRootEntry(folder: string, name: string): boolean {
  if (folder !== "") return false;
  return name === "owner.json" || name === "nex";
}

// Core reports when it last wrote the record, not whether the record is current.
export function recoveryRecordText(store: Storage): string {
  const record = store.recovery_manifest;
  if (!record) return "None. Storage on the host's system disk keeps no recovery record: back up its VMs.";
  const written = formatDate(record.written_at, "");
  if (written) return `${record.error ? "Last written" : "Written"} ${relativeTime(record.written_at!)} (${written}) · ${record.vms} VM${record.vms === 1 ? "" : "s"}`;
  return record.error ? "No usable record" : "Not written yet";
}

function parseModifiedDate(value?: string): Date | null {
  return value && !value.startsWith("0001-") ? new Date(value) : null;
}

function sortFileEntries(entries: FileEntry[], sort: FileSort): FileEntry[] {
  const key = (e: FileEntry) =>
    sort.by === "size"
      ? e.type === "file"
        ? e.size
        : 0
      : sort.by === "modified"
        ? parseModifiedDate(e.modified)?.valueOf() ?? 0
        : 0;
  const order = sort.desc ? -1 : 1;
  return [...entries].sort(
    (a, b) =>
      Number(b.type === "directory") - Number(a.type === "directory") ||
      order * (key(a) - key(b)) ||
      (sort.by === "name" ? order : 1) *
        a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" }),
  );
}

// ZFS pool health and disk replacement

function ZFSPoolCard({
  title,
  pool,
  fresh,
  canReplace,
  replaceWhy,
  onReplace,
}: {
  title: string;
  pool: ZFSPoolStatus;
  fresh: boolean;
  canReplace: boolean;
  replaceWhy: string;
  onReplace?: () => void;
}) {
  const summary = zfsPoolSummary(pool);
  const replaceable = zfsReplaceableDevices(pool);
  const scanning = pool.scan?.state === "SCANNING";
  // ZFS accepts a replacement during a scrub, so only a resilver hides Replace disk.
  const resilvering = fresh && scanning && pool.scan?.function === "RESILVER";
  const replacing =
    fresh &&
    (pool.devices || []).some((d) => d.parent === "replacing" || d.parent === "spare");

  return (
    <Card className="nex-card" radius="md" padding="sm">
      <Stack gap="xs">
        <Group justify="space-between" wrap="wrap" gap="xs">
          <Group gap={6}>
            <IconZfsPool size={15} />
            <Text size="sm" fw={600}>
              {title}
            </Text>
            {pool.name && <Code fz="xs">{pool.name}</Code>}
          </Group>
          <Group gap="xs">
            <StatusBadge
              status={
                !fresh
                  ? "stale"
                  : pool.state === "ONLINE" && !summary.attention
                    ? "healthy"
                    : pool.state === "ONLINE"
                      ? "warning"
                      : pool.state
              }
              label={
                !fresh
                  ? "Last reported"
                  : pool.state === "ONLINE" && summary.attention
                    ? "Needs attention"
                    : pool.state
              }
              size="xs"
            />
            {onReplace && replaceable.length > 0 && !resilvering && !replacing && (
              <Tooltip label={replaceWhy || "Replace a failed disk in this pool"} withArrow>
                <Button
                  size="compact-xs"
                  color="red"
                  variant="light"
                  leftSection={<IconReplace size={14} />}
                  disabled={!canReplace || Boolean(replaceWhy)}
                  onClick={onReplace}
                >
                  Replace disk
                </Button>
              </Tooltip>
            )}
          </Group>
        </Group>

        <Text size="xs" c={summary.attention ? "orange" : "dimmed"}>
          {summary.text}
        </Text>

        <Text size="xs">
          {pool.scan && scanning ? zfsScanProgress(pool.scan) : zfsLastScrub(pool.scan)}
        </Text>

        {(pool.status || pool.action) && (
          <InlineAlert tone="warn">
            <Text size="xs">{[pool.status, pool.action].filter(Boolean).join(" ")}</Text>
          </InlineAlert>
        )}

        {pool.devices && pool.devices.length > 0 && (
          <Table.ScrollContainer minWidth={420}>
            <Table className="nex-table" verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Device</Table.Th>
                  <Table.Th>Role / Parent</Table.Th>
                  <Table.Th>State</Table.Th>
                  <Table.Th ta="right">R / W / C Errors</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {pool.devices.map((dev, idx) => {
                  const hasErr =
                    (dev.read_errors && dev.read_errors !== "0") ||
                    (dev.write_errors && dev.write_errors !== "0") ||
                    (dev.checksum_errors && dev.checksum_errors !== "0");
                  return (
                    <Table.Tr key={`${dev.name}-${idx}`}>
                      <Table.Td>
                        <Code fz="xs">{dev.path || dev.name}</Code>
                      </Table.Td>
                      <Table.Td>
                        <Text size="xs" c="dimmed">
                          {dev.parent || "vdev"}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        <StatusBadge
                          status={dev.state === "ONLINE" ? "online" : dev.state}
                          label={dev.state}
                          size="xs"
                        />
                      </Table.Td>
                      <Table.Td ta="right">
                        <Text size="xs" fw={hasErr ? 700 : 400} c={hasErr ? "red" : "dimmed"}>
                          {dev.read_errors || "0"} / {dev.write_errors || "0"} /{" "}
                          {dev.checksum_errors || "0"}
                        </Text>
                      </Table.Td>
                    </Table.Tr>
                  );
                })}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        )}
      </Stack>
    </Card>
  );
}

// Shared iSCSI exposes LVM volumes through POST storage/{id}/files.

type VolumeCapacity = { size: number; free: number };
type VolumeReply = {
  volumes?: StorageVolume[] | null;
  volume_group?: VolumeCapacity;
  status?: string;
};

function StorageVolumesTab({
  store,
  master,
  hosts,
  ctx,
  canManage,
  canDelete,
  deleteWhy,
  onNotify,
}: {
  store: Storage;
  master?: Host;
  hosts: Host[];
  ctx: ShellContext;
  canManage: boolean;
  canDelete: boolean;
  deleteWhy: string;
  onNotify: (message: string, tone?: "info" | "success" | "warning" | "error") => void;
}) {
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  const [volumes, setVolumes] = useState<StorageVolume[] | null>(null);
  const [capacity, setCapacity] = useState<VolumeCapacity | undefined>(undefined);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState("");
  const [onlyUnused, setOnlyUnused] = useState(false);
  const [sort, setSort] = useState<VolumeSort>({ by: "name", desc: false });
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const [deleteTargets, setDeleteTargets] = useState<StorageVolume[] | null>(null);
  const [deleteTyped, setDeleteTyped] = useState("");
  const [deleting, setDeleting] = useState(false);
  const [outcomes, setOutcomes] = useState<DeleteOutcome[] | null>(null);

  const abortRef = useRef<AbortController | null>(null);
  const hostName = master?.hostname || "the cluster master";
  const connected = Boolean(master && !master.revoked && master.connection === "fresh");
  const isISCSI = store.kind === "iscsi";
  const ready = isISCSI && canManage && !ctx.unavailable && connected;

  async function loadVolumes() {
    if (!master) return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setError("");
    setLoading(true);
    try {
      const reply = await apiRef.current<VolumeReply>(
        `storage/${encodeURIComponent(store.id)}/files`,
        "POST",
        { host_id: master.id, action: "volumes", path: "" },
        undefined,
        undefined,
        controller.signal,
      );
      if (!controller.signal.aborted) {
        setVolumes(reply.volumes || []);
        setCapacity(reply.volume_group);
        setSelected(new Set());
      }
    } catch (e) {
      if (!controller.signal.aborted) {
        setVolumes(null);
        setError((e as Error).message);
      }
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
        setLoading(false);
      }
    }
  }

  useEffect(() => {
    if (ready) {
      void loadVolumes();
    } else {
      abortRef.current?.abort();
      abortRef.current = null;
      setVolumes(null);
      setLoading(false);
    }
    return () => abortRef.current?.abort();
  }, [ready, store.id, master?.id]);

  if (!isISCSI) {
    return (
      <EmptyOrStaleState
        variant="empty"
        compact
        title="Logical volume listing applies to shared iSCSI repositories"
        description="This repository is file- or dataset-backed. Use the Files tab to inspect files and VM disk images."
      />
    );
  }

  if (!canManage) {
    return (
      <EmptyOrStaleState
        variant="stale"
        compact
        title="Permission required"
        description={refusal("list storage volumes")}
      />
    );
  }

  if (!connected) {
    return (
      <EmptyOrStaleState
        variant="stale"
        compact
        title={`${hostName} is not connected`}
        description="Reconnect the cluster master to list logical volumes in this shared LVM volume group."
      />
    );
  }

  const shown = volumes ? visibleVolumes(volumes, filter, onlyUnused, sort) : null;
  const unusedTotal = deletableTotal(volumes ?? []);
  const chosen = selectedVolumes(volumes ?? [], selected);
  const chosenTotal = deletableTotal(chosen);
  const shownDeletable = shown?.filter((v) => v.deletable) ?? [];
  const allowDelete = ready && canDelete;
  const lookupHost = (id: string) => hosts.find((h) => h.id === id)?.hostname;

  function toggleSelection(names: string[], checked: boolean) {
    setSelected((prev) => {
      const next = new Set(prev);
      for (const n of names) {
        if (checked) next.add(n);
        else next.delete(n);
      }
      return next;
    });
  }

  function toggleSort(by: VolumeSort["by"]) {
    setSort((prev) => ({ by, desc: prev.by === by ? !prev.desc : by === "size" }));
  }

  async function runDeleteVolumes(e: FormEvent) {
    e.preventDefault();
    if (!deleteTargets || !master || !allowDelete || deleting || outcomes) return;
    if (!volumeConfirmMatches(deleteTargets, deleteTyped)) return;
    setDeleting(true);
    const results: DeleteOutcome[] = [];
    for (const vol of deleteTargets) {
      try {
        const reply = await apiRef.current<VolumeReply>(
          `storage/${encodeURIComponent(store.id)}/files`,
          "POST",
          {
            host_id: master.id,
            action: "delete-volume",
            path: vol.name,
            confirm: vol.name,
          },
        );
        results.push(deleteOutcome(vol.name, reply));
      } catch (err) {
        results.push(deleteOutcome(vol.name, undefined, err));
      }
      setOutcomes([...results]);
      if (results[results.length - 1].state === "unknown") break;
    }
    setDeleting(false);
    if (
      deleteTargets.length === 1 &&
      results[0].state !== "refused" &&
      results[0].state !== "unknown"
    ) {
      onNotify(
        results[0].state === "gone"
          ? `Volume ${deleteTargets[0].name} was already gone.`
          : `Deleted unused volume ${deleteTargets[0].name}.`,
        "success",
      );
      setDeleteTargets(null);
      setOutcomes(null);
      setDeleteTyped("");
      void loadVolumes();
    }
  }

  const singleTarget = deleteTargets?.length === 1;
  const expectedConfirm = deleteTargets
    ? singleTarget
      ? deleteTargets[0].name
      : String(deleteTargets.length)
    : "";

  return (
    <Stack gap="sm">
      <Group justify="space-between" wrap="wrap" gap="xs">
        <Group gap="xs" wrap="wrap">
          <TextInput
            size="xs"
            aria-label="Filter volumes"
            placeholder="Filter volumes…"
            leftSection={<IconSearch size={14} />}
            value={filter}
            disabled={!volumes?.length}
            onChange={(e) => setFilter(e.currentTarget.value)}
          />
          <Switch
            size="xs"
            label="Unused / orphan only"
            checked={onlyUnused}
            disabled={!volumes?.length}
            onChange={(e) => setOnlyUnused(e.currentTarget.checked)}
          />
        </Group>
        <Group gap="xs">
          {chosen.length > 0 && (
            <Tooltip label={deleteWhy || undefined} disabled={!deleteWhy} withArrow>
              <Button
                size="xs"
                color="red"
                variant="light"
                leftSection={<IconDelete size={14} />}
                disabled={!allowDelete}
                onClick={() => {
                  setOutcomes(null);
                  setDeleteTyped("");
                  setDeleteTargets(chosen);
                }}
              >
                Delete {chosen.length} ({formatBytes(chosenTotal.bytes)})
              </Button>
            </Tooltip>
          )}
          <Button
            size="xs"
            variant="default"
            leftSection={<IconRefresh size={14} />}
            loading={loading}
            onClick={() => void loadVolumes()}
          >
            Refresh
          </Button>
        </Group>
      </Group>

      {capacity && (
        <Text size="xs" c="dimmed">
          Volume group: <Text span fw={600}>{formatBytes(capacity.size - capacity.free)}</Text> used
          of <Text span fw={600}>{formatBytes(capacity.size)}</Text> ·{" "}
          <Text span fw={600}>{formatBytes(capacity.free)}</Text> free · {unusedTotal.count} unused
          ({formatBytes(unusedTotal.bytes)} reclaimable)
        </Text>
      )}

      {error && (
        <EmptyOrStaleState
          variant="error"
          compact
          title="Could not list logical volumes"
          description={error}
          actionLabel="Retry"
          busy={loading}
          onAction={() => void loadVolumes()}
        />
      )}

      {loading && !volumes && (
        <Group gap="xs" py="md">
          <Loader size="sm" color="nexBlue" />
          <Text size="xs" c="dimmed">
            Listing volumes from {hostName}…
          </Text>
        </Group>
      )}

      {volumes && volumes.length === 0 && (
        <EmptyOrStaleState
          variant="empty"
          compact
          title="No logical volumes"
          description={`${hostName} reports no logical volumes in this volume group.`}
        />
      )}

      {volumes && volumes.length > 0 && shown && shown.length === 0 && (
        <EmptyOrStaleState
          variant="empty"
          compact
          title="No matching volumes"
          description="No logical volumes match the current filter."
          actionLabel="Clear filters"
          onAction={() => {
            setFilter("");
            setOnlyUnused(false);
          }}
        />
      )}

      {shown && shown.length > 0 && (
        <Table.ScrollContainer minWidth={600}>
          <Table className="nex-table" highlightOnHover verticalSpacing="xs">
            <Table.Thead>
              <Table.Tr>
                <Table.Th w={32}>
                  {shownDeletable.length > 0 && (
                    <Checkbox
                      aria-label="Select all unused volumes shown"
                      checked={shownDeletable.every((v) => selected.has(v.name))}
                      onChange={(e) =>
                        toggleSelection(
                          shownDeletable.map((v) => v.name),
                          e.currentTarget.checked,
                        )
                      }
                    />
                  )}
                </Table.Th>
                <Table.Th
                  aria-sort={sort.by === "name" ? (sort.desc ? "descending" : "ascending") : "none"}
                >
                  <UnstyledButton
                    type="button"
                    onClick={() => toggleSort("name")}
                    style={{ font: "inherit", fontWeight: "inherit", color: "inherit" }}
                  >
                    Volume {sort.by === "name" ? (sort.desc ? "↓" : "↑") : ""}
                  </UnstyledButton>
                </Table.Th>
                <Table.Th
                  ta="right"
                  aria-sort={sort.by === "size" ? (sort.desc ? "descending" : "ascending") : "none"}
                >
                  <UnstyledButton
                    type="button"
                    onClick={() => toggleSort("size")}
                    style={{
                      font: "inherit",
                      fontWeight: "inherit",
                      color: "inherit",
                      width: "100%",
                      textAlign: "right",
                    }}
                  >
                    Size {sort.by === "size" ? (sort.desc ? "↓" : "↑") : ""}
                  </UnstyledButton>
                </Table.Th>
                <Table.Th>Kind</Table.Th>
                <Table.Th
                  aria-sort={sort.by === "owner" ? (sort.desc ? "descending" : "ascending") : "none"}
                >
                  <UnstyledButton
                    type="button"
                    onClick={() => toggleSort("owner")}
                    style={{ font: "inherit", fontWeight: "inherit", color: "inherit" }}
                  >
                    Owner {sort.by === "owner" ? (sort.desc ? "↓" : "↑") : ""}
                  </UnstyledButton>
                </Table.Th>
                <Table.Th>Active</Table.Th>
                <Table.Th ta="right">Action</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {shown.map((v) => {
                const ownerText = ownerLabel(v, lookupHost);
                const reasonText = volumeReasonText(v, ownerText);
                const isDetached = v.owner === "detached" || v.kind === "detached_disk";
                const isOrphan = v.owner === "none" || v.owner === "foreign";
                return (
                  <Table.Tr key={v.name}>
                    <Table.Td>
                      {v.deletable && (
                        <Checkbox
                          aria-label={`Select volume ${v.name}`}
                          checked={selected.has(v.name)}
                          onChange={(e) => toggleSelection([v.name], e.currentTarget.checked)}
                        />
                      )}
                    </Table.Td>
                    <Table.Td>
                      <Code fz="xs">{v.name}</Code>
                    </Table.Td>
                    <Table.Td ta="right">
                      <Text size="xs" fw={600}>
                        {formatBytes(v.size)}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs">{kindLabel(v)}</Text>
                    </Table.Td>
                    <Table.Td>
                      <Stack gap={2}>
                        <Group gap={6} wrap="wrap">
                          <Text size="xs">{ownerText}</Text>
                          {isOrphan && (
                            <Badge size="xs" variant="light" color="orange">
                              Orphan / Unused
                            </Badge>
                          )}
                        </Group>
                        {reasonText && (
                          <Text size="xs" c="dimmed">
                            {reasonText}
                          </Text>
                        )}
                      </Stack>
                    </Table.Td>
                    <Table.Td>
                      <Badge size="xs" variant="light" color={v.active_local ? "teal" : "gray"}>
                        {v.active_local ? "Yes" : "No"}
                      </Badge>
                    </Table.Td>
                    <Table.Td ta="right">
                      {v.deletable ? (
                        <Tooltip label={deleteWhy || (isDetached ? "Delete detached disk" : "Delete unused volume")} withArrow>
                          <ActionIcon
                            size="sm"
                            variant="subtle"
                            color="red"
                            aria-label={`Delete volume ${v.name}`}
                            disabled={!allowDelete}
                            onClick={() => {
                              setOutcomes(null);
                              setDeleteTyped("");
                              setDeleteTargets([v]);
                            }}
                          >
                            <IconDelete size={14} aria-hidden="true" />
                          </ActionIcon>
                        </Tooltip>
                      ) : (isOrphan || isDetached) && reasonText ? (
                        <Tooltip label={`Cannot delete: ${reasonText}`} withArrow>
                          <span style={{ display: "inline-flex" }}>
                            <ActionIcon
                              size="sm"
                              variant="subtle"
                              color="gray"
                              aria-label={`Cannot delete volume ${v.name}: ${reasonText}`}
                              disabled
                            >
                              <IconDelete size={14} aria-hidden="true" />
                            </ActionIcon>
                          </span>
                        </Tooltip>
                      ) : null}
                    </Table.Td>
                  </Table.Tr>
                );
              })}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
      )}

      {/* Safe exact-target Volume Deletion Modal */}
      <Modal
        opened={Boolean(deleteTargets)}
        onClose={
          deleting
            ? () => {}
            : () => {
                const hadOutcomes = Boolean(outcomes);
                setDeleteTargets(null);
                setOutcomes(null);
                setDeleteTyped("");
                if (hadOutcomes) void loadVolumes();
              }
        }
        withCloseButton={!deleting}
        closeOnClickOutside={!deleting}
        closeOnEscape={!deleting}
        title={
          deleteTargets
            ? singleTarget
              ? `Delete volume ${deleteTargets[0].name}?`
              : `Delete ${deleteTargets.length} unused volumes?`
            : "Delete volumes?"
        }
        centered
        radius="md"
        size="md"
      >
        {deleteTargets && (
          <form onSubmit={runDeleteVolumes}>
            <Stack gap="md">
              <InlineAlert tone="error">
                Data on {singleTarget ? "this volume" : "these volumes"} cannot be recovered. Core
                rechecks cluster ownership before deleting each volume.
              </InlineAlert>

              {singleTarget ? (
                <Paper p="xs" radius="sm" withBorder>
                  <Stack gap={2}>
                    <Text size="xs">
                      <Text span fw={600}>Volume:</Text> <Code fz="xs">{deleteTargets[0].name}</Code>
                    </Text>
                    <Text size="xs">
                      <Text span fw={600}>Size:</Text> {formatBytes(deleteTargets[0].size)} ·{" "}
                      {kindLabel(deleteTargets[0])}
                    </Text>
                  </Stack>
                </Paper>
              ) : (
                <Table.ScrollContainer minWidth={320}>
                  <Table className="nex-table" verticalSpacing="xs">
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>Volume</Table.Th>
                        <Table.Th ta="right">Size</Table.Th>
                        <Table.Th>{outcomes ? "Result" : "Kind"}</Table.Th>
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {deleteTargets.map((v) => {
                        const out = outcomes?.find((o) => o.name === v.name);
                        return (
                          <Table.Tr key={v.name}>
                            <Table.Td>
                              <Code fz="xs">{v.name}</Code>
                            </Table.Td>
                            <Table.Td ta="right">
                              <Text size="xs">{formatBytes(v.size)}</Text>
                            </Table.Td>
                            <Table.Td>
                              {out ? (
                                <Text
                                  size="xs"
                                  c={
                                    out.state === "refused" || out.state === "unknown"
                                      ? "red"
                                      : "teal"
                                  }
                                >
                                  {out.text}
                                </Text>
                              ) : (
                                <Text size="xs" c="dimmed">
                                  {kindLabel(v)}
                                </Text>
                              )}
                            </Table.Td>
                          </Table.Tr>
                        );
                      })}
                    </Table.Tbody>
                  </Table>
                </Table.ScrollContainer>
              )}

              {singleTarget &&
                outcomes?.[0] &&
                (outcomes[0].state === "refused" || outcomes[0].state === "unknown") && (
                  <InlineAlert tone="error">
                    {outcomes[0].text}
                  </InlineAlert>
                )}

              {!outcomes && (
                <Stack gap={6}>
                  <Group gap="xs">
                    <Text size="xs" fw={600}>
                      {singleTarget
                        ? "Type the volume name to confirm:"
                        : "Type the number of volumes to confirm:"}
                    </Text>
                    <Code fz="xs">{expectedConfirm}</Code>
                    <CopyButton value={expectedConfirm} timeout={1800}>
                      {({ copied, copy }) => (
                        <ActionIcon
                          type="button"
                          size="xs"
                          variant="subtle"
                          color={copied ? "teal" : "gray"}
                          aria-label={copied ? "Copied confirmation" : "Copy confirmation"}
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
                  <TextInput
                    aria-label={
                      singleTarget
                        ? `Type ${expectedConfirm} to confirm`
                        : `Type ${expectedConfirm} to confirm deleting volumes`
                    }
                    value={deleteTyped}
                    onChange={(e) => setDeleteTyped(e.currentTarget.value)}
                    placeholder={expectedConfirm}
                    autoComplete="off"
                    spellCheck={false}
                    disabled={deleting}
                  />
                </Stack>
              )}

              <Group justify="flex-end" gap="xs">
                {outcomes && !deleting ? (
                  <Button
                    type="button"
                    color="nexBlue"
                    onClick={() => {
                      setDeleteTargets(null);
                      setOutcomes(null);
                      setDeleteTyped("");
                      void loadVolumes();
                    }}
                  >
                    Close and refresh
                  </Button>
                ) : (
                  <>
                    <Button
                      type="button"
                      variant="default"
                      disabled={deleting}
                      onClick={() => setDeleteTargets(null)}
                    >
                      Cancel
                    </Button>
                    <Button
                      type="submit"
                      color="red"
                      loading={deleting}
                      disabled={
                        !allowDelete || deleting || !volumeConfirmMatches(deleteTargets, deleteTyped)
                      }
                    >
                      {singleTarget ? "Delete volume" : `Delete ${deleteTargets.length} volumes`}
                    </Button>
                  </>
                )}
              </Group>
            </Stack>
          </form>
        )}
      </Modal>
    </Stack>
  );
}

// File browser (POST storage/{id}/files)

function StorageFilesTab({
  store,
  ownerHost,
  ctx,
  canManage,
  canDelete,
  deleteWhy,
  onNotify,
}: {
  store: Storage;
  ownerHost?: Host;
  ctx: ShellContext;
  canManage: boolean;
  canDelete: boolean;
  deleteWhy: string;
  onNotify: (message: string, tone?: "info" | "success" | "warning" | "error") => void;
}) {
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  const [path, setPath] = useState("");
  const [entries, setEntries] = useState<FileEntry[] | null>(null);
  const [outdated, setOutdated] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState("");
  const [sort, setSort] = useState<FileSort>({ by: "name", desc: false });
  const [creatingDir, setCreatingDir] = useState(false);
  const [newDirName, setNewDirName] = useState<string | null>(null);

  // Delete entry state (inspect first for Core identity & open-file activity)
  const [deleteTarget, setDeleteTarget] = useState<(FileEntry & { path: string; storeID: string; hostID: string }) | null>(null);
  const [inspection, setInspection] = useState<StorageFilesReply | null>(null);
  const [inspectError, setInspectError] = useState("");
  const [deleting, setDeleting] = useState(false);

  const listAbortRef = useRef<AbortController | null>(null);
  const inspectAbortRef = useRef<AbortController | null>(null);
  const listedRef = useRef("");

  const hostName = ownerHost?.hostname || "the assigned host";
  const browsable = storageBrowsable(store);
  const connected = Boolean(ownerHost && !ownerHost.revoked && ownerHost.connection === "fresh");
  const ready = browsable && canManage && !ctx.unavailable && connected;

  async function listFolder(folder: string) {
    listAbortRef.current?.abort();
    const controller = new AbortController();
    listAbortRef.current = controller;
    if (folder !== path) {
      setEntries(null);
      setFilter("");
    }
    setPath(folder);
    setError("");
    setLoading(true);
    try {
      const reply = await apiRef.current<StorageFilesReply>(
        `storage/${encodeURIComponent(store.id)}/files`,
        "POST",
        { host_id: store.host_id, action: "list", path: folder },
        undefined,
        undefined,
        controller.signal,
      );
      if (!controller.signal.aborted) {
        setEntries(reply.entries || []);
        setOutdated(false);
      }
    } catch (e) {
      if (!controller.signal.aborted) {
        setError((e as Error).message);
        setOutdated(true);
      }
    } finally {
      if (listAbortRef.current === controller) {
        listAbortRef.current = null;
        setLoading(false);
      }
    }
  }

  useEffect(() => {
    // A host that stops reporting leaves its last listing on screen; it is read again once the host is back.
    const key = `${store.id}:${store.host_id}`;
    const folder = listedRef.current === key ? path : "";
    if (listedRef.current !== key) {
      setPath("");
      setEntries(null);
    }
    listedRef.current = key;
    setNewDirName(null);
    setDeleteTarget(null);
    if (ready) {
      void listFolder(folder);
    } else {
      listAbortRef.current?.abort();
      setLoading(false);
      setOutdated(true);
    }
    return () => {
      listAbortRef.current?.abort();
      inspectAbortRef.current?.abort();
    };
  }, [ready, store.id, store.host_id]);

  async function handleCreateFolder(e: FormEvent) {
    e.preventDefault();
    const trimmed = newDirName?.trim() || "";
    if (!ready || outdated || !trimmed || trimmed.includes("/") || creatingDir) return;
    const targetPath = joinRepoPath(path, trimmed);
    setCreatingDir(true);
    try {
      await apiRef.current<StorageFilesReply>(
        `storage/${encodeURIComponent(store.id)}/files`,
        "POST",
        { host_id: store.host_id, action: "mkdir", path: targetPath },
      );
      setNewDirName(null);
      onNotify(`Folder ${targetPath} created.`, "success");
      void listFolder(path);
    } catch (err) {
      onNotify(`Could not create ${targetPath}: ${(err as Error).message}`, "error");
    } finally {
      setCreatingDir(false);
    }
  }

  function fileDeleteHost(path: string) {
    if ((store.kind === "nfs" || store.kind === "smb") &&
        /^nex\/(vms|detached)(\/|$)/i.test(path)) {
      return ctx.data.clusters.find((cluster) => cluster.id === store.cluster_id)?.master_host_id;
    }
    return store.host_id;
  }

  async function inspectForDelete(entry: FileEntry) {
    const targetPath = joinRepoPath(path, entry.name);
    const hostID = fileDeleteHost(targetPath);
    if (!hostID) {
      onNotify("The cluster master is unavailable.", "error");
      return;
    }
    setDeleteTarget({ ...entry, path: targetPath, storeID: store.id, hostID });
    setInspection(null);
    setInspectError("");
    inspectAbortRef.current?.abort();
    const controller = new AbortController();
    inspectAbortRef.current = controller;
    try {
      const reply = await apiRef.current<StorageFilesReply>(
        `storage/${encodeURIComponent(store.id)}/files`,
        "POST",
        { host_id: hostID, action: "inspect", path: targetPath },
        undefined,
        undefined,
        controller.signal,
      );
      if (!controller.signal.aborted) setInspection(reply);
    } catch (e) {
      if (!controller.signal.aborted) setInspectError((e as Error).message);
    }
  }

  if (!browsable) {
    return (
      <EmptyOrStaleState
        variant="empty"
        compact
        title="Block storage has no filesystem directory"
        description="Shared iSCSI uses logical volumes instead of a directory tree. Open the Volumes tab to inspect or clean up unused logical volumes."
      />
    );
  }

  if (!canManage) {
    return (
      <EmptyOrStaleState
        variant="stale"
        compact
        title="Permission required"
        description={refusal("browse files on storage")}
      />
    );
  }

  if (!connected && !entries) {
    return (
      <EmptyOrStaleState
        variant="stale"
        compact
        title={`${hostName} is not connected`}
        description="Reconnect the assigned host to browse this repository."
      />
    );
  }

  const parts = path ? path.split("/") : [];
  const parent = parts.slice(0, -1).join("/");
  const q = filter.trim().toLowerCase();
  const shown = entries
    ? sortFileEntries(
        q ? entries.filter((e) => e.name.toLowerCase().includes(q)) : entries,
        sort,
      )
    : null;

  const deletePath = deleteTarget?.path ?? "";
  const observed = inspection?.entries?.[0];
  const typeChanged =
    deleteTarget && observed?.name === deleteTarget.name && observed.type !== deleteTarget.type;
  const deleteIdentity =
    deleteTarget && observed?.name === deleteTarget.name && !typeChanged
      ? observed.identity
      : undefined;
  const localActivity = inspection?.activity?.local;
  const sameEntry = deleteTarget && observed?.name === deleteTarget.name ? observed : undefined;
  const deletesFirmware = Boolean(sameEntry?.deletes_with?.length);
  const waitingVM = sameEntry?.waiting_vm ?? undefined;
  const inspectionHostName = ctx.data.hosts.find((host) => host.id === deleteTarget?.hostID)?.hostname || hostName;

  async function confirmDeleteFile() {
    if (!deleteTarget || deleteTarget.hostID !== fileDeleteHost(deletePath) || !deleteIdentity || !ready || outdated || deleting) return;
    setDeleting(true);
    try {
      const reply = await apiRef.current<StorageFilesReply>(
        `storage/${encodeURIComponent(deleteTarget.storeID)}/files`,
        "POST",
        {
          host_id: deleteTarget.hostID,
          action: "delete",
          path: deletePath,
          confirm: deletePath,
          identity: deleteIdentity,
          ...(waitingVM ? { discard_waiting_vm: true } : {}),
        },
      );
      if (reply.status === "succeeded") {
        onNotify(`${deletePath} deleted.`, "success");
      } else {
        onNotify(
          `${deletePath} was not fully deleted.${reply.detail ? ` ${sentence(reply.detail)}` : ""}`,
          "warning",
        );
      }
      setDeleteTarget(null);
      void listFolder(path);
    } catch (err) {
      const message = (err as Error).message;
      // 409 carries Nex Core's own refusal; a timeout or a lost connection does not.
      onNotify(
        (err as { status?: number }).status === 409
          ? `${deletePath} was not deleted. ${sentence(message)}`
          : `Result of deleting ${deletePath} is unknown: ${message}. Check folder contents before retrying.`,
        "error",
      );
      setDeleteTarget(null);
      void listFolder(path);
    } finally {
      setDeleting(false);
    }
  }

  return (
    <Stack gap="sm">
      <Group justify="space-between" wrap="wrap" gap="xs">
        <Group gap="xs" wrap="wrap">
          <ActionIcon
            size="sm"
            variant="subtle"
            aria-label="Up one folder"
            disabled={!ready || !path || loading}
            onClick={() => void listFolder(parent)}
          >
            <IconArrowUp size={16} aria-hidden="true" />
          </ActionIcon>
          <Breadcrumbs separator="/">
            <Anchor
              component="button"
              type="button"
              size="xs"
              fw={parts.length === 0 ? 700 : 500}
              disabled={!ready}
              onClick={() => void listFolder("")}
            >
              {store.name}
            </Anchor>
            {parts.map((seg, i) => {
              const target = parts.slice(0, i + 1).join("/");
              const isLast = i === parts.length - 1;
              return (
                <Anchor
                  key={target}
                  component="button"
                  type="button"
                  size="xs"
                  fw={isLast ? 700 : 500}
                  disabled={!ready}
                  onClick={() => void listFolder(target)}
                >
                  {seg}
                </Anchor>
              );
            })}
          </Breadcrumbs>
        </Group>

        <Group gap="xs" wrap="wrap">
          <TextInput
            size="xs"
            aria-label="Filter folder"
            placeholder="Filter folder…"
            leftSection={<IconSearch size={14} />}
            value={filter}
            disabled={!entries?.length}
            onChange={(e) => setFilter(e.currentTarget.value)}
          />
          <Button
            size="xs"
            variant="light"
            color="nexBlue"
            leftSection={<IconFolderNew size={14} />}
            disabled={!ready || outdated || newDirName !== null || loading}
            onClick={() => setNewDirName("")}
          >
            New folder
          </Button>
          <Button
            size="xs"
            variant="default"
            leftSection={<IconRefresh size={14} />}
            disabled={!ready}
            loading={loading}
            onClick={() => void listFolder(path)}
          >
            Refresh
          </Button>
        </Group>
      </Group>

      {newDirName !== null && (
        <form onSubmit={handleCreateFolder}>
          <Paper p="xs" radius="md" withBorder>
            <Group gap="xs" wrap="wrap">
              <TextInput
                size="xs"
                aria-label="New folder name"
                placeholder="Folder name (no slashes)"
                style={{ flex: "1 1 180px" }}
                autoFocus
                disabled={creatingDir}
                value={newDirName}
                onChange={(e) => setNewDirName(e.currentTarget.value)}
              />
              <Button
                type="submit"
                size="xs"
                color="nexBlue"
                loading={creatingDir}
                disabled={!ready || outdated || !newDirName.trim() || newDirName.includes("/")}
              >
                Create
              </Button>
              <Button
                type="button"
                size="xs"
                variant="default"
                disabled={creatingDir}
                onClick={() => setNewDirName(null)}
              >
                Cancel
              </Button>
            </Group>
          </Paper>
        </form>
      )}

      {entries && outdated && !(ready && error) && (
        <EmptyOrStaleState
          variant="stale"
          compact
          title="Last known files"
          description={
            ready
              ? `Reading this folder again from ${hostName}.`
              : `${ctx.unavailable ? "Nex Controller" : hostName} is not answering. This list may be out of date.`
          }
        />
      )}

      {error && ready && (
        <EmptyOrStaleState
          variant="error"
          compact
          title={entries ? "Could not refresh this folder. Showing the last known files." : "Could not list folder"}
          description={error}
          actionLabel="Retry"
          busy={loading}
          onAction={() => void listFolder(path)}
        />
      )}

      {loading && !entries && (
        <Group gap="xs" py="md">
          <Loader size="sm" color="nexBlue" />
          <Text size="xs" c="dimmed">
            Reading folder from {hostName}…
          </Text>
        </Group>
      )}

      {entries && entries.length === 0 && (
        <EmptyOrStaleState
          variant="empty"
          compact
          title="This folder is empty"
          description={`${hostName} reports no files or subfolders here.`}
        />
      )}

      {entries && entries.length > 0 && shown && shown.length === 0 && (
        <EmptyOrStaleState
          variant="empty"
          compact
          title="No matching entries"
          description="No files or folders match the current filter."
          actionLabel="Clear filters"
          onAction={() => setFilter("")}
        />
      )}

      {shown && shown.length > 0 && (
        <Table.ScrollContainer minWidth={500}>
          <Table className="nex-table" highlightOnHover verticalSpacing="xs">
            <Table.Thead>
              <Table.Tr>
                <Table.Th
                  aria-sort={sort.by === "name" ? (sort.desc ? "descending" : "ascending") : "none"}
                >
                  <UnstyledButton
                    type="button"
                    onClick={() =>
                      setSort((s) => ({ by: "name", desc: s.by === "name" ? !s.desc : false }))
                    }
                    style={{ font: "inherit", fontWeight: "inherit", color: "inherit" }}
                  >
                    Name {sort.by === "name" ? (sort.desc ? "↓" : "↑") : ""}
                  </UnstyledButton>
                </Table.Th>
                <Table.Th
                  ta="right"
                  aria-sort={sort.by === "size" ? (sort.desc ? "descending" : "ascending") : "none"}
                >
                  <UnstyledButton
                    type="button"
                    onClick={() =>
                      setSort((s) => ({ by: "size", desc: s.by === "size" ? !s.desc : true }))
                    }
                    style={{
                      font: "inherit",
                      fontWeight: "inherit",
                      color: "inherit",
                      width: "100%",
                      textAlign: "right",
                    }}
                  >
                    Size {sort.by === "size" ? (sort.desc ? "↓" : "↑") : ""}
                  </UnstyledButton>
                </Table.Th>
                <Table.Th
                  aria-sort={
                    sort.by === "modified" ? (sort.desc ? "descending" : "ascending") : "none"
                  }
                >
                  <UnstyledButton
                    type="button"
                    onClick={() =>
                      setSort((s) => ({
                        by: "modified",
                        desc: s.by === "modified" ? !s.desc : true,
                      }))
                    }
                    style={{ font: "inherit", fontWeight: "inherit", color: "inherit" }}
                  >
                    Modified {sort.by === "modified" ? (sort.desc ? "↓" : "↑") : ""}
                  </UnstyledButton>
                </Table.Th>
                <Table.Th ta="right">Actions</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {shown.map((entry) => {
                const isDir = entry.type === "directory";
                const when = parseModifiedDate(entry.modified);
                const managed = isNexManagedRootEntry(path, entry.name);
                return (
                  <Table.Tr key={entry.name}>
                    <Table.Td>
                      <Group gap={6} wrap="nowrap">
                        {isDir ? (
                          <IconFolder size={15} style={{ flexShrink: 0 }} />
                        ) : (
                          <IconFile size={15} style={{ flexShrink: 0 }} />
                        )}
                        {isDir ? (
                          <Anchor
                            component="button"
                            type="button"
                            size="xs"
                            fw={600}
                            disabled={!ready}
                            onClick={() => void listFolder(joinRepoPath(path, entry.name))}
                          >
                            {entry.name}
                          </Anchor>
                        ) : (
                          <Text size="xs">{entry.name}</Text>
                        )}
                        {managed && (
                          <Badge size="xs" variant="light" color="gray">
                            Nex managed
                          </Badge>
                        )}
                        {entry.waiting_vm && (
                          <Badge size="xs" variant="light" color="yellow">
                            {`Waiting to be recovered: ${entry.waiting_vm.name}`}
                          </Badge>
                        )}
                      </Group>
                    </Table.Td>
                    <Table.Td ta="right">
                      <Text size="xs" c={isDir ? "dimmed" : undefined}>
                        {entry.type === "file" ? formatBytes(entry.size) : "-"}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" c="dimmed">
                        {when ? when.toLocaleString() : "-"}
                      </Text>
                    </Table.Td>
                    <Table.Td ta="right">
                      {entry.type !== "other" && (
                        <Tooltip
                          label={
                            managed
                              ? "Managed by Nex Core"
                              : deleteWhy || `Delete ${isDir ? "folder" : "file"}`
                          }
                          withArrow
                        >
                          <ActionIcon
                            size="sm"
                            variant="subtle"
                            color="red"
                            aria-label={`Delete ${entry.name}`}
                            disabled={managed || !canDelete || !ready || outdated}
                            onClick={() => void inspectForDelete(entry)}
                          >
                            <IconDelete size={14} aria-hidden="true" />
                          </ActionIcon>
                        </Tooltip>
                      )}
                    </Table.Td>
                  </Table.Tr>
                );
              })}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
      )}

      <Text size="xs" c="dimmed">
        {outdated ? "" : `Live listing from ${hostName}. `}Other hosts or NFS/SMB clients can change files at any time;
        refresh before deleting.
      </Text>

      {/* Safe exact-path Delete File/Folder ConfirmModal */}
      <ConfirmModal
        opened={Boolean(deleteTarget)}
        onClose={() => {
          inspectAbortRef.current?.abort();
          setDeleteTarget(null);
        }}
        onConfirm={confirmDeleteFile}
        title={
          waitingVM
            ? `Delete waiting VM ${waitingVM.name}?`
            : deleteTarget
              ? `Delete ${deleteTarget.type === "directory" ? "folder" : "file"} ${deleteTarget.name}?`
              : "Delete file?"
        }
        targetName={deletePath}
        targetNoun="relative path"
        confirmLabel={waitingVM ? "Delete VM for good" : deleteTarget?.type === "directory" ? "Delete folder" : "Delete file"}
        confirmColor="red"
        busy={deleting}
        disabled={!deleteIdentity || outdated || !canDelete || ctx.unavailable}
        error={
          inspectError ||
          (typeChanged
            ? "This entry's type changed. Close, refresh, and try again."
            : deleteTarget && inspection && !deleteIdentity
              ? "Nex Core did not return an identity for this entry. Refresh and try again."
              : undefined)
        }
        description={
          <Stack gap="xs">
            <Text size="sm">
              Permanently deletes <Code fz="xs">{deletePath}</Code> from {store.name}. This cannot
              be undone.
            </Text>
            {waitingVM && (
              <InlineAlert tone="warn">
                {`VM ${waitingVM.name} is waiting to be recovered from this folder. Deleting it removes the VM for good. Make sure the host that last ran it is powered off.`}
              </InlineAlert>
            )}
            {deletesFirmware && (
              <Text size="sm">The UEFI settings and TPM state kept with this disk are deleted too.</Text>
            )}
            {!inspection && !inspectError && (
              <Group gap="xs">
                <Loader size="xs" color="nexBlue" />
                <Text size="xs" c="dimmed">
                  Inspecting file identity and open-file activity on {inspectionHostName}…
                </Text>
              </Group>
            )}
            {inspection && (
              <Paper p="xs" radius="sm" withBorder>
                <Stack gap={4}>
                  <Group gap="xs">
                    <Text size="xs" fw={600}>Use on {inspectionHostName}:</Text>
                    <StatusBadge
                      status={
                        localActivity === "in_use"
                          ? "warning"
                          : localActivity === "not_observed"
                            ? "ok"
                            : "unknown"
                      }
                      label={
                        localActivity === "in_use"
                          ? "In use"
                          : localActivity === "not_observed"
                            ? "No use observed"
                            : "Unknown"
                      }
                      size="xs"
                    />
                  </Group>
                  <Text size="xs" c="dimmed">
                    Use by other clients: Unknown
                  </Text>
                </Stack>
              </Paper>
            )}
            {localActivity === "in_use" && (
              <InlineAlert tone="warn">
                {`Something on ${inspectionHostName} currently has this entry open. Deleting it may break running workloads.`}
              </InlineAlert>
            )}
          </Stack>
        }
      />
    </Stack>
  );
}


export type StorageDrawerProps = {
  ctx: ShellContext;
  drawerTarget: DrawerTarget | null;
  onClose: () => void;
  onOpenVM?: (vmID: string, clusterID: string) => void;
  onEditStorage: (store: Storage) => void;
  onDeleteStorage: (store: Storage) => void;
  onImportVMs?: (store: Storage) => void;
  onAddZFSHost?: (store: Storage, hostID: string) => void;
  onNotify: (message: string, tone?: "info" | "success" | "warning" | "error") => void;
};

export function StorageDrawer({
  ctx,
  drawerTarget,
  onClose,
  onOpenVM,
  onEditStorage,
  onDeleteStorage,
  onImportVMs,
  onAddZFSHost,
  onNotify,
}: StorageDrawerProps) {
  const isOpen = drawerTarget?.kind === "storage";
  const matches = isOpen ? ctx.data.storage.filter(s => s.id === drawerTarget.id &&
    (!drawerTarget.clusterID || drawerTarget.clusterID === "*" || s.cluster_id === drawerTarget.clusterID)) : [];
  const store = matches.length === 1 ? matches[0] : null;

  const [activeTab, setActiveTab] = useState<string>("summary");
  const [replaceTarget, setReplaceTarget] = useState<{
    host: Host; clusterID: string; repositoryID: string; repositoryName: string;
  } | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    const requested = drawerTarget?.tab;
    if (requested === "files" || requested === "volumes" || requested === "summary") {
      setActiveTab(requested);
    } else {
      setActiveTab("summary");
    }
  }, [isOpen, drawerTarget?.id, drawerTarget?.tab]);

  const cluster = store ? ctx.data.clusters.find((c) => c.id === store.cluster_id) : undefined;
  const master = cluster
    ? ctx.data.hosts.find((h) => h.id === cluster.master_host_id)
    : undefined;
  const ownerHost = store ? ctx.data.hosts.find((h) => h.id === store.host_id) : undefined;
  const clusterHosts = useMemo(
    () =>
      store
        ? ctx.data.hosts.filter((h) => h.cluster_id === store.cluster_id && !h.revoked)
        : [],
    [ctx.data.hosts, store],
  );

  const attachedVMs = useMemo(() => {
    if (!store) return [];
    return ctx.data.vms.filter(
      (vm) =>
        vm.cluster_id === store.cluster_id &&
        vm.spec?.disks?.some((d) => d.storage_id === store.id),
    );
  }, [ctx.data.vms, store]);

  const replacementHost = clusterHosts.find((h) => h.id === replaceTarget?.host.id);
  const replacementAccess = store?.zfs_host_access?.find((item) => item.host_id === replacementHost?.id);
  if (!isOpen) {
    return (
      <ResizableDrawer
        opened={false}
        onClose={onClose}
        position="right"
        size="xl"
        title="Storage inspector"
      />
    );
  }
  if (!store) {
    return (
      <ResizableDrawer
        opened={true}
        onClose={onClose}
        position="right"
        size="xl"
        padding="lg"
        title="Storage inspector"
      >
        <EmptyOrStaleState
          variant="empty"
          title="Storage repository not found"
          description="This storage repository is no longer present in the current cluster inventory. It may have been detached or belongs to a host that has not reported yet."
          actionLabel="Close"
          onAction={onClose}
        />
      </ResizableDrawer>
    );
  }

  const place = clusterPlace(ctx.data, store.cluster_id);
  const canManage = allows(ctx.access, "storage.manage", place);
  const canDelete = allows(ctx.access, "storage.delete", place);
  const canErase = allows(ctx.access, "storage.erase", place);
  const manageWhy = canManage ? "" : refusal("change storage");
  const deleteWhy = canDelete ? "" : refusal("delete storage");
  const replaceWhy = (canErase ? "" : refusal("erase disks")) || manageWhy;

  const ownerFresh = storageOwnerFresh(store, ctx.data.hosts);
  const lifecycleReady = storageLifecycleReady(store);
  const lifecycleWhy = !ownerFresh
    ? storageBlockedReason(store, ctx.data.hosts)
    : !lifecycleReady
      ? "Wait for this repository to finish setting up."
      : "";

  const kindMeta = storageKindMeta(store.kind);
  const scopeMeta = storageScopeBadge(store, ctx.data.hosts);
  const accessStatus = ownerFresh ? storageAccessStatus(store) : "stale";
  const hostRows = storageHostAccessRows(store, ctx.data.hosts);
  const pendingVMs = store.recovery_manifest?.pending || [];
  const importVMsBlocker = storageImportVMsBlocker(store, master, manageWhy);

  const totalBytes = store.access?.total_bytes ?? 0;
  const freeBytes = store.access?.available_bytes;
  const hasCapacity = totalBytes > 0 && freeBytes !== undefined && freeBytes >= 0;
  const usedBytes = hasCapacity ? Math.max(0, totalBytes - freeBytes!) : 0;
  const usedPct = hasCapacity ? Math.min(100, Math.round((usedBytes / totalBytes) * 100)) : 0;

  const capBadges: string[] = [];
  if (store.capabilities?.vm_disk) capBadges.push("VM disks");
  if (store.capabilities?.iso) capBadges.push("ISO media");
  if (store.capabilities?.thin) capBadges.push("Thin");
  if (store.capabilities?.thick) capBadges.push("Thick");
  if (store.capabilities?.shared) capBadges.push("Shared");

  return (
    <>
      <ResizableDrawer
        opened={isOpen}
        onClose={onClose}
        position="right"
        size="xl"
        padding="lg"
        title={
          <Group gap="xs" wrap="wrap">
            <IconStorage size={18} aria-hidden="true" />
            <Text fw={700} size="md">
              {store.name}
            </Text>
            <Badge size="xs" variant="light" color={kindMeta.color}>
              {kindMeta.label}
            </Badge>
            <StatusBadge
              status={accessStatus}
              label={ownerFresh ? undefined : "Stale / Unknown"}
              size="xs"
            />
          </Group>
        }
      >
        <Stack gap="md">
          {/* Quick action bar */}
          <Group justify="space-between" wrap="wrap" gap="xs">
            <Text size="xs" c="dimmed">
              Cluster {cluster?.name || store.cluster_id} · {scopeMeta.label} ·{" "}
              <Code fz="xs">{storageSourceLabel(store)}</Code>
            </Text>
            <Group gap="xs">
              {pendingVMs.length > 0 && onImportVMs && (
                <Tooltip
                  label={
                    importVMsBlocker ||
                    `Import ${pendingVMs.length} awaiting VM${pendingVMs.length === 1 ? "" : "s"}`
                  }
                  withArrow
                >
                  <Button
                    size="xs"
                    color="nexBlue"
                    leftSection={<IconImportVms size={14} />}
                    disabled={ctx.busy || ctx.unavailable || Boolean(importVMsBlocker)}
                    onClick={() => onImportVMs(store)}
                  >
                    Import VMs ({pendingVMs.length})
                  </Button>
                </Tooltip>
              )}
              <Tooltip label={manageWhy || lifecycleWhy || "Recheck storage access"} withArrow>
                <Button
                  size="xs"
                  variant="light"
                  color="nexBlue"
                  leftSection={<IconRefresh size={14} />}
                  disabled={ctx.busy || ctx.unavailable || Boolean(manageWhy || lifecycleWhy)}
                  onClick={() => ctx.dialogs.recheckStorage(store.id)}
                >
                  Recheck access
                </Button>
              </Tooltip>
              <Tooltip label={manageWhy || lifecycleWhy || "Edit or rename storage"} withArrow>
                <Button
                  size="xs"
                  variant="default"
                  leftSection={<IconEdit size={14} />}
                  disabled={
                    ctx.busy ||
                    ctx.unavailable ||
                    store.tombstone ||
                    Boolean(manageWhy || lifecycleWhy)
                  }
                  onClick={() => onEditStorage(store)}
                >
                  Edit
                </Button>
              </Tooltip>
              <Tooltip
                label={
                  deleteWhy ||
                  (defaultLocalStorage(store)
                    ? "Default host storage cannot be detached."
                    : lifecycleWhy || "Detach storage configuration")
                }
                withArrow
              >
                <Button
                  size="xs"
                  variant="light"
                  color="red"
                  leftSection={<IconDelete size={14} />}
                  disabled={
                    ctx.busy ||
                    ctx.unavailable ||
                    store.tombstone ||
                    defaultLocalStorage(store) ||
                    Boolean(deleteWhy || lifecycleWhy)
                  }
                  onClick={() => onDeleteStorage(store)}
                >
                  Detach
                </Button>
              </Tooltip>
            </Group>
          </Group>

          {!ownerFresh && (
            <EmptyOrStaleState
              variant="stale"
              compact
              title="Assigned host is not reporting"
              description={`${ownerHost?.hostname || store.host_id} is offline or stale. Showing its last reported capacity and health; current reachability is unknown.`}
            />
          )}

          {store.access?.error && (
            <InlineAlert tone="error">
              {store.access.error}
            </InlineAlert>
          )}

          {store.recovery_manifest?.error && store.recovery_manifest.error !== store.access?.error && (
            <InlineAlert tone="warn">
              Recovery record: {store.recovery_manifest.error}
            </InlineAlert>
          )}

          {pendingVMs.length > 0 && (
            <InlineAlert tone="info" icon={<IconImportVms size={16} />}>
              <Group justify="space-between" wrap="wrap" gap="xs">
                <Text size="xs">
                  <Text span fw={700}>
                    {pendingVMs.length} {pendingVMs.length === 1 ? "VM" : "VMs"} awaiting import
                  </Text>{" "}
                  from this repository&apos;s recovery record (
                  {pendingVMs
                    .slice(0, 4)
                    .map((vm) => vm.name)
                    .join(", ")}
                  {pendingVMs.length > 4 ? `, +${pendingVMs.length - 4} more` : ""}).
                </Text>
                {onImportVMs && (
                  <Tooltip
                    label={
                      importVMsBlocker ||
                      `Map networks and import ${pendingVMs.length} awaiting VM${pendingVMs.length === 1 ? "" : "s"}`
                    }
                    withArrow
                  >
                    <Button
                      size="compact-xs"
                      color="nexBlue"
                      disabled={ctx.busy || ctx.unavailable || Boolean(importVMsBlocker)}
                      onClick={() => onImportVMs(store)}
                    >
                      Import VMs
                    </Button>
                  </Tooltip>
                )}
              </Group>
            </InlineAlert>
          )}

          <Tabs
            keepMounted={false}
            value={activeTab}
            onChange={(val) => {
                    setActiveTab(val || "summary");
                    void ctx.reload();
                  }}
            variant="pills"
            color="nexBlue"
            radius="md"
          >
            <Tabs.List mb="md">
              <Tabs.Tab value="summary" leftSection={<IconStorage size={14} />}>
                Summary &amp; Host Access
              </Tabs.Tab>
              <Tabs.Tab value="volumes" leftSection={<IconDisk size={14} />}>
                Volumes
              </Tabs.Tab>
              <Tabs.Tab value="files" leftSection={<IconFolder size={14} />}>
                Files
              </Tabs.Tab>
            </Tabs.List>

            {/* Tab 1: Summary & Host Access + ZFS Health */}
            <Tabs.Panel value="summary">
              <Stack gap="md">
                {/* Details & Capacity Card */}
                <Card className="nex-card" radius="md" padding="md">
                  <Stack gap="sm">
                    <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
                      <Box>
                        <Text size="xs" fw={600} c="dimmed">Source / target</Text>
                        <Code fz="xs" mt={4} style={{ overflowWrap: "anywhere" }}>
                          {storageSourceLabel(store)}
                        </Code>
                      </Box>
                      <Box>
                        <Text size="xs" fw={600} c="dimmed">Mount path</Text>
                        <Code fz="xs" mt={4} style={{ overflowWrap: "anywhere" }}>
                          {store.path || "-"}
                        </Code>
                      </Box>
                      <Box>
                        <Text size="xs" fw={600} c="dimmed">Repository ID &amp; generation</Text>
                        <Text size="xs" mt={4}>
                          <Code fz="xs">{store.id}</Code> · gen {store.generation ?? 0}
                        </Text>
                      </Box>
                      <Box>
                        <Text size="xs" fw={600} c="dimmed">Last checked</Text>
                        <Text size="xs" mt={4}>
                          {store.access?.observed_at &&
                          storageCheckedLabel(store.access.observed_at) !== "Not checked"
                            ? `${relativeTime(store.access.observed_at)} (${new Date(store.access.observed_at).toLocaleString()})`
                            : "Not checked"}
                        </Text>
                      </Box>
                      {(store.recovery_manifest || defaultLocalStorage(store)) && (
                        <Box>
                          <Text size="xs" fw={600} c="dimmed">Recovery record</Text>
                          <Group gap={6} mt={4} wrap="wrap">
                            {store.recovery_manifest?.error && (
                              <StatusBadge status="needs_attention" size="xs" />
                            )}
                            <Text size="xs">{recoveryRecordText(store)}</Text>
                          </Group>
                        </Box>
                      )}
                    </SimpleGrid>

                    {capBadges.length > 0 && (
                      <Text size="xs" c="dimmed">
                        Capabilities: {capBadges.join(" · ")}
                      </Text>
                    )}

                    <Divider />

                    <Box>
                      <Group justify="space-between" mb={6}>
                        <Text size="xs" fw={600}>
                          {ownerFresh ? "Capacity" : "Last reported capacity"}
                        </Text>
                        <Text size="xs" c="dimmed">
                          {hasCapacity
                            ? `${formatBytes(usedBytes)} used of ${formatBytes(totalBytes)} (${usedPct}% · ${formatBytes(freeBytes)} free)`
                            : "Not reported"}
                        </Text>
                      </Group>
                      <Progress
                        value={hasCapacity ? usedPct : 0}
                        size="md"
                        radius="sm"
                        color={usedPct >= 90 ? "red" : usedPct >= 75 ? "orange" : "nexBlue"}
                      />
                    </Box>
                  </Stack>
                </Card>

                {/* Per-Host Access Matrix */}
                <Card className="nex-card" radius="md" padding="md">
                  <Stack gap="sm">
                    <Group justify="space-between" wrap="wrap" gap="xs">
                      <Box>
                        <Text size="sm" fw={700}>
                          Per-host access matrix
                        </Text>
                        <Text size="xs" c="dimmed">
                          Actual observed access per cluster host. Local pools are never reported as
                          shared.
                        </Text>
                      </Box>
                      <Button
                        size="compact-xs"
                        variant="light"
                        color="nexBlue"
                        leftSection={<IconRefresh size={14} />}
                        disabled={
                          ctx.busy || ctx.unavailable || Boolean(manageWhy || lifecycleWhy)
                        }
                        onClick={() => ctx.dialogs.recheckStorage(store.id)}
                      >
                        Recheck
                      </Button>
                    </Group>

                    <Table.ScrollContainer minWidth={460}>
                      <Table className="nex-table" verticalSpacing="xs">
                        <Table.Thead>
                          <Table.Tr>
                            <Table.Th>Host</Table.Th>
                            <Table.Th>Role</Table.Th>
                            <Table.Th>Access</Table.Th>
                            <Table.Th>Detail</Table.Th>
                          </Table.Tr>
                        </Table.Thead>
                        <Table.Tbody>
                          {hostRows.map((row) => {
                            const badgeStatus =
                              row.tone === "ok"
                                ? "healthy"
                                : row.tone === "warn"
                                  ? "warning"
                                  : row.tone === "bad"
                                    ? "error"
                                    : row.tone === "unknown"
                                      ? "stale"
                                      : "neutral";
                            return (
                              <Table.Tr key={row.host.id}>
                                <Table.Td>
                                  <Text size="xs" fw={600}>
                                    {row.host.hostname}
                                  </Text>
                                </Table.Td>
                                <Table.Td>
                                  <Badge
                                    size="xs"
                                    variant="light"
                                    color={row.host.id === cluster?.master_host_id ? "nexBlue" : "gray"}
                                  >
                                    {row.host.id === cluster?.master_host_id ? "Master" : "Member"}
                                  </Badge>
                                </Table.Td>
                                <Table.Td>
                                  <StatusBadge
                                    status={badgeStatus}
                                    label={row.label}
                                    size="xs"
                                  />
                                </Table.Td>
                                <Table.Td>
                                  <Text size="xs" c="dimmed">
                                    {row.detail || "-"}
                                  </Text>
                                  {row.paths && (
                                    <Text
                                      size="xs"
                                      fw={row.paths.tone === "ok" ? undefined : 600}
                                      c={
                                        row.paths.tone === "warn"
                                          ? "orange"
                                          : row.paths.tone === "bad"
                                            ? "red"
                                            : "dimmed"
                                      }
                                    >
                                      {row.paths.text}
                                    </Text>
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

                {store.kind === "zfs" && (
                  <Stack gap="sm">
                    <Text size="sm" fw={700}>
                      ZFS pool health
                    </Text>

                    {store.zfs_host_access && store.zfs_host_access.length > 0 ? (
                      clusterHosts
                        .filter(
                          (h) => store.zfs_scope === "cluster" || h.id === store.host_id,
                        )
                        .map((host) => {
                          const zha = store.zfs_host_access?.find((a) => a.host_id === host.id);
                          const poolFresh =
                            host.connection === "fresh" &&
                            storageObservationFresh(zha?.observed_at);
                          if (!zha?.pool) {
                            return (
                              <Card key={host.id} className="nex-card" radius="md" padding="sm">
                                <Group justify="space-between" wrap="wrap" gap="xs">
                                  <Box>
                                    <Text size="xs" fw={600}>
                                      {host.hostname}
                                    </Text>
                                    <Text size="xs" c="dimmed">
                                      {zha?.error || "ZFS pool not configured on this host yet."}
                                    </Text>
                                  </Box>
                                  {!zha &&
                                    store.zfs_scope === "cluster" &&
                                    host.connection === "fresh" &&
                                    onAddZFSHost && (
                                      <Button
                                        size="compact-xs"
                                        variant="light"
                                        color="nexBlue"
                                        disabled={Boolean(replaceWhy)}
                                        onClick={() => onAddZFSHost(store, host.id)}
                                      >
                                        Add this host
                                      </Button>
                                    )}
                                </Group>
                              </Card>
                            );
                          }
                          return (
                            <ZFSPoolCard
                              key={host.id}
                              title={`${host.hostname} · ZFS pool`}
                              pool={zha.pool}
                              fresh={poolFresh}
                              canReplace={poolFresh}
                              replaceWhy={replaceWhy}
                              onReplace={() => setReplaceTarget({
                                host, clusterID: store.cluster_id,
                                repositoryID: store.id, repositoryName: store.name,
                              })}
                            />
                          );
                        })
                    ) : store.access?.zfs_pool ? (
                      <ZFSPoolCard
                        title={`${ownerHost?.hostname || store.host_id} · ZFS pool`}
                        pool={store.access.zfs_pool}
                        fresh={ownerFresh && storageObservationFresh(store.access.observed_at)}
                        canReplace={false}
                        replaceWhy="Disk replacement is managed through ZFS-provisioned repositories."
                      />
                    ) : (
                      <Text size="xs" c="dimmed">
                        No ZFS pool status reported yet by Nex Core.
                      </Text>
                    )}
                  </Stack>
                )}

                {/* Attached VMs */}
                <Card className="nex-card" radius="md" padding="md">
                  <Stack gap="xs">
                    <Group justify="space-between">
                      <Text size="sm" fw={700}>
                        Attached virtual machines
                      </Text>
                      <Badge size="xs" variant="light" color="nexBlue">
                        {attachedVMs.length} {attachedVMs.length === 1 ? "VM" : "VMs"}
                      </Badge>
                    </Group>
                    {attachedVMs.length === 0 ? (
                      <Text size="xs" c="dimmed">
                        No VMs currently reference disks on this storage repository.
                      </Text>
                    ) : (
                      <Table.ScrollContainer minWidth={380}>
                        <Table className="nex-table" verticalSpacing="xs">
                          <Table.Thead>
                            <Table.Tr>
                              <Table.Th>VM</Table.Th>
                              <Table.Th>Host</Table.Th>
                              <Table.Th>State</Table.Th>
                            </Table.Tr>
                          </Table.Thead>
                          <Table.Tbody>
                            {attachedVMs.map((vm) => {
                              const vmHost = ctx.data.hosts.find((h) => h.id === vm.host_id);
                              return (
                                <Table.Tr key={vm.id}>
                                  <Table.Td>
                                    {onOpenVM ? (
                                      <Anchor
                                        component="button"
                                        type="button"
                                        size="xs"
                                        fw={600}
                                        onClick={() => onOpenVM(vm.id, vm.cluster_id)}
                                      >
                                        {vm.name}
                                      </Anchor>
                                    ) : (
                                      <Text size="xs" fw={600}>
                                        {vm.name}
                                      </Text>
                                    )}
                                  </Table.Td>
                                  <Table.Td>
                                    <Text size="xs" c="dimmed">
                                      {vmHost?.hostname || vm.host_id}
                                    </Text>
                                  </Table.Td>
                                  <Table.Td>
                                    <StatusBadge
                                      status={vm.freshness === "fresh" ? vm.state : "stale"}
                                      label={
                                        vm.freshness === "fresh"
                                          ? statusLabel(vm.state)
                                          : "Unknown"
                                      }
                                      size="xs"
                                    />
                                  </Table.Td>
                                </Table.Tr>
                              );
                            })}
                          </Table.Tbody>
                        </Table>
                      </Table.ScrollContainer>
                    )}
                  </Stack>
                </Card>
              </Stack>
            </Tabs.Panel>

            {/* Tab 2: Volumes */}
            <Tabs.Panel value="volumes">
              <StorageVolumesTab
                key={JSON.stringify([store.id, master?.id])}
                store={store}
                master={master}
                hosts={ctx.data.hosts}
                ctx={ctx}
                canManage={canManage}
                canDelete={canDelete}
                deleteWhy={deleteWhy}
                onNotify={onNotify}
              />
            </Tabs.Panel>

            {/* Tab 3: Files */}
            <Tabs.Panel value="files">
              <StorageFilesTab
                store={store}
                ownerHost={ownerHost}
                ctx={ctx}
                canManage={canManage}
                canDelete={canDelete}
                deleteWhy={deleteWhy}
                onNotify={onNotify}
              />
            </Tabs.Panel>
          </Tabs>
        </Stack>
      </ResizableDrawer>

      {replaceTarget && replaceTarget.repositoryID === store.id && replaceTarget.clusterID === store.cluster_id && (
        <ZFSReplaceDiskModal
          opened={Boolean(replaceTarget)}
          onClose={() => setReplaceTarget(null)}
          clusterID={replaceTarget.clusterID}
          repositoryID={replaceTarget.repositoryID}
          repositoryName={replaceTarget.repositoryName}
          host={replaceTarget.host}
          pool={replacementAccess?.pool}
          api={ctx.api}
          reload={ctx.reload}
          unavailable={ctx.unavailable || Boolean(replaceWhy) ||
            replacementHost?.connection !== "fresh" ||
            !storageObservationFresh(replacementAccess?.observed_at)}
          onNotify={onNotify}
        />
      )}
    </>
  );
}
