// SPDX-License-Identifier: AGPL-3.0-only
// The ISO library: transfers in progress and one row per image.
import { memo, useEffect, useMemo, useRef, useState, type DragEvent, type ReactNode } from "react";
import { Button, Progress } from "@mantine/core";
import { IconDelete, IconDownload, IconIso, IconUpload } from "../../../icons";
import { EmptyOrStaleState } from "../..";
import { allows, refusal } from "../../../access";
import { statusLabel } from "../../../labels";
import type { Media } from "../../../managed";
import type { ShellContext } from "../../../shell-types";
import type { ISODownloadProgress } from "../../../types";
import { formatBytes, formatTimeLeft } from "../../format";
import { formatRate, mediaDiscardable, mediaRemovable } from "./StorageModals";
import { ClearFilters, FilterChip, RowAction, SortHeader, SortSelect, StatusText } from "./StorageListParts";
import {
  countOptions,
  filterISOs,
  filtersActive,
  isoStateLabel,
  sortISOs,
  type ISOFilters,
  type ISORow,
  type ISOSortKey,
  type Sort,
} from "./storage-view";

export type ISODownload = { key: string; name: string; hostName: string; download: ISODownloadProgress };

const SORT_OPTIONS: { value: ISOSortKey; label: string; desc?: boolean }[] = [
  { value: "name", label: "name" },
  { value: "repository", label: "repository" },
  { value: "size", label: "largest", desc: true },
  { value: "status", label: "problems first" },
];

function Transfer({
  icon,
  title,
  detail,
  progress,
  children,
}: {
  icon: ReactNode;
  title: string;
  detail: string;
  progress?: ReactNode;
  children: ReactNode;
}) {
  return (
    <div className="st-transfer">
      {icon}
      <div className="st-transfer-meta">
        <b>{title}</b>
        <span className="st-muted">{detail}</span>
      </div>
      <div className="st-transfer-figures">{children}</div>
      {progress}
    </div>
  );
}

// Between samples the received size moves at the measured rate.
function LiveDownload({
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
    <Transfer
      icon={<IconDownload size={20} aria-hidden="true" />}
      title={`Downloading ${name}`}
      detail={`To ${hostName} from a URL`}
      progress={percent !== undefined && <Progress value={percent} size="sm" color="nexBlue" aria-label={`Downloading ${name}`} />}
    >
      <b>{percent !== undefined ? `${percent}%` : "In progress"}</b>
      <span>{total ? `${formatBytes(done)} of ${formatBytes(total)}` : formatBytes(done)}</span>
      {rate > 0 && <span>{formatRate(rate)}</span>}
      {moving && total !== undefined && total > 0 && total > done && <span>{formatTimeLeft((total - done) / rate)}</span>}
    </Transfer>
  );
}

function UploadProgress({ ctx }: { ctx: ShellContext }) {
  const { upload } = ctx;
  if (!upload || upload.state === "succeeded") return null;
  const uploading = upload.state === "uploading";
  return (
    <Transfer
      icon={<IconUpload size={20} aria-hidden="true" />}
      title={uploading ? `Uploading ${upload.name}` : `${upload.name}: ${statusLabel(upload.state).toLowerCase()}`}
      detail={upload.message || (uploading ? "From this browser to the Controller" : "The upload ended")}
      progress={
        <Progress
          value={upload.percent}
          size="sm"
          color={uploading ? "nexBlue" : upload.state === "failed" ? "red" : "orange"}
          aria-label={`Upload of ${upload.name}`}
        />
      }
    >
      <b>{upload.percent}%</b>
      <span>{formatBytes(upload.loaded)} of {formatBytes(upload.total)}</span>
      {uploading && upload.rate > 0 && <span>{formatRate(upload.rate)}</span>}
      {uploading && (
        <Button size="compact-xs" variant="light" color="red" onClick={ctx.onCancelUpload}>
          Cancel
        </Button>
      )}
    </Transfer>
  );
}

const count = (isos: number) => `${isos} ${isos === 1 ? "ISO" : "ISOs"}`;

export function ISOLibrary({
  rows,
  downloads,
  ctx,
  query,
  filters,
  onFilters,
  onClear,
  sort,
  onSort,
  uploadBlocker,
  onUpload,
  onDelete,
  onReject,
}: {
  rows: ISORow[];
  downloads: ISODownload[];
  ctx: ShellContext;
  query: string;
  filters: ISOFilters;
  onFilters: (filters: ISOFilters) => void;
  onClear: () => void;
  sort: Sort<ISOSortKey>;
  onSort: (sort: Sort<ISOSortKey>) => void;
  uploadBlocker: string;
  onUpload: (file: File | null) => void;
  onDelete: (media: Media) => void;
  onReject: (reason: string) => void;
}) {
  const [dropping, setDropping] = useState(false);
  const shown = useMemo(
    () => sortISOs(filterISOs(rows, query, filters), sort),
    [rows, query, filters, sort],
  );
  const options = useMemo(
    () => ({
      repository: countOptions(
        rows.map((row) => ({ value: row.media.storage_id, label: `${row.repository} (${row.place})` })),
      ),
      status: countOptions(rows.map((row) => ({ value: row.state, label: isoStateLabel(row.state) }))),
    }),
    [rows],
  );
  const storageNameById = useMemo(
    () => new Map(ctx.data.storage.filter((store) => store.id && store.name).map((store) => [store.id, store.name])),
    [ctx.data.storage],
  );
  const { knownClusters, manageableClusters } = useMemo(() => {
    const known = new Set<string>();
    const manageable = new Set<string>();
    for (const cluster of ctx.data.clusters) {
      known.add(cluster.id);
      if (allows(ctx.access, "media.manage", { cluster_id: cluster.id, site_id: cluster.site_id })) {
        manageable.add(cluster.id);
      }
    }
    return { knownClusters: known, manageableClusters: manageable };
  }, [ctx.access, ctx.data.clusters]);
  const filtered = Boolean(query) || filtersActive(filters);
  const size = useMemo(
    () => shown.reduce((sum, row) => sum + (row.media.status === "succeeded" ? row.media.size_bytes || 0 : 0), 0),
    [shown],
  );

  const carriesFiles = (event: DragEvent) => event.dataTransfer.types.includes("Files");

  function dragOver(event: DragEvent) {
    if (!carriesFiles(event)) return;
    event.preventDefault();
    // "none" would stop the drop event that explains why the upload is refused.
    event.dataTransfer.dropEffect = "copy";
    setDropping(!uploadBlocker);
  }

  function drop(event: DragEvent) {
    if (!carriesFiles(event)) return;
    event.preventDefault();
    setDropping(false);
    if (uploadBlocker) onReject(uploadBlocker);
    else if (event.dataTransfer.files.length !== 1) onReject("Drop one ISO image at a time.");
    else onUpload(event.dataTransfer.files[0]);
  }

  return (
    <div
      className="st-isos"
      data-dropping={dropping || undefined}
      onDragOver={dragOver}
      onDragLeave={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget as Node | null)) setDropping(false);
      }}
      onDrop={drop}
    >
      <UploadProgress ctx={ctx} />
      {downloads.map((item) => (
        <LiveDownload key={item.key} name={item.name} hostName={item.hostName} download={item.download} />
      ))}

      {rows.length === 0 ? (
        <EmptyOrStaleState
          variant="empty"
          title="No ISOs in the library"
          description="Upload an ISO, download one from a URL, or place .iso files on a registered share."
          actionLabel={uploadBlocker ? undefined : "Upload ISO"}
          onAction={uploadBlocker ? undefined : () => onUpload(null)}
        />
      ) : (
        <>
          <div className="st-toolbar">
            <FilterChip
              label="Repository"
              options={options.repository}
              value={filters.repository}
              missingLabel={(id) => storageNameById.get(id) ?? id}
              onChange={(repository) => onFilters({ ...filters, repository })}
            />
            <FilterChip
              label="Status"
              options={options.status}
              value={filters.status}
              missingLabel={isoStateLabel}
              onChange={(status) => onFilters({ ...filters, status })}
            />
            <span className="st-muted" role="status">
              {filtered ? `${shown.length} of ${count(rows.length)}` : count(rows.length)}, {formatBytes(size)}
            </span>
            {filtered && <ClearFilters onClick={onClear} />}
            <span className="st-spacer" />
            <SortSelect options={SORT_OPTIONS} sort={sort} onSort={onSort} />
            {!uploadBlocker && (
              <span className="st-muted st-drop-hint">{dropping ? "Drop to upload" : "Drop an .iso here to upload"}</span>
            )}
          </div>

          {shown.length === 0 ? (
            <EmptyOrStaleState
              variant="empty"
              compact
              title={query ? `No ISOs match "${query}"` : "No ISOs match these filters"}
              description="Search covers names, folders, repositories and hosts."
              actionLabel="Clear filters"
              onAction={onClear}
            />
          ) : (
            <div className="st-list">
              <table role="table" className="st-table st-iso-table" aria-label="ISO images">
                <thead role="rowgroup">
                  <tr role="row">
                    <SortHeader column="name" label="Name" sort={sort} onSort={onSort} />
                    <SortHeader column="repository" label="Repository" sort={sort} onSort={onSort} />
                    <SortHeader column="size" label="Size" sort={sort} descFirst onSort={onSort} />
                    <SortHeader column="status" label="Status" sort={sort} onSort={onSort} />
                    <th role="columnheader" scope="col" data-col="actions"><span className="st-hidden">Actions</span></th>
                  </tr>
                </thead>
                <tbody role="rowgroup">
                  {shown.map((row) => (
                    <ISOTableRow
                      key={row.media.id}
                      row={row}
                      unavailable={ctx.unavailable}
                      canManage={
                        knownClusters.has(row.media.cluster_id)
                          ? manageableClusters.has(row.media.cluster_id)
                          : allows(ctx.access, "media.manage", { cluster_id: row.media.cluster_id })
                      }
                      onDelete={onDelete}
                    />
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  );
}

const ISOTableRow = memo(function ISOTableRow({
  row,
  unavailable,
  canManage,
  onDelete,
}: {
  row: ISORow;
  unavailable: boolean;
  canManage: boolean;
  onDelete: (media: Media) => void;
}) {
  const { media } = row;
  const discardable = mediaDiscardable(media);
  const verb = discardable ? "Discard" : "Delete";
  const blocker = !canManage
    ? refusal("delete ISO images")
    : unavailable
      ? "Storage inventory is unavailable."
      : discardable || mediaRemovable(media)
        ? ""
        : "Wait for the transfer to finish before removing it.";
  return (
    <tr role="row">
      <td role="cell" data-col="name">
        <span className="st-iso-name">
          <IconIso size={18} aria-hidden="true" />
          <span>
            <b>{media.name}</b>{" "}
            {row.folder && <span className="st-muted">in {row.folder}</span>}
          </span>
        </span>
      </td>
      <td role="cell" data-col="repository">
        {row.repository} <span className="st-muted" title={`Reported by ${row.hostName}`}>{row.place}</span>
      </td>
      <td role="cell" data-col="size">{media.size_bytes > 0 ? formatBytes(media.size_bytes) : "Unknown"}</td>
      <td role="cell" data-col="status">
        <StatusText status={row.state} label={isoStateLabel(row.state)} />
        {row.state === "stale" && !unavailable && <span className="st-reason">{row.hostName} is not reporting</span>}
        {media.error && <span className="st-reason" title={media.error}>{media.error}</span>}
      </td>
      <td role="cell" data-col="actions">
        <div className="st-actions">
          <RowAction
            label={`${verb} ${media.name} from ${row.repository} (${row.place})`}
            tip={discardable ? "Discard failed import" : "Delete ISO"}
            blocker={blocker}
            color="red"
            onClick={() => onDelete(media)}
          >
            <IconDelete size={16} />
          </RowAction>
        </div>
      </td>
    </tr>
  );
});
