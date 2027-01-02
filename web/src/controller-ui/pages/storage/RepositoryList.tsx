// SPDX-License-Identifier: AGPL-3.0-only
// The repository list: one row per repository, expanding in place.
import { Fragment, memo, useId, useMemo, type MouseEvent, type ReactNode } from "react";
import { ActionIcon, Menu, SegmentedControl } from "@mantine/core";
import { useMediaQuery } from "@mantine/hooks";
import {
  IconChevronRight,
  IconDetach,
  IconDisk,
  IconEdit,
  IconFolder,
  IconImportVms,
  IconIso,
  IconMoreVertical,
  IconRefresh,
  IconSharedStorage,
  IconShow,
  IconStorage,
  IconZfsPool,
} from "../../../icons";
import { EmptyOrStaleState } from "../..";
import { relativeTime } from "../../../labels";
import type { Storage, VM } from "../../../managed";
import type { ShellContext } from "../../../shell-types";
import { formatBytes, formatDate } from "../../format";
import { buildRouteHash } from "../../routes";
import { recoveryRecordText } from "./StorageDrawer";
import { storageBrowsable, storageKindMeta, type HostAccessTone } from "./StorageModals";
import { ClearFilters, CopyValue, FilterChip, RowAction, SortHeader, SortSelect, StatusText } from "./StorageListParts";
import {
  buildRepositoryBlockers,
  capacitySummary,
  countOptions,
  filterRepositories,
  filtersActive,
  flagLabel,
  groupRepositories,
  isoSummaryByStore,
  sortRepositories,
  type GroupBy,
  type RepositoryBlockers,
  type RepositoryFilters,
  type RepositoryRow,
  type RepositorySortKey,
  type StorageView,
} from "./storage-view";

const COLUMNS = 8;
const SORT_OPTIONS: { value: RepositorySortKey; label: string; desc?: boolean }[] = [
  { value: "status", label: "problems first" },
  { value: "name", label: "name" },
  { value: "type", label: "type" },
  { value: "free", label: "least free" },
  { value: "vms", label: "most VMs", desc: true },
];
const ACCESS_STATUS: Record<HostAccessTone, string> = {
  ok: "healthy",
  warn: "warning",
  bad: "error",
  unknown: "stale",
  neutral: "neutral",
};
const EMPTY_VMS: readonly VM[] = [];
const NO_BLOCKERS: RepositoryBlockers = {
  inspect: "",
  browse: "",
  recheck: "",
  edit: "",
  detach: "",
  importVMs: "",
};

export type RepositoryActions = {
  inspect: (store: Storage) => void;
  browse: (store: Storage) => void;
  recheck: (store: Storage) => void;
  edit: (store: Storage) => void;
  detach: (store: Storage) => void;
  importVMs: (store: Storage) => void;
  recoverVMs: (store: Storage) => void;
  showISOs: (store: Storage) => void;
};

const plural = (count: number, one: string, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;

function accessText(row: RepositoryRow): string {
  if (!row.access.length) return "Unknown";
  if (row.scope === "One host") {
    const [only] = row.access;
    return only.tone === "ok" || only.tone === "warn" ? `${only.host.hostname} only` : only.label;
  }
  const reached = row.access.filter((item) => item.tone === "ok" || item.tone === "warn").length;
  if (!reached && row.access.some((item) => item.tone === "unknown")) return "Unknown";
  return `${reached} of ${plural(row.access.length, "host")}`;
}

function Capacity({ row }: { row: RepositoryRow }) {
  const { capacity } = row;
  if (!capacity) return <span className="st-muted">Not reported</span>;
  const level = !row.fresh ? "old" : capacity.percent >= 90 ? "high" : capacity.percent >= 75 ? "raised" : "normal";
  return (
    <div className="st-capacity">
      <span>
        <b>{formatBytes(capacity.free)} free</b>{" "}
        <span className="st-muted">
          of {formatBytes(capacity.total)}
          {row.scope === "Per host" && ` on ${row.hostName}`}
        </span>
      </span>
      <span className="st-muted">{row.fresh ? `${capacity.percent}% used` : "last reported"}</span>
      <span className="st-bar" data-level={level} aria-hidden="true">
        <i style={{ width: `${capacity.percent}%` }} />
      </span>
    </div>
  );
}

function RepositoryDetails({
  row,
  isoSummary,
  unreportedVMs,
  unavailable,
  importBlocker,
  actions,
}: {
  row: RepositoryRow;
  isoSummary?: { count: number; bytes: number };
  unreportedVMs: readonly VM[];
  unavailable: boolean;
  importBlocker: string;
  actions: RepositoryActions;
}) {
  const { store, capacity } = row;
  const named = `${store.name} (${row.place})`;
  const iscsi = store.source?.iscsi;
  const disks = row.vms.map((vm) => ({
    vm,
    disks: (vm.spec?.disks ?? []).filter((disk) => disk.storage_id === store.id),
  }));
  const provisioned = disks.reduce(
    (sum, item) => sum + item.disks.reduce((total, disk) => total + (disk.size_gib || 0), 0),
    0,
  );
  const pending = store.recovery_manifest?.pending ?? [];
  const checked = store.access?.observed_at;
  const checkedAt = formatDate(checked, "");
  const facts: { label: string; value: string; copy?: boolean }[] = [
    { label: "Source", value: row.source, copy: true },
    ...(iscsi
      ? [
          { label: iscsi.additional_portals?.length ? "Portals" : "Portal", value: [iscsi.portal, ...(iscsi.additional_portals ?? [])].join(", "), copy: true },
          { label: "WWID", value: iscsi.wwid, copy: true },
        ]
      : []),
    ...(store.path && store.path !== row.source ? [{ label: "Path on host", value: store.path, copy: true }] : []),
    {
      label: row.fresh ? "Used" : "Last reported",
      value: capacity ? `${formatBytes(capacity.used)} of ${formatBytes(capacity.total)}` : "Not reported",
    },
    {
      label: "Last check",
      value: checked && checkedAt ? `${relativeTime(checked)}, ${checkedAt}` : "Not checked",
    },
    ...(store.recovery_manifest ? [{ label: "Recovery record", value: recoveryRecordText(store) }] : []),
  ];

  return (
    <div className="st-details">
      {row.reason && <p className="st-problem">{row.reason}</p>}
      {!row.fresh && store.access?.error && <p className="st-problem">Last reported: {store.access.error}</p>}
      {store.recovery_manifest?.error && store.recovery_manifest.error !== row.reason && (
        <p className="st-problem">Recovery record: {store.recovery_manifest.error}</p>
      )}
      {pending.length > 0 && (
        <section className="st-pending">
          <h3>{plural(pending.length, "VM")} awaiting import</h3>
          <p>
            {pending.map((vm) => vm.name).join(", ")}. Recorded on this storage but not in this cluster yet. Imported
            VMs stay stopped.
          </p>
          {importBlocker && <p className="st-problem">{importBlocker}</p>}
          <button type="button" className="st-link" onClick={() => actions.recoverVMs(store)}>
            Recover these VMs instead
          </button>
        </section>
      )}

      <section>
        <h3>
          {row.vms.length ? `${plural(row.vms.length, "VM")}, ${formatBytes(provisioned * 1024 ** 3)} provisioned` : "VMs"}
        </h3>
        {row.vms.length ? (
          <ul className="st-vms">
            {disks.map(({ vm, disks: own }) => {
              const current = !unavailable && vm.freshness === "fresh";
              return (
                <li key={vm.id}>
                  <a
                    className="st-link"
                    href={buildRouteHash("workloads", { cluster: vm.cluster_id }, { kind: "vm", id: vm.id, clusterID: vm.cluster_id })}
                  >
                    {vm.name}
                  </a>
                  <StatusText status={current ? vm.state : "stale"} />
                  <span className="st-disks">
                    {own.map((disk, index) => (
                      <span key={`${disk.name}:${index}`}>
                        <span className="st-muted">{disk.name}</span> {formatBytes(disk.size_gib * 1024 ** 3)}
                      </span>
                    ))}
                  </span>
                </li>
              );
            })}
          </ul>
        ) : (
          unreportedVMs.length === 0 && <p className="st-muted">No VM has a disk here.</p>
        )}
        {unreportedVMs.length > 0 && (
          <p className="st-muted">
            Disks not reported, so not counted: {unreportedVMs.map((vm) => vm.name).join(", ")}.
          </p>
        )}
      </section>

      <section>
        <h3>Host access</h3>
        <ul className="st-hosts">
          {row.access.map((item) => (
            <li key={item.host.id}>
              <b>{item.host.hostname}</b>
              <StatusText status={ACCESS_STATUS[item.tone]} label={item.label} />
              {item.detail && <span className="st-muted">{item.detail}</span>}
              {item.paths && <span className={item.paths.tone === "warn" || item.paths.tone === "bad" ? "st-problem" : "st-muted"}>{item.paths.text}</span>}
            </li>
          ))}
        </ul>
        {row.scope === "One host" && <p className="st-muted">Other hosts cannot use this storage.</p>}
      </section>

      <section>
        <h3>Details</h3>
        <dl className="st-facts">
          {facts.map((fact) => (
            <Fragment key={fact.label}>
              <dt>{fact.label}</dt>
              <dd>
                <span className={fact.copy ? "st-code" : undefined}>{fact.value}</span>
                {fact.copy && <CopyValue value={fact.value} label={`Copy ${fact.label} of ${named}`} />}
              </dd>
            </Fragment>
          ))}
          {isoSummary && isoSummary.count > 0 && (
            <>
              <dt>ISOs</dt>
              <dd>
                <button type="button" className="st-link" onClick={() => actions.showISOs(store)}>
                  {plural(isoSummary.count, "ISO")}, {formatBytes(isoSummary.bytes)}
                </button>
              </dd>
            </>
          )}
        </dl>
      </section>
    </div>
  );
}

const RepositoryTableRow = memo(function RepositoryTableRow({
  row,
  blockers,
  isoSummary,
  unreportedVMs,
  unavailable,
  showCluster,
  narrow,
  expanded,
  onToggle,
  actions,
}: {
  row: RepositoryRow;
  blockers: RepositoryBlockers;
  isoSummary?: { count: number; bytes: number };
  unreportedVMs: readonly VM[];
  unavailable: boolean;
  showCluster: boolean;
  narrow?: boolean;
  expanded: boolean;
  onToggle: (key: string) => void;
  actions: RepositoryActions;
}) {
  const detailsID = useId();
  const { store } = row;
  const named = `${store.name} (${row.place})`;
  const files = storageBrowsable(store);
  const browseLabel = files ? "Browse files" : "Browse volumes";
  const BrowseIcon = files ? IconFolder : IconDisk;
  const TypeIcon = row.scope === "Shared" ? IconSharedStorage : row.kind === "zfs" ? IconZfsPool : IconStorage;
  const [mainFlag, ...extraFlags] = row.flags;

  function toggleFromRow(event: MouseEvent<HTMLTableRowElement>) {
    const target = event.target as Element;
    // Clicks inside the overflow menu reach this row through React although the menu is elsewhere on the page.
    if (!event.currentTarget.contains(target) || target.closest("button, a")) return;
    if (window.getSelection()?.toString()) return;
    onToggle(row.key);
  }

  return (
    <>
      <tr role="row" className="st-row" data-expanded={expanded || undefined} onClick={toggleFromRow}>
        <td role="cell" data-col="name">
          <button
            type="button"
            className="st-name"
            aria-expanded={expanded}
            aria-controls={expanded ? detailsID : undefined}
            onClick={() => onToggle(row.key)}
          >
            <IconChevronRight size={10} className="st-chevron" />
            <TypeIcon size={20} aria-hidden="true" />
            <span>
              <b>{store.name}</b>{" "}
              <span className="st-muted">{showCluster ? `${row.place} · ${row.clusterName}` : row.place}</span>
            </span>
          </button>
        </td>
        <td role="cell" data-col="type">{row.type}</td>
        <td role="cell" data-col="source">
          <span className="st-source">
            <span title={row.source}>{row.shortSource}</span>
            <CopyValue value={row.source} label={`Copy full source of ${named}`} />
          </span>
        </td>
        <td role="cell" data-col="free">
          <Capacity row={row} />
        </td>
        <td role="cell" data-col="vms" data-none={row.vms.length === 0 || undefined}>
          {row.vms.length}
          <span className="st-unit"> {row.vms.length === 1 ? "VM" : "VMs"}</span>
        </td>
        <td role="cell" data-col="access">{accessText(row)}</td>
        <td role="cell" data-col="status">
          <StatusText status={mainFlag === row.state ? mainFlag : "needs_attention"} label={flagLabel(mainFlag)} />
          {extraFlags.map((flag) => (
            <span key={flag} className="st-flag">
              {flag === "import" ? `${plural(row.pendingVMs, "VM")} awaiting import` : flagLabel(flag)}
            </span>
          ))}
          {row.reason && (
            <span className="st-reason" title={row.reason}>{row.reason}</span>
          )}
        </td>
        <td role="cell" data-col="actions">
          <div className="st-actions">
            {row.pendingVMs > 0 && (
              <RowAction
                label={`Import VMs from ${named}`}
                tip={`Import ${plural(row.pendingVMs, "awaiting VM")}`}
                blocker={blockers.importVMs}
                color="nexBlue"
                onClick={() => actions.importVMs(store)}
              >
                <IconImportVms size={16} />
              </RowAction>
            )}
            <span className="st-quick">
              <RowAction label={`Inspect ${named}`} tip="Inspect" blocker={blockers.inspect} onClick={() => actions.inspect(store)}>
                <IconShow size={16} />
              </RowAction>
              <RowAction label={`${browseLabel} on ${named}`} tip={browseLabel} blocker={blockers.browse} onClick={() => actions.browse(store)}>
                <BrowseIcon size={16} />
              </RowAction>
              <RowAction label={`Recheck access for ${named}`} tip="Recheck access" blocker={blockers.recheck} onClick={() => actions.recheck(store)}>
                <IconRefresh size={16} />
              </RowAction>
            </span>
            <Menu shadow="md" position="bottom-end" width={230}>
              <Menu.Target>
                <ActionIcon size={28} variant="subtle" color="gray" aria-label={`More actions for ${named}`}>
                  <IconMoreVertical size={14} />
                </ActionIcon>
              </Menu.Target>
              <Menu.Dropdown className="st-menu">
                {narrow && (
                  <>
                    <MenuAction label="Inspect" icon={<IconShow size={14} />} blocker={blockers.inspect} onClick={() => actions.inspect(store)} />
                    <MenuAction label={browseLabel} icon={<BrowseIcon size={14} />} blocker={blockers.browse} onClick={() => actions.browse(store)} />
                    <MenuAction label="Recheck access" icon={<IconRefresh size={14} />} blocker={blockers.recheck} onClick={() => actions.recheck(store)} />
                  </>
                )}
                <MenuAction label="Edit" icon={<IconEdit size={14} />} blocker={blockers.edit} onClick={() => actions.edit(store)} />
                {Boolean(store.id && store.capabilities?.iso) && (
                  <MenuAction label="Show ISOs" icon={<IconIso size={14} />} onClick={() => actions.showISOs(store)} />
                )}
                <Menu.Divider />
                <MenuAction danger label="Detach" icon={<IconDetach size={14} />} blocker={blockers.detach} onClick={() => actions.detach(store)} />
              </Menu.Dropdown>
            </Menu>
          </div>
        </td>
      </tr>
      {expanded && (
        <tr role="row" id={detailsID}>
          <td role="cell" colSpan={COLUMNS} className="st-details-cell">
            <RepositoryDetails
              row={row}
              isoSummary={isoSummary}
              unreportedVMs={unreportedVMs}
              unavailable={unavailable}
              importBlocker={blockers.importVMs}
              actions={actions}
            />
          </td>
        </tr>
      )}
    </>
  );
});

function MenuAction({
  label,
  icon,
  blocker = "",
  danger = false,
  onClick,
}: {
  label: string;
  icon: ReactNode;
  blocker?: string;
  danger?: boolean;
  onClick: () => void;
}) {
  return (
    <Menu.Item
      color={danger && !blocker ? "red" : undefined}
      leftSection={icon}
      disabled={Boolean(blocker)}
      onClick={onClick}
    >
      {label}
      {blocker && <small>{blocker}</small>}
    </Menu.Item>
  );
}

export function RepositoryList({
  rows,
  ctx,
  query,
  filters,
  onFilters,
  onClear,
  view,
  onView,
  expanded,
  onToggle,
  actions,
  onRegister,
}: {
  rows: RepositoryRow[];
  ctx: ShellContext;
  query: string;
  filters: RepositoryFilters;
  onFilters: (filters: RepositoryFilters) => void;
  onClear: () => void;
  view: StorageView;
  onView: (view: StorageView) => void;
  expanded: ReadonlySet<string>;
  onToggle: (key: string) => void;
  actions: RepositoryActions;
  onRegister?: () => void;
}) {
  const showCluster = ctx.data.clusters.length > 1;
  // Matches the width where StoragePage.css hides the quick actions.
  const narrow = useMediaQuery("(max-width: 624px)");
  const shown = useMemo(
    () => sortRepositories(filterRepositories(rows, query, filters), view.sort),
    [rows, query, filters, view.sort],
  );
  const groups = useMemo(() => groupRepositories(shown, view.group, showCluster), [shown, view.group, showCluster]);
  const options = useMemo(
    () => ({
      type: countOptions(rows.map((row) => ({ value: row.kind, label: row.type }))),
      status: countOptions(rows.flatMap((row) => row.flags.map((flag) => ({ value: flag, label: flagLabel(flag) })))),
      host: countOptions(
        rows.flatMap((row) => row.access.map(({ host }) => ({ value: host.id, label: host.hostname }))),
      ),
    }),
    [rows],
  );
  const hostNames = useMemo(
    () => new Map(ctx.data.hosts.map((host) => [host.id, host.hostname])),
    [ctx.data.hosts],
  );
  const blockersByRow = useMemo(
    () =>
      buildRepositoryBlockers(rows, {
        data: { clusters: ctx.data.clusters, hosts: ctx.data.hosts },
        access: ctx.access,
        unavailable: ctx.unavailable,
        busy: ctx.busy,
      }),
    [rows, ctx.data.clusters, ctx.data.hosts, ctx.access, ctx.unavailable, ctx.busy],
  );
  const isoSummary = useMemo(() => isoSummaryByStore(ctx.data.media), [ctx.data.media]);
  const unreportedVMs = useMemo(() => {
    const byCluster = new Map<string, VM[]>();
    const byHost = new Map<string, VM[]>();
    for (const vm of ctx.data.vms) {
      if (vm.spec) continue;
      const clusterList = byCluster.get(vm.cluster_id);
      if (clusterList) clusterList.push(vm);
      else byCluster.set(vm.cluster_id, [vm]);
      const hostKey = `${vm.cluster_id}:${vm.host_id}`;
      const hostList = byHost.get(hostKey);
      if (hostList) hostList.push(vm);
      else byHost.set(hostKey, [vm]);
    }
    return { byCluster, byHost };
  }, [ctx.data.vms]);

  if (rows.length === 0) {
    return (
      <EmptyOrStaleState
        variant="empty"
        title="No storage repositories registered"
        description="Register a local directory, NFS export, SMB share or iSCSI LUN, or create a ZFS pool from host disks."
        actionLabel={onRegister && "Register storage"}
        onAction={onRegister}
      />
    );
  }

  const filtered = Boolean(query) || filtersActive(filters);
  const onSort = (sort: StorageView["sort"]) => onView({ ...view, sort });

  return (
    <>
      <div className="st-toolbar">
        <FilterChip
          label="Type"
          options={options.type}
          value={filters.type}
          missingLabel={(kind) => storageKindMeta(kind).label}
          onChange={(type) => onFilters({ ...filters, type })}
        />
        <FilterChip
          label="Status"
          options={options.status}
          value={filters.status}
          missingLabel={flagLabel}
          onChange={(status) => onFilters({ ...filters, status })}
        />
        <FilterChip
          label="Host"
          options={options.host}
          value={filters.host}
          missingLabel={(id) => hostNames.get(id) || id}
          onChange={(host) => onFilters({ ...filters, host })}
        />
        {filtered && (
          <>
            <span className="st-muted" role="status">{shown.length} of {plural(rows.length, "repository", "repositories")}</span>
            <ClearFilters onClick={onClear} />
          </>
        )}
        <span className="st-spacer" />
        <SortSelect options={SORT_OPTIONS} sort={view.sort} onSort={onSort} />
        <span className="st-group-by">
          <span className="st-muted">Group by</span>
          <SegmentedControl
            size="xs"
            aria-label="Group by"
            value={view.group}
            onChange={(group) => onView({ ...view, group: group as GroupBy })}
            data={[
              { value: "scope", label: "Scope" },
              { value: "type", label: "Type" },
              { value: "none", label: "None" },
            ]}
          />
        </span>
      </div>

      {shown.length === 0 ? (
        <EmptyOrStaleState
          variant="empty"
          compact
          title={query ? `No repositories match "${query}"` : "No repositories match these filters"}
          description="Search covers names, types, sources, hosts and the VMs on each repository."
          actionLabel="Clear filters"
          onAction={onClear}
        />
      ) : (
        <div className="st-list">
          <table role="table" className="st-table st-repositories" aria-label="Storage repositories">
            <thead role="rowgroup">
              <tr role="row">
                <SortHeader column="name" label="Name" sort={view.sort} onSort={onSort} />
                <SortHeader column="type" label="Type" sort={view.sort} onSort={onSort} />
                <th role="columnheader" scope="col" data-col="source">Source</th>
                <SortHeader column="free" label="Free space" sort={view.sort} onSort={onSort} />
                <SortHeader column="vms" label="VMs" sort={view.sort} descFirst onSort={onSort} />
                <th role="columnheader" scope="col" data-col="access">Host access</th>
                <SortHeader column="status" label="Status" sort={view.sort} onSort={onSort} />
                <th role="columnheader" scope="col" data-col="actions"><span className="st-hidden">Actions</span></th>
              </tr>
            </thead>
            {groups.map((group) => {
              const capacity = capacitySummary(group.rows);
              return (
                <tbody key={group.key} role="rowgroup">
                  {group.label && (
                    <tr role="row" className="st-group">
                      <th role="rowheader" scope="rowgroup" colSpan={COLUMNS}>
                        {group.label}
                        <span className="st-muted">
                          {plural(group.rows.length, "repository", "repositories")}
                          {capacity.total > 0 && `, ${formatBytes(capacity.free)} free`}
                        </span>
                      </th>
                    </tr>
                  )}
                  {group.rows.map((row) => {
                    const unreported =
                      row.scope === "One host"
                        ? unreportedVMs.byHost.get(`${row.store.cluster_id}:${row.store.host_id}`) ?? EMPTY_VMS
                        : unreportedVMs.byCluster.get(row.store.cluster_id) ?? EMPTY_VMS;
                    return (
                      <RepositoryTableRow
                        key={row.key}
                        row={row}
                        blockers={blockersByRow.get(row.key) ?? NO_BLOCKERS}
                        isoSummary={row.store.id ? isoSummary.get(row.store.id) : undefined}
                        unreportedVMs={unreported}
                        unavailable={ctx.unavailable}
                        showCluster={showCluster}
                        narrow={narrow}
                        expanded={expanded.has(row.key)}
                        onToggle={onToggle}
                        actions={actions}
                      />
                    );
                  })}
                </tbody>
              );
            })}
          </table>
        </div>
      )}
    </>
  );
}
