// SPDX-License-Identifier: AGPL-3.0-only
// The Backups page's workloads table and the details pane of the selected workload. Core pages,
// sorts and filters the rows (GET clusters/{id}/backup-workloads); this only draws them.
import { useEffect, useRef, type KeyboardEvent, type ReactNode } from "react";
import { ActionIcon, Tooltip } from "@mantine/core";
import { IconLocked, IconRestore, IconShow, IconUnlocked } from "../../../icons";
import {
  captureWords,
  daysAgo,
  pointEditable,
  pointCondition,
  pointProblem,
  restoreTestView,
  type BackupPolicy,
  type BackupRecoveryPoint,
  type BackupRun,
  type BackupWorkload,
  type BackupWorkloadPage,
  type BackupWorkloadRef,
  type BackupWorkloadSort,
} from "../../../backup-types";
import { relativeTime, runLabel } from "../../../labels";
import { refusal } from "../../../access";
import type { AppsCatalogue, AppStatus } from "../../../apps-model";
import { WorkloadIcon, whenLabel, workloadKey } from "./BackupActivity";
import { formatBytes, formatDate, retentionSummary, scheduleSummary } from "./RestoreModal";

export const WORKLOAD_PAGE = 20;

export type WorkloadSortState = { sort: BackupWorkloadSort; order: "asc" | "desc" };

export const statusDot = (tone: "ok" | "warn" | "bad" | "muted", text: ReactNode) => <span className={`bk-st bk-${tone}`}>{text}</span>;

export function runResult({ status, error, advisories }: Pick<BackupRun, "status" | "error" | "advisories">) {
  switch (status) {
    case "succeeded":
      if (error) return statusDot("warn", "Needs attention");
      return <>{statusDot("ok", "Succeeded")} {advisories?.length ? statusDot("warn", `${advisories.length} ${advisories.length === 1 ? "heads-up" : "heads-ups"}`) : null}</>;
    case "cancelled": return statusDot("muted", "Cancelled");
    case "failed": return statusDot("bad", "Failed");
    case "missed": return statusDot("bad", "Missed");
    case "pending": return statusDot("muted", error ? "Waiting" : "Running"); // its error is why it has not started
    case "needs_attention": return statusDot("warn", "Needs attention");
    case "skipped_overlap": return statusDot("muted", "Skipped");
  }
  return statusDot("muted", status);
}

// runNote is a run's error, or else why it saved a full image.
export const runNote = ({ error, full_reason }: Pick<BackupRun, "error" | "full_reason">) =>
  error || (full_reason ? `Full backup: ${full_reason}` : "");

function protection(w: BackupWorkload) {
  if (!w.policy) return statusDot("bad", "Not protected");
  return w.policy.paused ? statusDot("warn", "Paused") : statusDot("ok", "Protected");
}

type Column = { key: BackupWorkloadSort; label: string; right?: boolean; points?: boolean; cell: (w: BackupWorkload) => ReactNode; className?: (w: BackupWorkload) => string };

export function WorkloadsTable({ page, loading, sort, onSort, offset, onPage, selectedKey, onSelect, onHover, canSeePoints, clusterID, apps, catalogue }: {
  page: BackupWorkloadPage | null;
  loading: boolean;
  sort: WorkloadSortState;
  onSort: (sort: WorkloadSortState) => void;
  offset: number;
  onPage: (offset: number) => void;
  selectedKey: string;
  onSelect: (w: BackupWorkload) => void;
  onHover: (key: string | null) => void;
  canSeePoints: boolean;
  clusterID: string;
  apps?: AppStatus[];
  catalogue?: AppsCatalogue;
}) {
  const body = useRef<HTMLTableSectionElement>(null);
  // A row removed under the pointer never sends mouseleave, so drop the highlight when the rows change.
  useEffect(() => () => onHover(null), [page, onHover]);
  const allColumns: Column[] = [
    { key: "name", label: "Name", cell: (w) => <span className="bk-wl"><WorkloadIcon workload={w} apps={apps} catalogue={catalogue} clusterID={clusterID} /><b>{w.name}</b></span> },
    { key: "kind", label: "Type", cell: (w) => (w.kind === "app" ? "App" : "VM"), className: () => "bk-muted" },
    { key: "protection", label: "Protection", cell: protection },
    { key: "policy", label: "Policy", cell: (w) => w.policy?.name ?? "—" },
    { key: "last_backup", label: "Last backup", cell: (w) => (w.last_point_at ? relativeTime(w.last_point_at) : "Never") },
    { key: "result", label: "Result", cell: (w) => (w.last_run ? runResult(w.last_run) : "—") },
    { key: "next_backup", label: "Next backup", cell: (w) => (w.next_backup_at ? whenLabel(w.next_backup_at) : "—") },
    { key: "points", label: "Points", right: true, points: true, cell: (w) => String(w.points) },
    { key: "tested", label: "Restore tested", points: true,
      cell: (w) => <span title={w.points ? `${w.tested} of ${w.points} backups restore tested` : undefined}>{w.restore_tested_at ? daysAgo(w.restore_tested_at) : w.points ? "Never" : "—"}</span>,
      className: (w) => (w.restore_tested_at ? "bk-ok" : w.points ? "bk-warn" : "") },
    { key: "size", label: "Size", right: true, points: true, cell: (w) => (w.points ? formatBytes(w.size_bytes) : "—"), className: () => "bk-mono" },
  ];
  const columns = allColumns.filter((c) => canSeePoints || !c.points);

  const rows = page?.items ?? [];
  const total = page?.total ?? 0;
  // The rows are one tab stop, the selected row (else the first); Up and Down select the next row.
  const stop = Math.max(0, rows.findIndex((w) => workloadKey(w) === selectedKey));
  const keyDown = (w: BackupWorkload, i: number) => (e: KeyboardEvent<HTMLTableRowElement>) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      onSelect(w);
    } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const next = i + (e.key === "ArrowDown" ? 1 : -1);
      if (!rows[next]) return;
      onSelect(rows[next]);
      body.current?.rows[next]?.focus();
    }
  };
  const header = (c: Column) => {
    const active = sort.sort === c.key;
    return (
      <th key={c.key} className={c.right ? "r" : undefined} aria-sort={active ? (sort.order === "asc" ? "ascending" : "descending") : "none"}>
        <button type="button" onClick={() => onSort({ sort: c.key, order: active && sort.order === "asc" ? "desc" : "asc" })}>
          {c.label}
          {active && <span aria-hidden="true">{sort.order === "asc" ? "▲" : "▼"}</span>}
        </button>
      </th>
    );
  };
  return (
    <>
      <div className="bk-tablewrap">
        <table className="bk-t sel" aria-label="Workloads" aria-busy={loading}>
          <thead><tr>{columns.map(header)}</tr></thead>
          <tbody ref={body}>
            {!page && loading &&
              Array.from({ length: 6 }, (_, i) => (
                <tr key={i} aria-hidden="true">{columns.map((c) => <td key={c.key}><span className="bk-skel" /></td>)}</tr>
              ))}
            {page && rows.length === 0 && (
              <tr><td className="bk-empty" colSpan={columns.length}>{page.cluster.workloads === 0 ? "This cluster has no VMs or applications yet." : "No workloads match."}</td></tr>
            )}
            {rows.map((w, i) => {
              const key = workloadKey(w);
              return (
                <tr key={key} tabIndex={i === stop ? 0 : -1} aria-current={key === selectedKey || undefined} onClick={() => onSelect(w)} onKeyDown={keyDown(w, i)}
                  onMouseEnter={() => onHover(key)} onMouseLeave={() => onHover(null)}>
                  {columns.map((c) => <td key={c.key} className={[c.right ? "r" : "", c.className?.(w) ?? ""].join(" ").trim() || undefined}>{c.cell(w)}</td>)}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <div className="bk-pager">
        <span className="bk-muted">{total ? `${offset + 1}–${Math.min(total, offset + WORKLOAD_PAGE)} of ${total}` : "0"}</span>
        <button type="button" disabled={offset === 0} onClick={() => onPage(Math.max(0, offset - WORKLOAD_PAGE))}>Previous</button>
        <button type="button" disabled={offset + WORKLOAD_PAGE >= total} onClick={() => onPage(offset + WORKLOAD_PAGE)}>Next</button>
      </div>
    </>
  );
}

export type DetailTab = "points" | "runs" | "policy";

export type WorkloadDetail = {
  // key is the workload the lists belong to.
  key?: string;
  points: BackupRecoveryPoint[] | null;
  pointsTotal: number;
  pointsError?: string;
  runs: BackupRun[] | null;
  runsTotal: number;
  runsError?: string;
};

const consistencyWords: Record<string, string> = { quiesced: "Application-consistent", stopped: "Was off", crash: "Crash-consistent" };

export function WorkloadDetails({ workload, state, tab, onTab, detail, policy, canConfigure, canRestoreNew, canRecreateApp, canDelete, disabled, actionBusy,
  onShowAllPoints, onShowAllRuns, onRestore, onRecreate, onInspect, onToggleProtect, onInspectRun, onEditPolicy, clusterID, apps, catalogue }: {
  workload: BackupWorkloadRef;
  state?: string;
  tab: DetailTab;
  onTab: (tab: DetailTab) => void;
  detail: WorkloadDetail;
  policy: BackupPolicy | null;
  canConfigure: boolean;
  canRestoreNew: boolean;
  canRecreateApp: boolean;
  canDelete: boolean;
  disabled: boolean;
  actionBusy: string;
  onShowAllPoints: () => void;
  onShowAllRuns: () => void;
  onRestore: (point: BackupRecoveryPoint) => void;
  onRecreate: (point: BackupRecoveryPoint) => void;
  onInspect: (point: BackupRecoveryPoint) => void;
  onToggleProtect: (point: BackupRecoveryPoint) => void;
  onInspectRun: (run: BackupRun) => void;
  onEditPolicy: (policy: BackupPolicy) => void;
  clusterID: string;
  apps?: AppStatus[];
  catalogue?: AppsCatalogue;
}) {
  const isApp = workload.kind === "app";
  const tabs: [DetailTab, string][] = [
    ["points", `Restore points${(canConfigure || canRestoreNew) && detail.points ? ` (${detail.pointsTotal})` : ""}`],
    ["runs", `Runs${detail.runs ? ` (${detail.runsTotal})` : ""}`],
    ["policy", "Policy"],
  ];
  const tabKeys = (e: KeyboardEvent<HTMLButtonElement>) => {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
    const i = tabs.findIndex(([key]) => key === tab);
    const next = tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length][0];
    onTab(next);
    (e.currentTarget.parentElement?.querySelector(`[data-tab="${next}"]`) as HTMLElement | null)?.focus();
  };

  let body: ReactNode;
  if (tab === "points") {
    if (!canConfigure && !canRestoreNew) body = <p className="bk-muted">{refusal("browse backup recovery points")}</p>;
    else if (detail.pointsError) body = <p className="bk-bad">Restore points are unavailable: {detail.pointsError}</p>;
    else if (!detail.points) body = <p className="bk-muted">Loading restore points…</p>;
    else if (!detail.points.length) body = <p className="bk-muted">No restore points yet.</p>;
    else body = (
      <div className="bk-tablewrap"><table className="bk-t">
        <thead><tr><th>Captured</th><th>Type</th><th>Consistency</th>{canConfigure && <><th>Restore tested</th><th className="r">Size</th></>}<th className="r">Actions</th></tr></thead>
        <tbody>
          {detail.points.slice(0, 5).map((p) => {
            const test = restoreTestView(p);
            const problem = pointProblem(p);
            const restoreAllowed = isApp ? canRecreateApp : canRestoreNew;
            return (
              <tr key={`${p.repository_id}/${p.id}`}>
                <td className="bk-mono" title={relativeTime(p.captured_at)}>{formatDate(p.captured_at)}</td>
                <td title={problem || undefined}>{p.backup_type === "incremental" ? "Incremental" : "Full"}{problem && <span className="bk-warn"> · {pointCondition(p)}</span>}</td>
                <td>{isApp ? captureWords(p.consistency) : consistencyWords[p.consistency] ?? p.consistency}</td>
                {canConfigure && <><td title={test.detail}>{statusDot(test.status === "verified" ? "ok" : test.status === "failed" ? "bad" : test.status === "covered" ? "muted" : "warn", test.label)}</td>
                <td className="r bk-mono">{formatBytes(p.size_bytes)}</td></>}
                <td className="bk-actions">
                  <Tooltip label={!restoreAllowed ? refusal("restore backups") : problem || (isApp ? "Recreate the application from this backup" : "Restore this backup")}>
                    <span>
                      <ActionIcon size="sm" variant="subtle" color="nexBlue" aria-label={`Restore ${workload.name} from ${formatDate(p.captured_at)}`}
                        disabled={!restoreAllowed || Boolean(problem) || disabled} onClick={() => (isApp ? onRecreate(p) : onRestore(p))}>
                        <IconRestore size={14} aria-hidden="true" />
                      </ActionIcon>
                    </span>
                  </Tooltip>
                  {pointEditable(p) && (
                    <Tooltip label={p.protected ? (canDelete ? "Remove deletion protection" : refusal("unprotect backups")) : canConfigure ? "Protect from deletion" : refusal("protect backups")}>
                      <ActionIcon size="sm" variant="subtle" color={p.protected ? "teal" : "gray"} aria-label={p.protected ? "Unprotect point" : "Protect point"}
                        disabled={disabled || Boolean(actionBusy) || (p.protected ? !canDelete : !canConfigure)} onClick={() => onToggleProtect(p)}>
                        {p.protected ? <IconLocked size={14} aria-hidden="true" /> : <IconUnlocked size={14} aria-hidden="true" />}
                      </ActionIcon>
                    </Tooltip>
                  )}
                  <Tooltip label="Inspect manifest, disks and history">
                    <ActionIcon size="sm" variant="subtle" color="nexBlue" aria-label={`Inspect ${p.id}`} onClick={() => onInspect(p)}>
                      <IconShow size={14} aria-hidden="true" />
                    </ActionIcon>
                  </Tooltip>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table></div>
    );
  } else if (tab === "runs") {
    if (detail.runsError) body = <p className="bk-bad">Runs are unavailable: {detail.runsError}</p>;
    else if (!detail.runs) body = <p className="bk-muted">Loading runs…</p>;
    else if (!detail.runs.length) body = <p className="bk-muted">No runs yet.</p>;
    else body = (
      <div className="bk-tablewrap"><table className="bk-t">
        <thead><tr><th>Updated</th><th>Kind</th><th>Result</th><th>Note</th><th className="r">Inspect</th></tr></thead>
        <tbody>
          {detail.runs.slice(0, 5).map((r) => (
            <tr key={r.operation_id}>
              <td className="bk-mono" title={relativeTime(r.updated_at)}>{formatDate(r.updated_at)}</td>
              <td>{r.manual ? "Manual run" : runLabel(r)}</td>
              <td>{runResult(r)}</td>
              <td className="bk-muted" title={runNote(r)}>{runNote(r)}</td>
              <td className="bk-actions">
                <ActionIcon size="sm" variant="subtle" color="nexBlue" aria-label={`Inspect run ${r.operation_id}`} onClick={() => onInspectRun(r)}>
                  <IconShow size={14} aria-hidden="true" />
                </ActionIcon>
              </td>
            </tr>
          ))}
        </tbody>
      </table></div>
    );
  } else {
    body = policy ? (
      <>
        <dl className="bk-props">
          <dt>Name</dt><dd>{policy.name}</dd>
          <dt>State</dt><dd>{policy.paused ? "Paused" : policy.enabled ? "Enabled" : "Disabled"}</dd>
          <dt>Schedule</dt><dd>{scheduleSummary(policy.rule)} ({policy.time_zone.replace(/_/g, " ")})</dd>
          <dt>Next run</dt><dd>{!policy.paused && policy.enabled && policy.next_dispatch_at && !policy.next_dispatch_at.startsWith("0001-") ? whenLabel(policy.next_dispatch_at) : "—"}</dd>
          {isApp && <><dt>Capture</dt><dd>{captureWords(policy.apps?.find(a => a.app_id === workload.id)?.capture_mode, policy.capture_mode)}</dd></>}
          <dt>Retention</dt><dd>{retentionSummary(policy.retention) || "—"}</dd>
          <dt>Protects</dt><dd>{(policy.vm_ids?.length ?? 0) + (policy.apps?.length ?? 0)} workload{(policy.vm_ids?.length ?? 0) + (policy.apps?.length ?? 0) === 1 ? "" : "s"}</dd>
        </dl>
        <div className="bk-pager">
          <Tooltip label={canConfigure ? "Edit this policy" : refusal("edit backup policies")}>
            <button type="button" disabled={!canConfigure || disabled} onClick={() => onEditPolicy(policy)}>Edit</button>
          </Tooltip>
        </div>
      </>
    ) : <p className="bk-muted">No backup policy protects this {isApp ? "application" : "VM"}.</p>;
  }
  const more = tab === "points" ? (canConfigure || canRestoreNew) && detail.pointsTotal > 5 : tab === "runs" && detail.runsTotal > 5;
  return (
    <section className="bk-detail" aria-label={`${workload.name} backups`}>
      <div className="bk-dh">
        <span className="bk-wl"><WorkloadIcon workload={workload} apps={apps} catalogue={catalogue} clusterID={clusterID} /><b>{workload.name}</b></span>
        <span className="bk-muted">{isApp ? "Application" : "VM"}{state ? ` · ${state}` : ""}</span>
      </div>
      <div className="bk-tabs" role="tablist" aria-label="Workload backups">
        {tabs.map(([key, label]) => (
          <button key={key} type="button" role="tab" data-tab={key} aria-selected={tab === key} tabIndex={tab === key ? 0 : -1} onKeyDown={tabKeys} onClick={() => onTab(key)}>{label}</button>
        ))}
      </div>
      <div className="bk-db" role="tabpanel">
        {body}
        {(more || (tab !== "policy" && (tab === "runs" ? detail.runs?.length : (canConfigure || canRestoreNew) && detail.points?.length))) ? (
          <div className="bk-pager">
            {more && <span className="bk-muted">Newest 5 shown</span>}
            <button type="button" className="bk-link" onClick={tab === "points" ? onShowAllPoints : onShowAllRuns}>Show all</button>
          </div>
        ) : null}
      </div>
    </section>
  );
}
