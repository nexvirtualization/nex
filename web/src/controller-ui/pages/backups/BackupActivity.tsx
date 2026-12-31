// SPDX-License-Identifier: AGPL-3.0-only
// Backup activity: every workload of the cluster on one time axis, each backup drawn as the
// workload's OS icon (VM, circle) or app icon (application, rounded square). Core buckets the
// events into equal slots and names at most three per slot; the rest show as a +N pill.
import { useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { Customized, ReferenceArea, ReferenceLine, ScatterChart, XAxis, YAxis } from "recharts";
import type { BackupActivity as Activity, BackupActivityItem, BackupActivitySlot, BackupPolicy, BackupWorkloadFilter, BackupWorkloadRef } from "../../../backup-types";
import type { API } from "../../../types";
import { appLogo, type AppsCatalogue, type AppStatus } from "../../../apps-model";
import { guestLogoSrc } from "../../../guest-os";
import { AppIconPlate } from "../apps/AppInstallModal";
import { errorMessage, formatBytes } from "./RestoreModal";

const HOUR = 3_600_000;
const PLOT = 160;
const AXIS = 24;
const SLOT_PX = 30;
const LANE = 28;
const MAX_SLOTS = 200;

export type ActivityRange = 24 | 168;
export type ActivityFilters = { q: string; filter: BackupWorkloadFilter; kind: "all" | "vm" | "app" };

const timeFmt = new Intl.DateTimeFormat(undefined, { hour: "numeric", minute: "2-digit" });
const dayTimeFmt = new Intl.DateTimeFormat(undefined, { day: "numeric", month: "short", hour: "numeric", minute: "2-digit" });

// Layer keeps one component identity across renders, so hovering a marker does not remount the
// markers under the pointer (which would swallow the click) or drop keyboard focus.
// Customized passes the chart's own props (children included), so the layer comes in its own prop.
function Layer({ layer }: { layer: ReactNode }) {
  return <g>{layer}</g>;
}

// AxisTick draws one time label, or the "now" label; labels too close to now or the edges are dropped.
function AxisTick({ x, y, payload, now, nowX, width, label }: {
  x?: number; y?: number; payload?: { value: number }; now: number; nowX: number; width: number; label: (t: number) => string;
}) {
  const value = payload?.value ?? 0;
  if (value === now) {
    return (
      <g transform={`translate(${x},${(y ?? 0) + 2})`}>
        <rect className="bk-now-pad" x={-18} y={0} width={36} height={16} />
        <text className="bk-now-label" textAnchor="middle" dy="1.05em">now</text>
      </g>
    );
  }
  if (x === undefined || Math.abs(x - nowX) <= 44 || x <= 24 || x >= width - 32) return <g />;
  return <text className="bk-tick" x={x} y={(y ?? 0) + 2} textAnchor="middle" dy="1.05em">{label(value)}</text>;
}

// whenLabel: "Today 5:00 PM", "Tomorrow 1:00 AM", else a short date.
export function whenLabel(iso: string, now = Date.now()) {
  const d = new Date(iso);
  const today = new Date(now);
  const tomorrow = new Date(now);
  tomorrow.setDate(today.getDate() + 1);
  if (d.toDateString() === today.toDateString()) return `Today ${timeFmt.format(d)}`;
  if (d.toDateString() === tomorrow.toDateString()) return `Tomorrow ${timeFmt.format(d)}`;
  return dayTimeFmt.format(d);
}

export const workloadKey = (w: Pick<BackupWorkloadRef, "kind" | "id">) => `${w.kind}:${w.id}`;

// WorkloadIcon is a VM's OS logo or an application's logo plate, for tables and the details pane.
export function WorkloadIcon({ workload, apps, catalogue, clusterID, size = 16 }: {
  workload: BackupWorkloadRef; apps?: AppStatus[]; catalogue?: AppsCatalogue; clusterID: string; size?: number;
}) {
  if (workload.kind === "app") {
    const app = apps?.find((a) => a.application.id === workload.id)?.application;
    return <AppIconPlate src={app ? appLogo(app, catalogue, clusterID) : undefined} name={workload.name} id={workload.id} size={size} borderless />;
  }
  return <img src={guestLogoSrc(workload.os_id || "") || "/guest-os/linux.svg"} alt="" width={size} height={size} />;
}

// The axis runs from the start of the range to shortly after the latest next scheduled run.
function activityWindow(range: ActivityRange, policies: BackupPolicy[] | null, now: number) {
  const nexts = (policies ?? [])
    .filter((p) => p.enabled && !p.paused && p.next_dispatch_at && !p.next_dispatch_at.startsWith("0001-"))
    .map((p) => Date.parse(p.next_dispatch_at!) - now);
  const ahead = Math.min(Math.max(2 * HOUR, ...nexts) + HOUR, (range === 24 ? 12 : 30) * HOUR);
  return { from: now - range * HOUR, to: now + ahead };
}

function axisTicks(range: ActivityRange, from: number, to: number) {
  const ticks: number[] = [];
  const start = new Date(from);
  if (range === 24) start.setHours(Math.ceil((start.getHours() + start.getMinutes() / 60 + 1e-9) / 3) * 3, 0, 0, 0);
  else start.setHours(24, 0, 0, 0);
  for (const t = start; +t < to; range === 24 ? t.setHours(t.getHours() + 3) : t.setDate(t.getDate() + 1)) ticks.push(+t);
  return ticks;
}

type Marker = { slot: BackupActivitySlot; level: number; item?: BackupActivityItem; more?: number };

type Tip = { x: number; y: number; body: ReactNode };

// A backup's ring: its own restore test, else its workload's (Core leaves both out without backup.configure).
export const testClass = (item: BackupActivityItem) =>
  item.restore_failed ? " restore-failed" : item.tested ? " tested" : item.workload_tested ? " covered" : "";
export const testWords = (item: BackupActivityItem) =>
  item.restore_failed ? "The last restore of this backup failed"
    : item.tested ? "Restore tested"
      : item.workload_tested ? `Not tested itself · this ${item.workload.kind === "app" ? "application" : "VM"} passed a restore test`
        : "Not tested yet · a finished backup does not prove a restore will work";

export function BackupActivity({ api, clusterID, filters, policies, range, onRange, refreshKey, hoverKey, onHover, onSelect, onSlot, apps, catalogue, canSeeTests }: {
  api: API;
  clusterID: string;
  filters: ActivityFilters;
  policies: BackupPolicy[] | null;
  range: ActivityRange;
  onRange: (range: ActivityRange) => void;
  refreshKey: string;
  hoverKey: string | null;
  onHover: (key: string | null) => void;
  onSelect: (workload: BackupWorkloadRef, item: BackupActivityItem) => void;
  onSlot: (from: string, to: string, label: string) => void;
  apps?: AppStatus[];
  catalogue?: AppsCatalogue;
  // Restore tests and sizes are only answered to accounts that may configure backups.
  canSeeTests: boolean;
}) {
  const apiRef = useRef(api);
  apiRef.current = api;
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  const [activity, setActivity] = useState<Activity | null>(null);
  const [error, setError] = useState("");
  const [tip, setTip] = useState<Tip | null>(null);
  const [current, setCurrent] = useState(0);
  // New markers replace the one a tooltip pointed at.
  useEffect(() => setTip(null), [activity]);
  const tipRef = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    const el = box.current;
    if (!el) return;
    const observer = new ResizeObserver(() => setWidth(Math.floor(el.clientWidth)));
    observer.observe(el);
    setWidth(Math.floor(el.clientWidth));
    return () => observer.disconnect();
  }, []);

  const nextRuns = (policies ?? []).map((p) => p.next_dispatch_at ?? "").join();
  // Refetch on a resize only once it changes the slot count.
  const slots = Math.max(1, Math.min(MAX_SLOTS, Math.floor(width / SLOT_PX)));
  useEffect(() => {
    if (!width || !clusterID) return;
    const controller = new AbortController();
    const { from, to } = activityWindow(range, policies, Date.now());
    const query = new URLSearchParams({ from: new Date(from).toISOString().replace(/\.\d+Z$/, "Z"), to: new Date(to).toISOString().replace(/\.\d+Z$/, "Z"), slots: String(slots) });
    if (filters.q.trim()) query.set("q", filters.q.trim());
    if (filters.filter !== "all") query.set("filter", filters.filter);
    if (filters.kind !== "all") query.set("kind", filters.kind);
    apiRef.current<Activity>(`clusters/${encodeURIComponent(clusterID)}/backup-activity?${query}`, "GET", undefined, undefined, undefined, controller.signal).then(
      (value) => {
        if (controller.signal.aborted) return;
        setActivity(value);
        setError("");
      },
      (err) => {
        if (!controller.signal.aborted) setError(errorMessage(err));
      },
    );
    return () => controller.abort();
    // The policies' next runs set the end of the axis.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [clusterID, range, slots, filters.q, filters.filter, filters.kind, refreshKey, width > 0, nextRuns]);

  useLayoutEffect(() => {
    const el = tipRef.current;
    if (!el || !tip) return;
    const left = Math.max(0, Math.min(width - el.offsetWidth, tip.x - el.offsetWidth / 2));
    el.style.left = `${left}px`;
    el.style.bottom = `${PLOT - tip.y + 18}px`;
  }, [tip, width]);

  const from = activity ? Date.parse(activity.from) : 0;
  const to = activity ? Date.parse(activity.to) : 1;
  const now = activity ? Date.parse(activity.now) : 0;
  const x = (t: number) => ((t - from) / (to - from)) * width;
  const nowX = x(now);
  const ticks = activity ? axisTicks(range, from, to) : [];
  const markers: Marker[] = [];
  let done = 0;
  let failed = 0;
  for (const slot of activity?.slots ?? []) {
    done += slot.done;
    failed += slot.failed;
    const shown = slot.total > slot.items.length ? slot.items.length : slot.total;
    slot.items.slice(0, shown).forEach((item, level) => markers.push({ slot, level, item }));
    if (slot.total > shown) markers.push({ slot, level: shown, more: slot.total - shown });
  }
  const centre = (slot: BackupActivitySlot) => x((Date.parse(slot.start) + Date.parse(slot.end)) / 2);
  const markerY = (level: number) => PLOT - AXIS - 16 - level * LANE;
  const slotLabel = (slot: BackupActivitySlot) => `${timeFmt.format(new Date(slot.start))}–${timeFmt.format(new Date(slot.end))}`;

  const itemTip = (item: BackupActivityItem): ReactNode => {
    const at = dayTimeFmt.format(new Date(item.at));
    if (item.event === "scheduled") return <><b>{item.workload.name}</b><br />Next backup {whenLabel(item.at)}</>;
    if (item.event === "failed") return <><b>{item.workload.name}</b><br />{at} · failed<br /><span className="bk-muted">{item.error || "The backup did not finish."}</span></>;
    return (
      <>
        <b>{item.workload.name}</b><br />
        {at} · {item.event}{item.size_bytes ? ` · ${formatBytes(item.size_bytes)}` : ""}
        {canSeeTests && <><br /><span className="bk-muted">{testWords(item)}</span></>}
      </>
    );
  };
  const show = (m: Marker, body: ReactNode, key: string | null) => {
    setTip({ x: centre(m.slot), y: markerY(m.level), body });
    onHover(key);
  };
  const hide = () => {
    setTip(null);
    onHover(null);
  };
  const activate = (m: Marker) => {
    setTip(null);
    if (m.item) onSelect(m.item.workload, m.item);
    else onSlot(m.slot.start, m.slot.end, slotLabel(m.slot));
  };
  // The markers are one tab stop; the arrow keys, Home and End move between them in time order.
  const keys = (m: Marker, i: number) => (e: KeyboardEvent) => {
    const step: Record<string, number> = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1, Home: -markers.length, End: markers.length };
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      activate(m);
    } else if (step[e.key]) {
      e.preventDefault();
      const next = Math.max(0, Math.min(markers.length - 1, i + step[e.key]));
      setCurrent(next);
      box.current?.querySelectorAll<SVGGElement>(".bk-ev")[next]?.focus();
    }
  };
  const stop = (i: number) => (i === Math.min(current, markers.length - 1) ? 0 : -1);

  const renderMarker = (m: Marker, i: number) => {
    const cx = centre(m.slot);
    const cy = markerY(m.level);
    if (m.more !== undefined) {
      const hasFail = m.slot.failed_hidden > 0;
      const label = `+${m.more}`;
      const w = Math.max(24, label.length * 7 + 12);
      return (
        <g key={i} className={`bk-ev more${hasFail ? " hasfail" : ""}`} transform={`translate(${cx},${cy})`} tabIndex={stop(i)} role="button"
          aria-label={`${m.more} more between ${slotLabel(m.slot)}${hasFail ? `, ${m.slot.failed_hidden} failed` : ""}. List them below.`}
          onMouseEnter={() => show(m, <><b>{m.slot.total} backups {slotLabel(m.slot)}</b><br />{m.slot.done} done · {m.slot.failed} failed · {m.slot.scheduled} scheduled<br /><span className="bk-muted">Click to list them below</span></>, null)}
          onFocus={() => { setCurrent(i); show(m, <><b>{m.slot.total} backups {slotLabel(m.slot)}</b><br />{m.slot.done} done · {m.slot.failed} failed · {m.slot.scheduled} scheduled</>, null); }}
          onMouseLeave={hide} onBlur={hide} onClick={() => activate(m)} onKeyDown={keys(m, i)}>
          <g className="bk-ev-body">
            <rect className="bk-ev-ring" x={-w / 2} y={-12} width={w} height={24} rx={12} />
            <text textAnchor="middle" dy="0.35em">{label}</text>
          </g>
        </g>
      );
    }
    const item = m.item!;
    const key = workloadKey(item.workload);
    const app = item.workload.kind === "app";
    return (
      <g key={i} className={`bk-ev ${item.event}${testClass(item)}${hoverKey === key ? " hl" : ""}`} transform={`translate(${cx},${cy})`}
        tabIndex={stop(i)} role="button"
        aria-label={`${item.workload.name}: ${item.event === "scheduled" ? "next backup" : item.event === "failed" ? "failed backup" : `${item.event} backup, ${testWords(item).replace(/^./, (c) => c.toLowerCase())}`} ${dayTimeFmt.format(new Date(item.at))}`}
        onMouseEnter={() => show(m, itemTip(item), key)} onFocus={() => { setCurrent(i); show(m, itemTip(item), key); }}
        onMouseLeave={hide} onBlur={hide} onClick={() => activate(m)} onKeyDown={keys(m, i)}>
        <g className="bk-ev-body">
          {app ? <rect className="bk-ev-ring" x={-12} y={-12} width={24} height={24} rx={7} /> : <circle className="bk-ev-ring" r={12} />}
          {app ? (
            <foreignObject x={-8} y={-8} width={16} height={16}>
              <WorkloadIcon workload={item.workload} apps={apps} catalogue={catalogue} clusterID={clusterID} size={16} />
            </foreignObject>
          ) : (
            <image href={guestLogoSrc(item.workload.os_id || "") || "/guest-os/linux.svg"} x={-7} y={-7} width={14} height={14} />
          )}
          {item.event === "failed" && <circle className="bk-ev-dot" cx={10} cy={-10} r={4} />}
        </g>
      </g>
    );
  };

  // Recharts draws the axis, grid, now line and hatched future; a Customized layer draws the stems
  // and the markers at the slot centres on the same scale.
  const tickLabel = (t: number) => {
    const d = new Date(t);
    if (range === 168) return d.toLocaleDateString(undefined, { weekday: "short", day: "numeric" });
    return d.getHours() === 0 ? d.toLocaleDateString(undefined, { weekday: "short" }) : timeFmt.format(d);
  };
  const stems = (
    <>
      <defs>
        <linearGradient id="bk-covered" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0.35" className="bk-covered-from" />
          <stop offset="0.65" className="bk-covered-to" />
        </linearGradient>
        <pattern id="bk-hatch" className="bk-hatch" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
          <line x1="0" y1="0" x2="0" y2="7" />
        </pattern>
      </defs>
      {(activity?.slots ?? []).map((slot) => {
        const top = markerY(Math.min(slot.total, slot.items.length + (slot.total > slot.items.length ? 1 : 0)) - 1);
        return <line key={slot.start} className="bk-stem" x1={centre(slot)} x2={centre(slot)} y1={top} y2={PLOT - AXIS} />;
      })}
      {markers.map(renderMarker)}
    </>
  );

  const workloads = activity?.workloads ?? 0;
  return (
    <section className="bk-panel" aria-label="Backup activity">
      <div className="bk-panel-h">
        <b>Backup activity</b>
        <span className="bk-muted">
          {activity ? (
            <>
              {done} backup{done === 1 ? "" : "s"}
              {failed > 0 && <span className="bk-bad"> · {failed} failed run{failed === 1 ? "" : "s"}</span>}
              {` · ${workloads} workload${workloads === 1 ? "" : "s"}`}
            </>
          ) : error ? "" : "Loading…"}
        </span>
        <span className="bk-sp" />
        <div className="bk-seg" role="group" aria-label="Activity range">
          {([[24, "24 h"], [168, "7 days"]] as const).map(([value, label]) => (
            <button key={value} type="button" aria-pressed={range === value} onClick={() => onRange(value)}>{label}</button>
          ))}
        </div>
      </div>
      <div ref={box} className={`bk-plot${hoverKey ? " focus" : ""}`}>
        {activity && width > 0 && (
          <ScatterChart width={width} height={PLOT} margin={{ top: 0, right: 0, bottom: 0, left: 0 }} accessibilityLayer={false}>
            <XAxis type="number" dataKey="x" domain={[from, to]} allowDataOverflow ticks={[...ticks, now]} interval={0} height={AXIS}
              axisLine={{ className: "bk-base" }} tickLine={false} tick={<AxisTick now={now} nowX={nowX} width={width} label={tickLabel} />} />
            <YAxis type="number" dataKey="y" domain={[0, PLOT - AXIS]} hide />
            <ReferenceArea x1={now} x2={to} ifOverflow="hidden" fill="url(#bk-hatch)" fillOpacity={1} strokeOpacity={0} />
            {ticks.map((t) => <ReferenceLine key={t} x={t} stroke="var(--bk-line)" />)}
            <ReferenceLine x={now} stroke="var(--nex-text)" />
            <Customized component={<Layer layer={stems} />} />
          </ScatterChart>
        )}
        {activity && activity.slots.length === 0 && <div className="bk-plot-msg">No backups in this range.</div>}
        {!activity && <div className="bk-plot-msg">{error ? `Backup activity is unavailable: ${error}` : "Loading backup activity…"}</div>}
        {tip && <div ref={tipRef} className="bk-tip" role="tooltip">{tip.body}</div>}
      </div>
      {activity && error && <div className="bk-muted" role="status">Showing the last answer: {error}</div>}
      <div className="bk-legend">
        <span><i className="full" />Full</span>
        <span><i className="incremental" />Incremental</span>
        {canSeeTests && <>
          <span><i className="tested" />Restore tested</span>
          <span><i className="covered" />Workload tested</span>
          <span><i className="restore-failed" />Restore failed</span>
        </>}
        <span><i className="failed" />Failed</span>
        <span><i className="scheduled" />Next scheduled</span>
        <span>Circle = VM · square = application · +N = more in that slot</span>
      </div>
    </section>
  );
}
