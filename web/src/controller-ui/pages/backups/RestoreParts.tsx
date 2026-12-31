// SPDX-License-Identifier: AGPL-3.0-only
// The visual pieces of the restore modal: the timeline of the VM, the choice tiles, the review's
// checks, and the hold-to-restore button.
import { useEffect, useId, useRef, useState, type CSSProperties, type KeyboardEvent, type ReactNode } from "react";
import { IconError, IconInformation, IconRestore, IconSharedStorage, IconSuccess, IconVm, IconWarning } from "../../../icons";
import { InlineAlert } from "../..";
import type { BackupAdvisory } from "../../../backup-types";
import { formatBytes } from "../../format";

export const reducedMotion = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;

// "3 hours", "16 minutes": the running time between the backup and now.
export function spanText(iso: string, now = Date.now()): string {
  const minutes = Math.max(1, Math.round((now - Date.parse(iso)) / 60_000));
  if (minutes < 90) return `${minutes} ${minutes === 1 ? "minute" : "minutes"}`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours} hours`;
  return `${Math.round(hours / 24)} days`;
}

// A backup from today reads as a time of day; an older one adds its date.
export function pointClock(iso: string, now = new Date()): string {
  const at = new Date(iso);
  const time = at.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" });
  return at.toDateString() === now.toDateString() ? time : `${at.toLocaleDateString(undefined, { month: "short", day: "numeric" })}, ${time}`;
}

export type CheckTone = "ok" | "info" | "warn" | "bad";
export type RestoreCheck = { label: string; tone: CheckTone; detail: string; pending?: boolean };

const toneIcon = { ok: IconSuccess, info: IconInformation, warn: IconWarning, bad: IconError };

/** A turning arc while a check runs, then the icon for its result. */
export function Glyph({ tone, running = false, size = 22 }: { tone: CheckTone; running?: boolean; size?: number }) {
  const Icon = toneIcon[tone];
  return (
    <span className="rw-glyph" data-state={running ? "running" : tone} style={{ width: size, height: size }} aria-hidden="true">
      {running
        ? <svg viewBox="0 0 24 24"><circle className="rw-glyph-arc" cx="12" cy="12" r="9" pathLength={1} /></svg>
        : <Icon key={tone} size={size} />}
    </span>
  );
}

const TONE_WORD: Record<CheckTone, string> = { ok: "Passed", info: "Note", warn: "Check this", bad: "Blocked" };

/** The review's checks. Each shows its answer at once; only a pending one (the manifest read) spins. */
export function ReadyChecks({ checks }: { checks: RestoreCheck[] }) {
  return (
    <ul className="rw-checks">
      {checks.map((c, i) => (
        <li key={c.label} className="rw-check" data-tone={c.pending ? "running" : c.tone} style={{ "--i": i } as CSSProperties}>
          <Glyph tone={c.tone} running={c.pending} />
          <div>
            <p className="rw-check-label">
              {c.label}
              <span className="rw-sr">: {c.pending ? "checking" : TONE_WORD[c.tone]}.</span>
            </p>
            <p className="rw-check-detail">{c.detail}</p>
          </div>
        </li>
      ))}
    </ul>
  );
}

export type TileOption = {
  value: string;
  title: string;
  detail: string;
  icon?: ReactNode;
  // online draws a status dot in place of an icon: lit for a reporting host, dim otherwise.
  online?: boolean;
  disabled?: boolean;
  danger?: boolean;
};

/** A radio group drawn as tiles; the native radio inputs keep arrow-key selection. */
export function Tiles({ label, value, onChange, options, disabled, className = "" }: {
  label: string; value: string; onChange: (value: string) => void; options: TileOption[]; disabled?: boolean; className?: string;
}) {
  const name = useId();
  return (
    <div className={`rw-tiles ${className}`} role="radiogroup" aria-label={label}>
      {options.map((o) => (
        <label key={o.value} className="rw-tile" data-danger={o.danger || undefined} data-disabled={disabled || o.disabled || undefined}>
          <input type="radio" name={name} value={o.value} checked={o.value === value} disabled={disabled || o.disabled} onChange={() => onChange(o.value)} />
          {o.icon ? o.icon : o.online !== undefined ? <span className="rw-dot" data-on={o.online || undefined} /> : null}
          <span className="rw-tile-main">
            <strong>{o.title}</strong>
            <small>{o.detail}</small>
          </span>
        </label>
      ))}
    </div>
  );
}

export type StorageOption = { value: string; name: string; kind: string; shared: boolean; free?: number; total?: number; note: string };

/** Destination storage as tiles, each with its free space and how much of it this backup takes. */
export function StorageTiles({ label, value, onChange, options, incoming, error, description, disabled }: {
  label: string; value: string; onChange: (value: string) => void; options: StorageOption[];
  incoming: number; error?: string; description: string; disabled?: boolean;
}) {
  const name = useId();
  return (
    <div>
      <div className="rw-tiles" role="radiogroup" aria-label={label}>
        {options.map((s) => (
          <label key={s.value} className="rw-tile" data-disabled={disabled || undefined}>
            <input type="radio" name={name} value={s.value} checked={s.value === value} disabled={disabled} onChange={() => onChange(s.value)} />
            <span className="rw-tile-main">
              <span className="rw-storage-top">
                <strong>{s.name}</strong>
                <span className="rw-kind">{s.kind}</span>
                {s.shared && <span className="rw-kind"><IconSharedStorage size={12} aria-hidden="true" /> shared</span>}
                {s.free !== undefined && <span className="rw-free">{formatBytes(s.free)} free</span>}
              </span>
              {s.total ? (
                <span className="rw-bar" aria-hidden="true">
                  <span style={{ width: `${((s.total - (s.free ?? 0)) / s.total) * 100}%` }} />
                  {s.value === value && incoming > 0 && <span className="rw-bar-in" style={{ width: `max(4px, ${(incoming / s.total) * 100}%)` }} />}
                </span>
              ) : null}
              {s.note && <small className="rw-note">{s.note}</small>}
            </span>
          </label>
        ))}
      </div>
      {error
        ? <p className="rw-field-error" role="alert">{error}</p>
        : <p className="rw-field-hint">{description}</p>}
    </div>
  );
}

/**
 * The VM now and at the backup. Restoring as new hangs a copy off the backup and leaves the
 * original at Now; a replace slides the original back and hatches the changes it loses.
 */
export function Timeline({ capturedAt, replace, original, copy, copyNote, sent }: {
  capturedAt: string; replace: boolean; original?: string; copy: string; copyNote: string; sent: boolean;
}) {
  const at = pointClock(capturedAt);
  const span = spanText(capturedAt);
  return (
    <div
      className="rw-time"
      data-mode={replace ? "replace" : "new"}
      data-sent={sent || undefined}
      role="img"
      aria-label={replace
        ? `Timeline. ${original} goes back to the backup from ${at}. ${span} of changes are lost.`
        : `Timeline. ${copy} is created from the backup from ${at}.${original ? ` ${original} stays as it is now.` : ""}`}
    >
      <span className="rw-axis" />
      <span className="rw-span" />
      <span className="rw-mark rw-then"><small>Backup taken</small><strong>{at}</strong></span>
      <span className="rw-mark rw-now"><small>Today</small><strong>Now</strong></span>
      <span className="rw-between" key={String(replace)}>{replace ? `${span} of changes lost` : `${span} apart`}</span>
      {original && (
        <span className="rw-chip rw-original">
          <IconVm size={18} aria-hidden="true" />
          <span><strong>{original}</strong><small>{replace ? `back to ${at}` : "stays as it is"}</small></span>
        </span>
      )}
      <span className="rw-chip rw-copy">
        <IconVm size={18} aria-hidden="true" />
        <span><strong>{copy}</strong><small>{copyNote}</small></span>
      </span>
    </div>
  );
}

/**
 * Press and hold to restore; Space or Enter held works the same. `instant` makes it a plain
 * button, for reduced motion. A hold is dropped if the button is disabled under it, and the
 * button rearms when `busy` ends, so a refused request can be sent again.
 */
export function HoldButton({ disabled, busy, instant, onDone, children }: {
  disabled: boolean; busy: boolean; instant: boolean; onDone: () => void; children: ReactNode;
}) {
  const [progress, setProgress] = useState(0);
  const frame = useRef(0);
  const done = useRef(false);
  // The hold outlives the render it started in, so it calls whichever onDone is current.
  const finish = useRef(onDone);
  finish.current = onDone;
  const off = disabled || busy;

  const stop = () => {
    cancelAnimationFrame(frame.current);
    if (!done.current) setProgress(0);
  };
  // Disabling or sending drops a hold in progress; the button rearms once it is not sending.
  useEffect(() => {
    if (!busy) { done.current = false; setProgress(0); }
    return () => cancelAnimationFrame(frame.current);
  }, [disabled, busy]);

  const start = () => {
    if (done.current) return;
    const began = performance.now();
    const tick = (now: number) => {
      const p = Math.min(1, (now - began) / 1100);
      setProgress(p);
      if (p < 1) frame.current = requestAnimationFrame(tick);
      else { done.current = true; finish.current(); }
    };
    frame.current = requestAnimationFrame(tick);
  };
  const isKey = (e: KeyboardEvent) => e.key === " " || e.key === "Enter";
  const events = instant ? { onClick: onDone } : {
    onPointerDown: start, onPointerUp: stop, onPointerLeave: stop, onBlur: stop,
    onKeyDown: (e: KeyboardEvent) => { if (isKey(e)) { e.preventDefault(); if (!e.repeat) start(); } },
    onKeyUp: (e: KeyboardEvent) => { if (isKey(e)) stop(); },
  };
  return (
    <button type="button" className="rw-hold" disabled={off} onContextMenu={(e) => e.preventDefault()} {...events}>
      <span className="rw-hold-fill" style={{ transform: `scaleX(${busy ? 1 : progress})` }} />
      <span className="rw-hold-text">
        <IconRestore size={18} aria-hidden="true" /> {busy ? "Sending to Nex Core" : progress > 0 ? "Keep holding" : children}
      </span>
    </button>
  );
}

export function RestoreAdvisories({ items }: { items?: BackupAdvisory[] }) {
  if (!items?.length) return null;
  return (
    <InlineAlert tone="warn" title={`${items.length} ${items.length === 1 ? "heads-up" : "heads-ups"}`}>
      <ul style={{ margin: 0, paddingInlineStart: "1.2em" }}>
        {items.map(({ subject, message, recorded }, i) => (
          <li key={i}>
            {subject && <strong>{subject} · </strong>}{message}
            {recorded && <div>In the backup · {recorded}</div>}
          </li>
        ))}
      </ul>
    </InlineAlert>
  );
}
