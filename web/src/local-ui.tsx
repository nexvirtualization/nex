// SPDX-License-Identifier: AGPL-3.0-only
import { createPortal } from "react-dom";
import { useCallback, useEffect, useId, useRef, useState, useSyncExternalStore, type ComponentProps, type CSSProperties, type ElementType, type HTMLAttributes, type KeyboardEvent, type MouseEvent, type ReactNode } from "react";
import { feedback, type FeedbackEvent, useSoundEnabled, setSoundEnabled } from "./local-feedback";
import { HexDots, Icon, type Destination, type IconName } from "./local-icons";

// Primitives for the Nex Core host page. Styles for every class used here live in local.css. Nothing in this file talks to the host.

// One persistent polite live region, created at load so later text changes are announced.
let live: HTMLElement | undefined;
if (typeof document !== "undefined") {
  live = document.createElement("div");
  live.className = "sr-only";
  live.setAttribute("role", "status");
  live.setAttribute("aria-live", "polite");
  live.setAttribute("aria-atomic", "true");
  document.body.appendChild(live);
}
// Clearing first makes an identical message announce again.
export function announce(message: string): void {
  if (!live) return;
  live.textContent = "";
  window.setTimeout(() => { if (live) live.textContent = message; }, 50);
}

// True for ms after key changes (and after mount): motion that runs beside other content stops by itself.
function useBurst(key: unknown, ms = 5000): boolean {
  const [on, setOn] = useState(true);
  useEffect(() => {
    setOn(true);
    const timer = window.setTimeout(() => setOn(false), ms);
    return () => window.clearTimeout(timer);
  }, [key, ms]);
  return on;
}

export function useNow(intervalMs = 5000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(timer);
  }, [intervalMs]);
  return now;
}

export function formatAge(from: number, now: number): string {
  const seconds = Math.max(0, Math.round((now - from) / 1000));
  if (seconds < 10) return "just now";
  if (seconds < 60) return `${seconds} seconds ago`;
  const minutes = Math.round(seconds / 60);
  return minutes === 1 ? "1 minute ago" : minutes < 60 ? `${minutes} minutes ago` : `${Math.round(minutes / 60)} hours ago`;
}

// Per-action pending state: run(task) marks this action pending until the task settles. Errors propagate.
export function usePending(): [boolean, <T>(task: () => Promise<T>) => Promise<T>] {
  const [pending, setPending] = useState(false);
  const mounted = useRef(true);
  useEffect(() => () => { mounted.current = false; }, []);
  const run = useCallback(async <T,>(task: () => Promise<T>) => {
    setPending(true);
    try { return await task(); } finally { if (mounted.current) setPending(false); }
  }, []);
  return [pending, run];
}

// Roving focus for one group: a single tab stop, arrow keys move inside the group (Home and End jump), an
// arrow at either end bumps instead of wrapping. Selection is separate: moving focus never selects.
export function useRovingFocus<T extends HTMLElement = HTMLDivElement>(orientation: "horizontal" | "vertical" | "both" = "horizontal", selector = "button:not(:disabled), a[href]") {
  const ref = useRef<T>(null);
  const items = () => ref.current ? Array.from(ref.current.querySelectorAll<HTMLElement>(selector)) : [];
  const sync = () => {
    const all = items();
    const active = all.find(i => i.contains(document.activeElement)) ?? all.find(i => i.getAttribute("aria-current") === "page" || i.getAttribute("aria-checked") === "true") ?? all[0];
    for (const item of all) item.tabIndex = item === active ? 0 : -1;
  };
  const latest = useRef(sync);
  latest.current = sync;
  useEffect(() => { sync(); });
  useEffect(() => {
    const root = ref.current;
    const onFocus = () => latest.current();
    root?.addEventListener("focusin", onFocus);
    return () => root?.removeEventListener("focusin", onFocus);
  }, []);
  const onKeyDown = (e: KeyboardEvent<T>) => {
    if (e.ctrlKey || e.altKey || e.metaKey || e.defaultPrevented) return;
    const forward = e.key === "ArrowRight" && orientation !== "vertical" || e.key === "ArrowDown" && orientation !== "horizontal";
    const backward = e.key === "ArrowLeft" && orientation !== "vertical" || e.key === "ArrowUp" && orientation !== "horizontal";
    if (!forward && !backward && e.key !== "Home" && e.key !== "End") return;
    const all = items();
    const index = all.findIndex(i => i.contains(e.target as Node));
    if (index < 0) return;
    e.preventDefault();
    const to = e.key === "Home" ? 0 : e.key === "End" ? all.length - 1 : forward ? index + 1 : index - 1;
    if (to < 0 || to >= all.length || to === index) {
      const current = all[index];
      current.dataset.bump = to < index ? "start" : "end";
      current.classList.remove("bump"); void current.offsetWidth; current.classList.add("bump");
      current.addEventListener("animationend", () => current.classList.remove("bump"), { once: true });
      return;
    }
    all[to].focus();
    feedback("tick", { target: all[to] });
  };
  return { ref, onKeyDown };
}

export type ButtonVariant = "primary" | "secondary" | "danger" | "quiet";
type ButtonOwn = {
  variant?: ButtonVariant; size?: "sm"; icon?: IconName;
  // Pending: the action is running; clicks are ignored and, after 400 ms, three dots hop.
  pending?: boolean;
  // A reason makes the button unavailable but keeps it focusable (aria-disabled). Activating it shakes it
  // and shows the reason inline; the reason is also its accessible description.
  unavailable?: string;
  // Event played on activation; false when the caller plays its own (a sheet opening, a power action).
  sound?: FeedbackEvent | false;
  // Right-aligned small text after the label (bars and action buttons).
  meta?: ReactNode;
};
type ButtonProps = Omit<ComponentProps<"button">, "className"> & ButtonOwn & { className?: string };
const buttonClass = (variant: ButtonVariant, size: string | undefined, extra: string | undefined) => ["btn", variant === "secondary" ? "" : variant, size ?? "", extra ?? ""].filter(Boolean).join(" ");

export function Button({ variant = "secondary", size, icon, pending, unavailable, sound, meta, className, children, onClick, type = "button", ...rest }: ButtonProps) {
  const reasonID = useId();
  const roundLabel = className?.split(" ").includes("round") && typeof children === "string" ? children : undefined;
  const [open, setOpen] = useState(false);
  const [shaking, setShaking] = useState(false);
  const [dots, setDots] = useState(false);
  useEffect(() => { if (!unavailable) setOpen(false); }, [unavailable]);
  useEffect(() => {
    setDots(false);
    if (!pending) return;
    const timer = window.setTimeout(() => setDots(true), 400);
    return () => window.clearTimeout(timer);
  }, [pending]);
  function activate(e: MouseEvent<HTMLButtonElement>) {
    if (unavailable) {
      e.preventDefault();
      setOpen(true); setShaking(true);
      window.setTimeout(() => setShaking(false), 400);
      feedback("blocked", { target: e.currentTarget });
      announce(unavailable);
      return;
    }
    if (pending) { e.preventDefault(); return; }
    if (sound !== false) feedback(sound ?? "press", { target: e.currentTarget });
    onClick?.(e);
  }
  return <>
    <button {...rest} type={type} title={rest.title ?? roundLabel} className={buttonClass(variant, size, [className, pending ? "is-pending" : "", shaking ? "is-shaking" : ""].filter(Boolean).join(" "))} onClick={activate}
      aria-disabled={unavailable ? true : undefined} aria-busy={pending || undefined} aria-describedby={[unavailable ? reasonID : "", rest["aria-describedby"] ?? ""].filter(Boolean).join(" ") || undefined}>
      {icon && !(pending && dots) && <Icon name={icon} size={18} />}
      <span className="btn-label">{children}</span>
      {meta !== undefined && meta !== null && <span className="meta">{meta}</span>}
      {pending && dots && <span className="dots" aria-hidden="true"><i /><i /><i /></span>}
    </button>
    {unavailable && <span id={reasonID} className={open ? "reason open" : "reason"}>{unavailable}</span>}
  </>;
}

export function CopyButton({ text, what }: { text: string; what: string }) {
  const [done, setDone] = useState(false);
  if (!navigator.clipboard) return null;
  return <Button size="sm" icon={done ? "success" : "copy"} sound={false} aria-label={`Copy ${what}`} onClick={() => {
    navigator.clipboard.writeText(text).then(() => { setDone(true); feedback("success"); announce(`${what} copied.`); window.setTimeout(() => setDone(false), 2000); }, () => { feedback("error"); announce(`Could not copy ${what}. Select it and copy it by hand.`); });
  }}>{done ? "Copied" : "Copy"}</Button>;
}

let inertDepth = 0;
// Open sheets, oldest first: a sheet opened over another one owns Escape, Tab and focus; the one beneath waits.
const openSheets: object[] = [];
// A modal dialog: focus moves to its heading on open, Escape cancels (unless already handled, console focus
// mode is on, or the keystroke belongs to the guest in a console), and focus returns to the opener or to
// whatever returnFocus names. The page behind it is inert while it is open.
export function Sheet({ title, label, tone, onClose, returnFocus, children }: { title: string; label?: string; tone?: "danger"; onClose?: () => void; returnFocus?: () => HTMLElement | null | undefined; children: ReactNode }) {
  const titleID = useId();
  const sheet = useRef<HTMLDivElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const opener = useRef<Element | null>(document.activeElement);
  const close = useRef(onClose);
  close.current = onClose;
  const focusAfter = useRef(returnFocus);
  focusAfter.current = returnFocus;
  useEffect(() => {
    const root = document.getElementById("root");
    const me = {};
    openSheets.push(me);
    inertDepth++;
    if (root) root.inert = true;
    if (!sheet.current?.contains(document.activeElement)) heading.current?.focus();
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.key !== "Escape" || e.defaultPrevented || openSheets[openSheets.length - 1] !== me || document.body.classList.contains("console-focus") || (e.target as Element | null)?.closest?.("section.console")) return;
      if (!close.current) return;
      e.preventDefault(); feedback("back"); close.current();
    };
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
      openSheets.splice(openSheets.indexOf(me), 1);
      if (--inertDepth === 0 && root) root.inert = false;
      window.requestAnimationFrame(() => {
        const target = focusAfter.current?.() ?? opener.current;
        if (target instanceof HTMLElement && target.isConnected) target.focus();
      });
    };
  }, []);
  // Tab wraps inside the dialog. The heading holds focus on open but is not a stop, so from it Shift+Tab also wraps to the last control.
  function trap(e: KeyboardEvent<HTMLDivElement>) {
    if (e.key !== "Tab" || !sheet.current) return;
    const items = Array.from(sheet.current.querySelectorAll<HTMLElement>("button:not(:disabled), a[href], input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex='0']"));
    if (!items.length) return;
    const first = items[0], last = items[items.length - 1], at = document.activeElement;
    if (e.shiftKey && (at === first || at === heading.current)) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && at === last) { e.preventDefault(); first.focus(); }
  }
  return createPortal(<div className="sheet-layer">
    <div className="sheet-backdrop" onClick={onClose && (() => { feedback("back"); onClose(); })} />
    <div ref={sheet} className={tone === "danger" ? "sheet danger" : "sheet"} role="dialog" aria-modal="true" aria-label={label} aria-labelledby={label ? undefined : titleID} onKeyDown={trap}>
      <h2 id={titleID} ref={heading} tabIndex={-1}>{title}</h2>
      <div className="sheet-body">{children}</div>
      {onClose && <button type="button" className="sheet-close" aria-label="Close" onClick={() => { feedback("back"); onClose(); }}><Icon name="close" size={18} /></button>}
    </div>
  </div>, document.body);
}

export type Tone = "info" | "warning" | "error";
const toneIcon: Record<Tone, IconName> = { info: "info", warning: "warning", error: "error" };
// Three message types, each with its own look and icon. Errors are alerts; the others are polite status.
export function Banner({ tone = "info", title, children, actions, role }: { tone?: Tone; title?: string; children?: ReactNode; actions?: ReactNode; role?: "alert" | "status" | "none" }) {
  const resolved = role ?? (tone === "error" ? "alert" : "status");
  return <div className={`banner ${tone}`} role={resolved === "none" ? undefined : resolved}>
    <Icon name={toneIcon[tone]} size={22} />
    <div className="banner-text">{title && <strong>{title}</strong>}{children && <div>{children}</div>}</div>
    {actions && <div className="actions banner-actions">{actions}</div>}
  </div>;
}

export type StatusTone = "ok" | "warn" | "bad" | "info" | "neutral";
const statusIcon: Record<StatusTone, IconName> = { ok: "success", warn: "warning", bad: "error", info: "info", neutral: "dot" };
// Status is an icon plus a word on its own status colours, never colour alone.
export function StatusBadge({ tone = "neutral", children, icon }: { tone?: StatusTone; children: ReactNode; icon?: IconName }) {
  return <span className={`badge has-icon ${tone}`}><Icon name={icon ?? statusIcon[tone]} size={14} />{children}</span>;
}

// A mascot-free empty state built from the page's own tiles and hex dots.
export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return <div className="empty-state">
    <div className="empty-art" aria-hidden="true">
      <span className="ghost-tile"><HexDots count={1} /></span><span className="ghost-tile"><HexDots count={1} /></span><span className="ghost-tile"><HexDots count={1} /></span><span className="ghost-tile plus"><Icon name="plus" size={22} /></span>
    </div>
    <h3>{title}</h3>
    {children && <p>{children}</p>}
  </div>;
}

// A stop track. value is 0-100, or undefined while the host reports no number (never a made-up percentage).
// stops/current add named stops. Stripes and the breathing ring move for 5 s after each change, then hold.
export function ProgressTrack({ label, value, stops, current }: { label: string; value?: number; stops?: string[]; current?: number }) {
  const moving = useBurst(`${value}|${current}`);
  const percent = value === undefined ? undefined : Math.min(100, Math.max(0, value));
  return <div className="progress">
    <div className={moving ? "track moving" : "track"} role="progressbar" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={percent}>
      {percent === undefined ? <span className="breath" /> : <span className="fill" style={{ inlineSize: `${percent}%` }} />}
    </div>
    {stops && <ol className="stops">{stops.map((stop, i) => <li key={stop} className={current === undefined ? "" : i < current ? "done" : i === current ? "now" : ""} aria-current={i === current ? "step" : undefined}><span className="stop-dot">{current !== undefined && i < current ? <Icon name="check" size={12} /> : null}</span><span>{stop}</span></li>)}</ol>}
  </div>;
}

export function Switch({ checked, onChange, children, hint, id, sound = true }: { checked: boolean; onChange: (checked: boolean) => void; children: ReactNode; hint?: ReactNode; id?: string; sound?: boolean }) {
  return <label className="switch">
    <input id={id} type="checkbox" role="switch" checked={checked} onChange={e => { if (sound) feedback("toggle", { target: e.currentTarget }); onChange(e.target.checked); }} />
    <span className="switch-track" aria-hidden="true"><span className="switch-thumb" /></span>
    <span className="switch-text"><span className="switch-label">{children}</span>{hint && <small>{hint}</small>}</span>
  </label>;
}

// Settings keeps the labelled switch; turning sounds on previews them, turning them off is silent.
export function SoundSwitch({ id }: { id?: string }) {
  const on = useSoundEnabled();
  return <Switch id={id} checked={on} sound={false} hint="Short interface sounds. Stored in this browser only." onChange={next => { setSoundEnabled(next); if (next) feedback("success"); announce(next ? "Sounds on." : "Sounds off."); }}>Sounds</Switch>;
}

export function SoundButton({ className }: { className?: string }) {
  const on = useSoundEnabled();
  return <button type="button" className={["sound-button", "icon-btn", className].filter(Boolean).join(" ")} aria-label="Interface sounds" aria-pressed={on}
    title={on ? "Turn interface sounds off" : "Turn interface sounds on"} onClick={() => { setSoundEnabled(!on); if (!on) feedback("success"); announce(on ? "Sounds off." : "Sounds on."); }}>
    <Icon name={on ? "speaker" : "speaker-off"} size={22} />
  </button>;
}

export type SegmentedItem<T extends string> = { id: T; label: string; icon?: IconName };
// Segmented pills: a radio group for a setting.
export function Segmented<T extends string>({ label, items, value, onChange }: { label: string; items: SegmentedItem<T>[]; value: T; onChange: (id: T) => void }) {
  const roving = useRovingFocus<HTMLDivElement>("horizontal");
  return <div {...roving} className="segmented" role="radiogroup" aria-label={label}>
    {items.map(item => <button key={item.id} type="button" role="radio" aria-checked={item.id === value}
      onClick={() => { if (item.id !== value) { feedback("step"); onChange(item.id); } }}>{item.icon && <Icon name={item.icon} size={18} />}<span>{item.label}</span></button>)}
  </div>;
}

// A tile: rounded card with a destination-coloured top edge. index staggers its entrance (at most six).
export function Tile({ as = "section", dest, hero, index, className, children, ...rest }: { as?: "section" | "article" | "div" | "li"; dest?: Destination; hero?: boolean; index?: number } & HTMLAttributes<HTMLElement>) {
  const Tag = as as ElementType;
  const classes = ["tile", hero ? "hero-tile" : "", dest ? `dest-${dest}` : "", index !== undefined ? "enter" : "", className ?? ""].filter(Boolean).join(" ");
  return <Tag {...rest} className={classes} style={index === undefined ? rest.style : { ...rest.style, "--i": Math.min(index, 5) } as CSSProperties}>{children}</Tag>;
}

// The heading every screen opens with. It takes focus when it mounts or its title changes, so a view change
// or a new wizard step is announced by moving focus, as before.
export function PageHead({ title, children }: { title: string; children?: ReactNode }) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => { heading.current?.focus(); }, [title]);
  return <div className="page-head"><h1 ref={heading} tabIndex={-1}>{title}</h1>{children && <p>{children}</p>}</div>;
}

export const STALE_REASON = "Waiting for this host to answer.";
export const humanize = (value: string) => value.replaceAll("_", " ").replaceAll("-", " ");

// Shelf and round buttons

const tileColours = ["red", "orange", "green", "blue", "purple", "magenta", "teal", "yellow"] as const;
export type TileColour = typeof tileColours[number];
// A tile colour that stays the same for the same name.
export function tileColour(name: string): TileColour {
  let h = 0;
  for (const c of name) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return tileColours[h % tileColours.length];
}

// A horizontal row of tiles: one tab stop, arrows move the cursor, the focused tile scrolls into view.
export function Shelf({ label, children, className }: { label: string; children: ReactNode; className?: string }) {
  const roving = useRovingFocus<HTMLDivElement>("horizontal", "button.shelf-tile");
  return <div {...roving} className={className ? `shelf ${className}` : "shelf"} role="group" aria-label={label}
    onFocus={e => (e.target as HTMLElement).scrollIntoView?.({ block: "nearest", inline: "nearest" })}>{children}</div>;
}

export function RoundRow({ label, children }: { label: string; children: ReactNode }) {
  const roving = useRovingFocus<HTMLDivElement>("horizontal", ".round");
  return <div {...roving} className="round-row" role="group" aria-label={label}>{children}</div>;
}

// Status bar
export const TopBar = ({ left, right }: { left: ReactNode; right: ReactNode }) => <header className="topbar statusbar"><div className="topbar-left">{left}</div><div className="topbar-right">{right}</div></header>;
export function Avatar({ label, initial, colour }: { label: string; initial: string; colour?: TileColour }) {
  return <span className={`avatar hue-${colour ?? tileColour(label)}`} role="img" aria-label={label}>{initial.charAt(0).toUpperCase()}</span>;
}
export const HostLabel = ({ icon = "server", children }: { icon?: IconName; children: ReactNode }) => <span className="host-label"><Icon name={icon} size={16} />{children}</span>;
export function Clock({ className }: { className?: string }) {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const timer = window.setTimeout(() => setNow(new Date()), 60000 - (Date.now() % 60000) + 50);
    return () => window.clearTimeout(timer);
  }, [now]);
  return <time className={className ? `clock ${className}` : "clock"} dateTime={now.toISOString()}>{now.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</time>;
}
export function LockClock() {
  const now = useNow(10000);
  const d = new Date(now);
  return <div className="lock-clock"><time dateTime={d.toISOString()}>{d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</time><span>{d.toLocaleDateString([], { weekday: "long", day: "numeric", month: "long" })}</span></div>;
}
export const ConnectionGlyph = ({ ok, label }: { ok: boolean; label: string }) => <span className={ok ? "conn" : "conn off"} title={label}><Icon name="server" size={20} /><span>{label}</span></span>;

// Hint bar and shortcuts
export type HintKey = "A" | "B" | "X" | "+";
// onPress returns false when there was nothing to act on; a key press is then left to the page (Space still scrolls).
export type Hint = { key: HintKey; label: string; onPress?: () => boolean | void; unavailable?: boolean };
const hintSound: Record<HintKey, FeedbackEvent> = { A: "press", B: "back", X: "step", "+": "step" };
const hintKeyLabel: Record<HintKey, string> = { A: "Enter", B: "Esc", X: "X", "+": "+" };
export function HintBar({ context, hints }: { context?: ReactNode; hints: Hint[] }) {
  return <footer className="hintbar">
    <div className="hint-context">{context}</div>
    <div className="hints">{hints.map(h => <button key={h.key} type="button" className={`hint hint-${h.key === "+" ? "plus" : h.key.toLowerCase()}`} aria-disabled={h.unavailable || !h.onPress ? true : undefined}
      title={`${h.key === "A" ? "Enter or Space" : h.key === "B" ? "Escape or Backspace" : h.key}: ${h.label}`}
      onClick={() => { if (h.onPress && !h.unavailable && h.onPress() !== false) feedback(hintSound[h.key]); }}><kbd className="hint-key">{hintKeyLabel[h.key]}</kbd><span>{h.label}</span></button>)}</div>
  </footer>;
}
export function useHintKeys(map: Partial<Record<HintKey, (() => boolean | void) | undefined>>) {
  const latest = useRef(map);
  latest.current = map;
  useEffect(() => {
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.ctrlKey || e.altKey || e.metaKey || e.defaultPrevented || e.repeat) return;
      const t = e.target as Element | null;
      if (t?.closest?.("input, textarea, select, [contenteditable], section.console") || document.body.classList.contains("console-focus") || document.getElementById("root")?.inert) return;
      const interactive = !!t?.closest?.("button, a[href], summary, [role='button'], [role='radio'], [role='switch']");
      const key: HintKey | undefined = e.key === "Enter" || e.key === " " ? (interactive ? undefined : "A") : e.key === "Escape" || e.key === "Backspace" ? "B" : e.key === "x" || e.key === "X" ? "X" : e.key === "+" || e.key === "=" ? "+" : undefined;
      const run = key && latest.current[key];
      if (!key || !run) return;
      if (run() === false) return;
      e.preventDefault(); feedback(hintSound[key]);
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);
}

// Toast
type ToastItem = { id: number; title: string; subtitle?: string; icon: IconName };
let toasts: ToastItem[] = [];
let toastID = 0;
const toastListeners = new Set<() => void>();
const emitToasts = () => toastListeners.forEach(l => l());
// A host-observed outcome: shown as a dark pill and announced through the live region.
export function toast({ title, subtitle, icon = "updates", ms = 6000 }: { title: string; subtitle?: string; icon?: IconName; ms?: number }): void {
  const id = ++toastID;
  toasts = [...toasts.slice(-1), { id, title, subtitle, icon }];
  emitToasts();
  announce(subtitle ? `${title}. ${subtitle}` : title);
  window.setTimeout(() => { toasts = toasts.filter(t => t.id !== id); emitToasts(); }, ms);
}
export function ToastHost() {
  const list = useSyncExternalStore(l => { toastListeners.add(l); return () => { toastListeners.delete(l); }; }, () => toasts);
  return <div className="toasts">{list.map(t => <button key={t.id} type="button" className="toast" aria-label={`Dismiss notification: ${t.title}${t.subtitle ? `. ${t.subtitle}` : ""}`} onClick={() => { toasts = toasts.filter(x => x.id !== t.id); emitToasts(); }}>
    <Icon name={t.icon} size={40} /><span className="toast-text"><strong>{t.title}</strong>{t.subtitle && <small>{t.subtitle}</small>}</span>
  </button>)}</div>;
}
