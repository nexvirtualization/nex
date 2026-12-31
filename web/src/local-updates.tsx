// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useRef, useState } from "react";
import { ChannelPicker, channelLabel } from "./channel";
import type { ApiError, VM } from "./local-api";
import { reportUpdateRunning, usePolling } from "./local-api";
import { feedback } from "./local-feedback";
import { Icon, type IconName } from "./local-icons";
import { announce, Banner, Button, formatAge, PageHead, ProgressTrack, Sheet, STALE_REASON, StatusBadge, Tile, toast, useNow, useRovingFocus, type StatusTone } from "./local-ui";
import type { API } from "./types";

// The host-local Updates screen: this host's own update engine, read and driven through
// /api/local/v1/updates. The engine keeps the record; this page only shows it and asks for one action at
// a time. Staging never changes the next boot; rebooting into the update does, and a release that fails
// its health check is replaced by the previous one by the host itself.

type Release = { label: string; sequence: number };
type Slot = { slot?: string; role: string; label: string; sequence: number; root_hash: string };
type Fault = { code: string; message: string };
export type LocalUpdateStatus = {
  running: boolean; slots: Slot[]; channel: string; available?: Release; phase: string; rollback_floor: number; checked_at?: string;
  operation?: { id: string; kind: string; phase: string; error?: Fault; started_at: string; finished_at?: string };
  failure?: Fault; base_url?: string;
};
export type LocalUpdateAction = "check" | "apply" | "activate" | "rollback" | "cancel";

const phases: Record<string, string> = {
  idle: "Idle", checking: "Checking", downloading: "Downloading", writing: "Writing the unused slot",
  staged: "Staged; the next boot is unchanged", armed: "Armed; reboot pending", booted: "Booted; waiting for the health check",
  committed: "Committed", rolled_back: "Rolled back",
};
export const localPhaseLabel = (phase: string) => phases[phase] ?? phase;

// True while this page is in its "Restarting host" state; the shell must not open "Sign in again" on a 401 then.
let awaiting = false;
export function isAwaitingRestart(): boolean { return awaiting; }
const slotOf = (st: LocalUpdateStatus | null, role: string) => st?.slots?.find(s => s.role === role);
const interrupted = (st: LocalUpdateStatus) => !st.running && st.operation && !st.operation.finished_at
  && (st.operation?.kind === "apply" || st.operation?.kind === "import")
  && ["checking", "downloading", "writing"].includes(st.phase);

// Which actions make sense now. These are hints so a button is not offered that cannot work; the engine
// refuses again on its own record with a stable code, and that refusal is shown.
export function localUpdateActions(st: LocalUpdateStatus | null): Record<LocalUpdateAction, { enabled: boolean; why: string }> {
  const off = (why: string) => ({ enabled: false, why });
  const on = { enabled: true, why: "" };
  if (!st) { const why = "This host has not reported its update state yet."; return { check: off(why), apply: off(why), activate: off(why), rollback: off(why), cancel: off(why) }; }
  const pending = Boolean(st.operation && !st.operation.finished_at);
  const operation = pending ? st.operation : undefined;
  const busy = st.running || operation?.kind === "apply" || operation?.kind === "import" || operation?.kind === "controller";
  const armed = st.phase === "armed" || st.phase === "booted";
  const cancelBlocked = armed ? "Cancel is refused once the update is armed."
    : operation?.kind === "activate" || operation?.kind === "rollback" ? "Activation or rollback cannot be cancelled."
      : operation?.phase === "swapping" || (!st.running && operation?.kind === "controller") ? "The Controller swap must finish or be resumed; it cannot be cancelled."
        : st.running && (operation?.phase === "writing" || st.phase === "writing") ? "The image is being written and cannot be cancelled."
          : "";
  const busyReason = interrupted(st) ? "Cancel the interrupted update before starting another." : "An update operation is running.";
  const booted = slotOf(st, "booted");
  return {
    check: busy ? off(busyReason) : on,
    apply: busy ? off(busyReason)
      : armed ? off("The update is armed; reboot or roll back first.")
        : !st.available || (booted && st.available.sequence <= booted.sequence) ? off("No newer release has been found. Check first.") : on,
    activate: busy ? off(busyReason)
      : st.phase === "staged" && slotOf(st, "staged") ? on
        : armed && st.failure?.code === "reboot_failed" ? on : off(armed ? "The update is armed; the host is waiting to reboot." : "Nothing is staged."),
    rollback: busy ? off(busyReason)
      : slotOf(st, "previous") && (st.phase === "committed" || st.phase === "booted") ? on : off("There is no previous release to return to."),
    cancel: cancelBlocked ? off(cancelBlocked)
      : st.running || (pending && (operation?.kind === "apply" || operation?.kind === "import")) || st.phase === "staged" ? on
        : off("No update is running, interrupted or staged."),
  };
}

// The phase track: what the engine reported, in order. Rolled back is an outcome, not a place on the track.
const trackPhases = ["checking", "downloading", "writing", "staged", "armed", "booted", "committed"];
const trackStops = ["Checking", "Downloading", "Writing", "Staged", "Armed", "Booted", "Committed"];
export function phaseTrack(phase: string): { stops: string[]; current?: number; outcome?: "up_to_date" | "rolled_back" } {
  if (phase === "rolled_back") return { stops: trackStops, outcome: "rolled_back" };
  const at = trackPhases.indexOf(phase);
  if (at < 0) return { stops: trackStops, outcome: "up_to_date" };
  return { stops: trackStops, current: phase === "committed" ? trackStops.length : at };
}

// Keep the operation and last observed phase across reboots so the page announces a commit
// only once and can explain a rollback after reload.
export type AwaitMarker = { op: "activate" | "rollback"; phase: string; since: number; to: string };
const MARKER = "nex.awaitUpdate";
export const RESTART_GIVE_UP_MS = 15 * 60 * 1000;
export const PROBE_MS = 5000;

export function parseAwaitMarker(raw: string | null): AwaitMarker | null {
  if (!raw) return null;
  try {
    const v = JSON.parse(raw);
    if ((v.op === "activate" || v.op === "rollback") && typeof v.phase === "string" && Number.isFinite(v.since)) return { op: v.op, phase: v.phase, since: v.since, to: typeof v.to === "string" ? v.to : "" };
  } catch { /* an unreadable marker is no marker */ }
  return null;
}
function readMarker(): AwaitMarker | null {
  try { return parseAwaitMarker(sessionStorage.getItem(MARKER)); } catch { return null; }
}
function writeMarker(marker: AwaitMarker | null) {
  try { if (marker) sessionStorage.setItem(MARKER, JSON.stringify(marker)); else sessionStorage.removeItem(MARKER); } catch { /* sessionStorage may be unavailable */ }
}

// What the engine's record says about an awaited operation. "restart": armed and nothing wrong, so the host
// has not rebooted yet. An armed record that carries a fault (reboot_failed, arm_incomplete, ...) or a phase
// other than armed ends the wait.
export type AwaitOutcome = "restart" | "booting" | "committed" | "rolled_back" | "failed" | "abandoned";
export function awaitOutcome(status: LocalUpdateStatus): AwaitOutcome {
  switch (status.phase) {
    case "armed": return status.operation?.error || status.failure ? "failed" : "restart";
    case "booted": return "booting";
    case "committed": return "committed";
    case "rolled_back": return "rolled_back";
    default: return "abandoned";
  }
}

// One probe of the restart state machine. network: no answer (or a gateway error): still restarting. session
// (200): the host has not rebooted; the engine's record decides. signed-out (401): the host is back with
// no session, so the page reloads to pick up the bundle of the image that is running.
export type RestartProbe = "network" | "session" | "signed-out";
export type RestartStep = { step: "wait" } | { step: "reload" } | { step: "leave"; outcome: AwaitOutcome };
export function restartStep(probe: RestartProbe, status: LocalUpdateStatus | null): RestartStep {
  if (probe === "signed-out") return { step: "reload" };
  if (probe === "network" || !status) return { step: "wait" };
  const outcome = awaitOutcome(status);
  return outcome === "restart" ? { step: "wait" } : { step: "leave", outcome };
}

export function formatElapsed(ms: number): string {
  const seconds = Math.max(0, Math.floor(ms / 1000));
  if (seconds < 60) return seconds === 1 ? "1 second" : `${seconds} seconds`;
  const minutes = Math.floor(seconds / 60), rest = seconds % 60;
  const m = minutes === 1 ? "1 minute" : `${minutes} minutes`;
  return rest === 0 ? m : `${m} ${rest} ${rest === 1 ? "second" : "seconds"}`;
}
// Whole seconds until a Retry-After deadline, never below zero.
export const secondsLeft = (until: number, now: number) => Math.max(0, Math.ceil((until - now) / 1000));

export function rollbackFloorWords(floor: number): string {
  return floor > 0 ? `This host will not install a release older than sequence ${floor}, so it cannot be taken back past it.` : "No rollback limit is set yet. The next verified update check sets one.";
}
// Guests that are not shut off still hold the reboot back; the host lists them again before it arms.
export function runningVMCount(vms: Pick<VM, "state">[]): number { return vms.filter(v => v.state !== "shut off").length; }
export function vmCountPhrase(n: number): string {
  return n === 0 ? "No virtual machines are running." : n === 1 ? "1 virtual machine is running." : `${n} virtual machines are running.`;
}

const sections: { id: "host" | "channel"; label: string; icon: IconName }[] = [{ id: "host", label: "This host", icon: "system" }, { id: "channel", label: "Update channel", icon: "updates" }];

// The hero card of the Updates page: one sentence about where the host stands and the one primary action
// that follows. No action while the engine works or the host waits to reboot; the bar still offers Cancel.
export function heroState(st: LocalUpdateStatus | null): { title: string; subtitle: string; action: LocalUpdateAction | null } {
  if (!st) return { title: "Reading update state", subtitle: "Waiting for this host to report.", action: null };
  if (interrupted(st)) return { title: "Update interrupted", subtitle: "No update is running. Cancel the interrupted update, then download and stage again. The running release is unchanged.", action: "cancel" };
  const staged = slotOf(st, "staged"), booted = slotOf(st, "booted");
  const to = st.available?.label ?? staged?.label ?? "the new release";
  switch (st.phase) {
    case "checking": return { title: "Checking for updates", subtitle: "Reading the signed release list for this channel.", action: null };
    case "downloading": return { title: `Downloading ${to}`, subtitle: "Nothing changes on the running release.", action: null };
    case "writing": return { title: `Writing ${to}`, subtitle: "The release goes into the unused slot; the next boot is unchanged.", action: null };
    case "staged": return { title: `${staged?.label ?? "The update"} is staged`, subtitle: "The next boot is unchanged until you reboot into it.", action: "activate" };
    case "armed": return st.failure?.code === "reboot_failed"
      ? { title: "The reboot did not start", subtitle: "The update is armed. Try the reboot again.", action: "activate" }
      : { title: "Reboot pending", subtitle: "The update is armed and the host restarts to boot it.", action: null };
    case "booted": return { title: "Waiting for the health check", subtitle: `${booted?.label ?? "The new release"} is running and commits once it is healthy.`, action: null };
    case "rolled_back": return { title: "Rolled back", subtitle: `The host returned to ${booted?.label ?? "its previous release"}.`, action: "check" };
    default:
      if (st.available && (!booted || st.available.sequence > booted.sequence)) return { title: `${st.available.label} is available`, subtitle: "Download and stage keeps the next boot unchanged.", action: "apply" };
      return { title: booted ? `${booted.label} is running` : "Running release not reported", subtitle: st.checked_at ? `No newer release found on the ${channelLabel(st.channel)} channel.` : `Check the ${channelLabel(st.channel)} channel for newer releases.`, action: "check" };
  }
}

const verb: Record<LocalUpdateAction, string> = { check: "Check", apply: "Download and stage", activate: "Reboot into update", rollback: "Roll back", cancel: "Cancel" };
const phaseTone: Record<string, StatusTone> = { idle: "neutral", checking: "info", downloading: "info", writing: "info", staged: "info", armed: "warn", booted: "warn", committed: "ok", rolled_back: "neutral" };
// Plain cause first; the server code goes in a details line.
export const sentence = (text: string) => { const t = text.trim(); return t ? `${t[0].toUpperCase()}${t.slice(1)}${/[.!?]$/.test(t) ? "" : "."}` : t; };
const faultText = (f?: Fault) => f ? `${sentence(f.message)} Details: ${f.code}.` : "";
const releaseSlot = (r?: { label: string; sequence: number; slot?: string }) => r
  ? <><span className="mono nowrap">{r.label}</span> <small className="muted nowrap">sequence {r.sequence}{r.slot ? `, slot ${r.slot}` : ""}</small></>
  : "None";

type Confirm = { action: "activate" | "rollback"; running?: number; unreadable?: boolean; error: string };
type Restart = { op: "activate" | "rollback"; since: number; to: string; answered: boolean };
type Outcome = { kind: "committed" | "rolled_back"; to: string };

export function LocalUpdates({ api, busy }: { api: API; busy: boolean }) {
  const [status, setStatus] = useState<LocalUpdateStatus | null>(null);
  const [error, setError] = useState("");
  const [working, setWorking] = useState<LocalUpdateAction | "">("");
  const [confirm, setConfirm] = useState<Confirm | null>(null);
  const [shutdown, setShutdown] = useState(false);
  const [devAsk, setDevAsk] = useState(false);
  const [restart, setRestartState] = useState<Restart | null>(null);
  const [outcome, setOutcome] = useState<Outcome | null>(null);
  const [throttleUntil, setThrottleUntil] = useState(0);
  const restartRef = useRef<Restart | null>(null);
  const last = useRef<LocalUpdateStatus | null>(null);
  const held = useRef({ id: "", signature: "" });
  const devDecision = useRef<((go: boolean) => void) | null>(null);
  const result = useRef<HTMLDivElement>(null);
  const roving = useRovingFocus();
  const clock = useNow(15000);
  const menu = useRovingFocus("vertical");
  const [section, setSection] = useState<"host" | "channel">("host");

  function setRestart(next: Restart | null) {
    restartRef.current = next; awaiting = next !== null; setRestartState(next);
  }
  function enterRestart(op: "activate" | "rollback", to: string, since = Date.now()) {
    if (restartRef.current) return;
    writeMarker({ op, phase: "armed", since, to });
    setRestart({ op, since, to, answered: true });
    announce("Restarting host. This page checks every 5 seconds and reloads when the host is back.");
  }
  // The page never keeps the awaiting flag past its own life.
  useEffect(() => () => { awaiting = false; }, []);
  useEffect(() => {
    reportUpdateRunning(!!status?.running);
    return () => reportUpdateRunning(false);
  }, [status?.running]);

  // Resume an awaited operation that this tab started before a reload or a visit to another view.
  useEffect(() => {
    const marker = readMarker();
    if (marker) enterRestart(marker.op, marker.to, marker.since);
  }, []);

  // Host-observed outcomes of an awaited operation, once the host answers again.
  function settle(next: LocalUpdateStatus) {
    const marker = readMarker();
    if (!marker) return;
    const result = awaitOutcome(next);
    if (result === "restart") { if (!restartRef.current) enterRestart(marker.op, marker.to, marker.since); return; }
    if (result === "booting") { writeMarker({ ...marker, phase: "booted" }); return; }
    writeMarker(null);
    if (result === "committed") {
      setOutcome({ kind: marker.op === "rollback" ? "rolled_back" : "committed", to: marker.to || slotOf(next, "booted")?.label || "" });
      feedback(marker.op === "rollback" ? "success" : "celebrate");
      toast(marker.op === "rollback" ? { title: "Rolled back", subtitle: "This host runs the earlier release again" } : { title: "Update committed", subtitle: `This host runs ${marker.to || slotOf(next, "booted")?.label || "the new release"}`, icon: "check" });
    } else if (result === "rolled_back") {
      setOutcome({ kind: "rolled_back", to: slotOf(next, "booted")?.label ?? "" });
      feedback("error");
      toast({ title: "Rolled back", subtitle: "The new release failed its health check", icon: "warning" });
    } else feedback("error");
  }

  function applyStatus(next: LocalUpdateStatus) {
    const before = last.current;
    last.current = next;
    setStatus(next); setError("");
    // Sounds follow what the host reports, never the first read of a state that already existed.
    if (before) {
      const stage = ["checking", "downloading", "writing"].indexOf(next.phase);
      if (next.phase !== before.phase) {
        if (stage >= 0) feedback("stage", { stage });
        else if (next.phase === "staged") { feedback("success"); toast({ title: "Update staged", subtitle: "The next boot is unchanged until you reboot into it", icon: "success" }); }
        else if (next.phase === "committed" && !readMarker()) feedback("celebrate");
      }
      if (next.available && next.available.sequence !== before.available?.sequence) { feedback("notify"); toast({ title: "Newer release found", subtitle: next.available.label, icon: "updates" }); }
      if (next.failure && next.failure.code !== before.failure?.code) feedback("error");
    }
    if (!restartRef.current) settle(next);
  }

  async function read() {
    try { applyStatus(await api<LocalUpdateStatus>("updates")); }
    catch (e) {
      const err = e as ApiError;
      // An armed host that stops answering is rebooting.
      if (err.network) {
        const armed = last.current;
        if (armed?.phase === "armed" && !restartRef.current) enterRestart(armed.operation?.kind === "rollback" ? "rollback" : "activate", slotOf(armed, armed.operation?.kind === "rollback" ? "previous" : "staged")?.label ?? "");
        return;
      }
      if (!restartRef.current) setError(err.message || "The request failed.");
    }
  }
  usePolling(read, 5000, !restart);

  async function probe() {
    let kind: RestartProbe;
    try {
      const response = await fetch("/api/local/v1/session", { credentials: "same-origin" });
      kind = response.status === 401 ? "signed-out" : response.ok ? "session" : "network";
    } catch { kind = "network"; }
    let record: LocalUpdateStatus | null = null;
    if (kind === "session") {
      try { record = await api<LocalUpdateStatus>("updates"); }
      catch (e) { if ((e as ApiError).status === 401) kind = "signed-out"; }
    }
    const next = restartStep(kind, record);
    if (next.step === "reload") { location.reload(); return; }
    if (!restartRef.current) return;
    setRestartState({ ...restartRef.current, answered: kind === "session" });
    if (next.step === "leave" && record) { setRestart(null); applyStatus(record); }
  }
  usePolling(probe, PROBE_MS, !!restart);

  const actions = localUpdateActions(status);
  const now = useThrottleClock(throttleUntil);
  const waitLeft = secondsLeft(throttleUntil, now);

  const reasonFor = (action: LocalUpdateAction) => busy ? STALE_REASON
    : working && working !== action ? "Another update request is still running."
      : action === "check" && waitLeft > 0 ? `This host checked a moment ago. Try again in ${waitLeft === 1 ? "1 second" : `${waitLeft} seconds`}.`
        : actions[action].enabled ? undefined : actions[action].why;

  async function run(action: LocalUpdateAction) {
    setError(""); setWorking(action);
    try {
      if (action === "check") {
        applyStatus(await api<LocalUpdateStatus>("updates/check", "POST", {}));
      } else {
        const body: Record<string, unknown> = {};
        if (action === "apply") { body.activate = "stage_only"; body.running_vms = "refuse"; if (status?.available) body.sequence = status.available.sequence; }
        const signature = `${action}:${JSON.stringify(body)}`;
        if (held.current.signature !== signature || !held.current.id) held.current = { id: crypto.randomUUID(), signature };
        body.request_id = held.current.id;
        await api(`updates/${action}`, "POST", body);
        held.current = { id: "", signature: "" };
        await read();
      }
    } catch (e) {
      const err = e as ApiError;
      if (action === "check" && err.status === 429) setThrottleUntil(Date.now() + (err.retryAfter ?? 60) * 1000);
      else { feedback("error"); setError(err.message || "The request failed."); }
    } finally { setWorking(""); }
  }

  async function openConfirm(action: "activate" | "rollback") {
    feedback("armed"); setShutdown(false); setConfirm({ action, error: "" });
    try {
      const vms = await api<VM[]>("vms");
      setConfirm(c => c && { ...c, running: runningVMCount(vms || []) });
    } catch { setConfirm(c => c && { ...c, unreadable: true }); }
  }

  async function confirmRun() {
    if (!confirm) return;
    const { action } = confirm;
    const body: Record<string, unknown> = { running_vms: shutdown ? "shutdown" : "refuse" };
    const signature = `${action}:${JSON.stringify(body)}`;
    if (held.current.signature !== signature || !held.current.id) held.current = { id: crypto.randomUUID(), signature };
    body.request_id = held.current.id;
    setWorking(action);
    try {
      await api(`updates/${action}`, "POST", body);
      held.current = { id: "", signature: "" };
      const to = slotOf(status, action === "activate" ? "staged" : "previous")?.label ?? "";
      setConfirm(null); setOutcome(null); enterRestart(action, to);
    } catch (e) {
      const err = e as ApiError;
      feedback("error");
      const lead = !shutdown && confirm.running && /running/i.test(err.message) ? `${vmCountPhrase(confirm.running)} ` : "";
      const next = err.network ? "This host did not answer, so it is not known whether the request arrived. Repeating it is safe."
        : /running/i.test(err.message) && !shutdown ? "Choose to shut them down gracefully first, or stop them yourself, then try again." : "Nothing was changed. Fix the cause or cancel.";
      setConfirm(c => c && { ...c, error: `${lead}${sentence(err.message)} ${next}` });
    } finally { setWorking(""); }
  }

  // Core writes channel and base URL together. The status reports the configured base URL, empty while the
  // built-in default is in use, so only a reported one is sent back; the picker waits for the status.
  async function writeChannel(channel: string) {
    await api("updates/settings", "PUT", status?.base_url ? { channel, base_url: status.base_url } : { channel });
    await read();
  }
  // Development is a pre-release channel, so it asks first; Stable does not. Cancelling leaves the host as it
  // was and the picker's selection on Development, ready to change again.
  function changeChannel(channel: string) {
    if (channel !== "dev" || status?.channel === "dev") return writeChannel(channel);
    setDevAsk(true);
    return new Promise<void>((resolve, reject) => {
      devDecision.current = go => { setDevAsk(false); if (go) writeChannel(channel).then(resolve, reject); else resolve(); };
    });
  }

  const booted = slotOf(status, "booted"), staged = slotOf(status, "staged"), previous = slotOf(status, "previous");
  const stopped = status && interrupted(status);
  const track = phaseTrack(status?.phase ?? "idle");
  const hero = heroState(status);
  const barButton = (action: LocalUpdateAction, variant: "primary" | "secondary" | "quiet" = action === "cancel" ? "quiet" : "secondary") => <Button key={action} variant={variant}
    pending={working === action} unavailable={reasonFor(action)}
    onClick={() => action === "activate" || action === "rollback" ? void openConfirm(action) : void run(action)}>{verb[action]}</Button>;
  const failure = status?.failure, opError = status?.operation?.error;

  return <div className="section-page dest-updates">
    <div className="section-band">
      <span className="band-icon" aria-hidden="true"><Icon name="updates" size={32} /></span>
      <PageHead title="Software updates">This host's own system image, updated from a signed channel.</PageHead>
    </div>
    <div className="section-body">
      <nav className="section-menu" aria-label="Update sections" {...menu}>
        {sections.map(s => <button key={s.id} type="button" className="menu-row" aria-current={section === s.id ? "page" : undefined} onClick={() => setSection(s.id)}>
          <Icon name={s.icon} size={22} /><span>{s.label}</span></button>)}
      </nav>
      <div className="section-content stack">
        <div ref={result} tabIndex={-1} className="stack">
          {outcome?.kind === "committed" && <Banner tone="info" title={`Updated${outcome.to ? ` to ${outcome.to}` : ""}`} actions={<Button variant="quiet" size="sm" onClick={() => setOutcome(null)}>Dismiss</Button>}>
            The host restarted, booted the new release and it passed its health check.</Banner>}
          {outcome?.kind === "rolled_back" && <Banner tone="info" title={`Rolled back${outcome.to ? ` to ${outcome.to}` : ""}`} actions={<Button variant="quiet" size="sm" onClick={() => setOutcome(null)}>Dismiss</Button>}>
            This host is running the earlier release again. Nothing else changed; its disks and settings are kept.</Banner>}
          {failure && <Banner tone="warning" title={failure.code === "boot_failed" ? "The host returned to the previous release" : "The last update step failed"}>
            {failure.code === "boot_failed" ? "The new release did not pass its health check in three boots. Details: boot_failed." : faultText(failure)}</Banner>}
          {opError && opError.code !== failure?.code && <Banner tone="error" title="The last update operation failed">{faultText(opError)} Check again when ready; nothing changed on the running release.</Banner>}
          {error && <Banner tone="error">{error}</Banner>}
        </div>
        {restart ? <RestartPanel restart={restart} /> : <>
          <section className={`hero-card hero-${status?.phase ?? "unknown"}`} aria-label="Update status">
            <span className="hero-icon" aria-hidden="true"><Icon name="updates" size={36} /></span>
            <div className="hero-text"><h2>{hero.title}</h2><p>{hero.subtitle}</p></div>
            {hero.action && barButton(hero.action, "primary")}
          </section>
          {section === "host" ? <div className="card-grid">
            <Tile as="section" className="card stack">
              <div className="section-head"><h2>This host</h2>{status && <StatusBadge tone={stopped ? "warn" : phaseTone[status.phase] ?? "neutral"}>{stopped ? "Interrupted" : localPhaseLabel(status.phase)}</StatusBadge>}</div>
              <dl className="kv">
                <div><dt>Running</dt><dd>{releaseSlot(booted)}</dd></div>
                <div><dt>Newer release</dt><dd>{!status ? "Not reported yet" : status.available ? releaseSlot(status.available) : "None found"}</dd></div>
                <div><dt>Staged</dt><dd>{releaseSlot(staged)}</dd></div>
                <div><dt>Previous</dt><dd>{releaseSlot(previous)}</dd></div>
                <div><dt>Last checked</dt><dd>{status?.checked_at ? <time dateTime={status.checked_at}>{formatAge(Date.parse(status.checked_at), clock)}</time> : "Never"}</dd></div>
                <div><dt>Update channel</dt><dd>{status ? channelLabel(status.channel) : "Not reported yet"}</dd></div>
              </dl>
              <p className="note">{status ? rollbackFloorWords(status.rollback_floor) : "Waiting for this host to report its update state."}</p>
            </Tile>
            <Tile as="section" className="card stack">
              <div className="section-head"><h2>Progress</h2></div>
              {stopped ? <p><StatusBadge tone="warn" icon="warning">Interrupted</StatusBadge> Last recorded step: {localPhaseLabel(status?.phase ?? "")}. No update is running.</p>
                : track.outcome === "rolled_back" ? <p><StatusBadge tone="neutral" icon="info">Rolled back</StatusBadge> The host returned to its previous release.</p>
                : track.outcome === "up_to_date" ? <p className="muted">No update is in progress.</p>
                  : <ProgressTrack label="Update progress" stops={track.stops} current={track.current} value={status?.running ? undefined : (track.current ?? 0) / track.stops.length * 100} />}
              <p className="note">Staging never changes the next boot. A release that fails its health check is replaced by the previous one automatically.</p>
            </Tile>
          </div> : <Tile as="section" className="card stack">
            <div className="section-head"><h2>Update channel</h2></div>
            <ChannelPicker current={status?.channel} disabled={busy || !!working || !status || status.running} apply={changeChannel} />
          </Tile>}
          <div className="action-bar" role="group" aria-label="Update actions" {...roving}>
            {(["check", "apply", "activate", "rollback", "cancel"] as const).filter(a => a !== hero.action).map(a => barButton(a))}
          </div>
        </>}
      </div>
    </div>
    {confirm && <Sheet title={confirm.action === "activate" ? "Reboot into the staged update?" : "Roll back this host?"} label={`Confirm ${verb[confirm.action]}`}
      onClose={() => setConfirm(null)} returnFocus={() => result.current}>
      <div className="consequence">
        <strong>{confirm.running !== undefined ? vmCountPhrase(confirm.running) : confirm.unreadable ? "This host's virtual machines could not be read." : "Reading virtual machines."}</strong>
        <span>The host restarts right away and this page waits for it. {confirm.action === "activate" ? "It gets three boots; if the new release does not pass its health check it returns to the previous release by itself." : "It boots the previous release, which keeps your disks and settings."}</span>
        <span>The host refuses to reboot while a guest runs unless you choose a graceful shutdown below.</span>
      </div>
      {confirm.error && <Banner tone="error">{confirm.error}</Banner>}
      <label className="check"><input type="checkbox" checked={shutdown} onChange={e => setShutdown(e.target.checked)} /> Shut down running virtual machines gracefully first</label>
      <div className="actions end">
        <Button onClick={() => setConfirm(null)} sound="back">Cancel</Button>
        <Button variant="primary" pending={working === confirm.action} unavailable={busy ? STALE_REASON : actions[confirm.action].enabled ? undefined : actions[confirm.action].why} onClick={() => void confirmRun()}>{verb[confirm.action]}</Button>
      </div>
    </Sheet>}
    {devAsk && <Sheet title="Switch to the Development channel?" label="Confirm Development channel" onClose={() => devDecision.current?.(false)} returnFocus={() => result.current}>
      <div className="consequence">
        <span>Development builds are pre-releases of the next stable release and get less testing.</span>
        <span>Nothing changes until this host checks. Moving back to Stable offers nothing until Stable publishes a newer release than the one this host runs.</span>
      </div>
      <div className="actions end">
        <Button onClick={() => devDecision.current?.(false)} sound="back">Cancel</Button>
        <Button variant="primary" onClick={() => devDecision.current?.(true)}>Switch to Development</Button>
      </div>
    </Sheet>}
  </div>;
}

// A one-second clock that only runs while a Retry-After deadline is ahead.
function useThrottleClock(until: number): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    setNow(Date.now());
    if (until <= Date.now()) return;
    const timer = window.setInterval(() => { setNow(Date.now()); if (Date.now() >= until) window.clearInterval(timer); }, 1000);
    return () => window.clearInterval(timer);
  }, [until]);
  return now;
}

function RestartPanel({ restart }: { restart: Restart }) {
  const now = useNow(1000);
  const elapsed = now - restart.since;
  return <Tile as="section" dest="updates" hero className="stack" aria-label="Restarting host">
    <div className="section-head"><h2>Restarting host</h2><StatusBadge tone="info" icon="clock">Waiting {formatElapsed(elapsed)}</StatusBadge></div>
    <ProgressTrack label="Restarting host" current={restart.answered ? 1 : 0} />
    <p>{restart.op === "activate" ? <>This host is restarting into {restart.to ? <span className="mono nowrap">{restart.to}</span> : "the staged release"}.</> : <>This host is restarting into {restart.to ? <span className="mono nowrap">{restart.to}</span> : "the previous release"}.</>} This page has been waiting {formatElapsed(elapsed)}.</p>
    <p className="note">The host gets three boot attempts. If the release it boots does not pass its health check, it goes back to the one it ran before, by itself. You do not need to do anything.</p>
    <p className="note">{restart.answered ? "The host is still answering, so it has not restarted yet. This page keeps checking." : "No answer yet, which is normal while the host restarts."} It checks every {PROBE_MS / 1000} seconds and reloads when the host is back, then asks you to sign in.</p>
    {elapsed >= RESTART_GIVE_UP_MS && <Banner tone="warning" title="This host has not answered for 15 minutes">Check its console on the host itself, with a screen and keyboard or its management console. This page keeps checking.</Banner>}
  </Tile>;
}
