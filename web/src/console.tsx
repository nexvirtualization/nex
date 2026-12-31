// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useId, useRef, useState } from "react";
import RFB from "@novnc/novnc";
import { IconChevronDown, IconConsole, IconCopy, IconFullScreen, IconKey, IconRefresh, IconSnapshot } from "./icons";
import "./console.css";

// The console connects and retries while visible and eligible, then disconnects when hidden.
// Each attempt calls `open` to authenticate and obtain a WebSocket URL.
// The host's guest report controls paste and resize availability. Typing works without it.
export type Guest = { agent: string; os?: string; os_id?: string; hostname?: string; addresses?: { interface: string; address: string }[] | null; clipboard: string; resize: boolean; media?: string };
// A VM can hold more than one CD drive, so a drivers disc sits beside the install disc. Each
// drive is one control group in the toolbar, named by its `label`; a host that reports a single
// drive keeps exactly the controls it had, labelled CD/DVD, with no drive choice to make.
export type ConsoleDrive = { drive: "install" | "drivers"; label: string; currentID?: string; currentName?: string; onInsert: (id: string) => void; onEject: () => void };
export type ConsoleMedia = { drives: ConsoleDrive[]; options: { id: string; name: string }[]; busy?: boolean; note?: string };
type Props = { name: string; open: () => Promise<string>; disabled?: string; guest?: Guest | null; popout?: string; media?: ConsoleMedia };
type Phase = "idle" | "connecting" | "connected" | "closed";
type View = "fit" | "actual" | "remote";
type Prefs = { view: View };
const retryDelay = 5000;
const prefsKey = "nex-console-prefs";
const fromVMLimit = 65536;
const defaultPrefs: Prefs = { view: "fit" };

// X11 keysyms (noVNC sends the matching QEMU scancode when a KeyboardEvent code is given).
const K = { ctrl: [0xffe3, "ControlLeft"], alt: [0xffe9, "AltLeft"], super: [0xffeb, "MetaLeft"], tab: [0xff09, "Tab"], esc: [0xff1b, "Escape"], del: [0xffff, "Delete"], f: (n: number): Key => [0xffbd + n, `F${n}`] } as const;
type Key = readonly [number, string];
const keyCombos: { label: string; keys: Key[] }[] = [
  ...[1, 2, 3, 4, 5, 6].map(n => ({ label: `Ctrl+Alt+F${n}`, keys: [K.ctrl, K.alt, K.f(n)] })),
  { label: "Ctrl+Alt+F7", keys: [K.ctrl, K.alt, K.f(7)] },
  { label: "Ctrl+C", keys: [K.ctrl, [0x63, "KeyC"] as Key] }, // interrupt
  { label: "Alt+Tab", keys: [K.alt, K.tab] },
  { label: "Alt+F4", keys: [K.alt, K.f(4)] },
  { label: "Ctrl+Esc", keys: [K.ctrl, K.esc] },
  { label: "Windows / Super key", keys: [K.super] },
  { label: "Escape", keys: [K.esc] },
];

function loadPrefs(): Prefs {
  try {
    const value = JSON.parse(localStorage.getItem(prefsKey) || "{}");
    return { view: ["fit", "actual", "remote"].includes(value.view) ? value.view : "fit" };
  } catch { return defaultPrefs; }
}

// A guest that paints its own pointer into the screen (Windows on the VirtIO display) sends
// noVNC no cursor shape, so the only pointer is the guest's, one round trip behind the mouse.
// noVNC then shows its dot cursor at the local mouse position; this replaces its stark 3 × 3
// dot with a small glass bead: translucent body, bright rim, highlight and a soft shadow.
function glassDot(size = 13, radius = 3.5) {
  const rgbaPixels = new Uint8Array(size * size * 4);
  const c = (size - 1) / 2;
  for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
    const d = Math.hypot(x - c, y - c);
    const body = Math.min(1, Math.max(0, radius + 0.5 - d));
    const rim = body * Math.max(0, 1 - Math.abs(radius - 0.5 - d) / 0.8);
    const shine = body * Math.max(0, 1 - Math.hypot(x - c + 1.1, y - c + 1.1) / 1.4);
    const white = Math.min(1, 0.22 * body + 0.75 * rim + 0.75 * shine);
    const shadow = (1 - body) * Math.max(0, 1 - (d - radius) / 2) * 0.45;
    const alpha = white + shadow * (1 - white);
    const i = (y * size + x) * 4;
    rgbaPixels.fill(alpha ? Math.round((255 * white) / alpha) : 0, i, i + 3);
    rgbaPixels[i + 3] = Math.round(255 * alpha);
  }
  return { rgbaPixels, w: size, h: size, hotx: c, hoty: c };
}
RFB.cursors = { ...RFB.cursors, dot: glassDot() };
// keysym for typing one character: Latin-1 maps directly, everything else uses the Unicode keysym range.
const keysym = (ch: string) => { const cp = ch.codePointAt(0) || 0; return cp === 10 ? 0xff0d : cp === 9 ? 0xff09 : cp < 0x100 ? cp : 0x01000000 | cp; };

// Windows guests read the scancode noVNC derives from KeyboardEvent.code and the modifier state.
// Send Shift explicitly for capitals and shifted symbols on Nex's US keyboard layout.
// Characters outside that layout fall back to a bare keysym.
const shiftKey: Key = [0xffe1, "ShiftLeft"];
// [unshifted character, shifted character, KeyboardEvent code] for each printable US key.
const usKeys: readonly (readonly [string, string, string])[] = [
  ["`", "~", "Backquote"], ["1", "!", "Digit1"], ["2", "@", "Digit2"], ["3", "#", "Digit3"], ["4", "$", "Digit4"],
  ["5", "%", "Digit5"], ["6", "^", "Digit6"], ["7", "&", "Digit7"], ["8", "*", "Digit8"], ["9", "(", "Digit9"],
  ["0", ")", "Digit0"], ["-", "_", "Minus"], ["=", "+", "Equal"], ["[", "{", "BracketLeft"], ["]", "}", "BracketRight"],
  ["\\", "|", "Backslash"], [";", ":", "Semicolon"], ["'", "\"", "Quote"], [",", "<", "Comma"], [".", ">", "Period"],
  ["/", "?", "Slash"], [" ", " ", "Space"], ["\n", "\n", "Enter"], ["\t", "\t", "Tab"],
];
const usLayout = new Map<string, { code: string; shift: boolean }>();
for (const [plain, shifted, code] of usKeys) {
  usLayout.set(plain, { code, shift: false });
  if (shifted !== plain) usLayout.set(shifted, { code, shift: true });
}
for (let i = 0; i < 26; i++) {
  const code = `Key${String.fromCharCode(0x41 + i)}`;
  usLayout.set(String.fromCharCode(0x61 + i), { code, shift: false });
  usLayout.set(String.fromCharCode(0x41 + i), { code, shift: true });
}
// typedKey is the key a US keyboard presses for one character: its X11 keysym, the physical
// KeyboardEvent code noVNC turns into a QEMU scancode, and whether Shift is held for it.
export function typedKey(ch: string): { sym: number; code: string | null; shift: boolean } {
  const at = usLayout.get(ch);
  return { sym: keysym(ch), code: at ? at.code : null, shift: Boolean(at && at.shift) };
}
// typedEvents is the exact sendKey(keysym, code, down) sequence for one character: Shift is
// pressed around the key whenever the character needs it, and released again straight after.
export function typedEvents(ch: string): [number, string | null, boolean][] {
  const { sym, code, shift } = typedKey(ch);
  const press: [number, string | null, boolean][] = [[sym, code, true], [sym, code, false]];
  return shift ? [[shiftKey[0], shiftKey[1], true], ...press, [shiftKey[0], shiftKey[1], false]] : press;
}

// Paste into VM only places text on the guest clipboard, which reaches nothing until the guest
// runs its vdagent; the host reporting it not ready rules the paste out, no report does not.
export function canPasteToGuest(guest?: Guest | null) {
  return !guest || guest.clipboard === "ready";
}

export function Console({ name, open, disabled, guest, popout, media }: Props) {
  const [toolbarOpen, setToolbarOpen] = useState(true);
  const toolbarID = useId();
  const section = useRef<HTMLElement>(null);
  const screen = useRef<HTMLDivElement>(null);
  const rfb = useRef<RFB | null>(null);
  const [phase, setPhase] = useState<Phase>("idle");
  const [detail, setDetail] = useState("");
  const [prefs, setPrefs] = useState<Prefs>(loadPrefs);
  const [viewOnly, setViewOnly] = useState(false);
  const readOnly = useRef(false); // mirrors viewOnly for reconnects, which must not restore input silently
  const [clipboardOpen, setClipboardOpen] = useState(false);
  const [text, setText] = useState("");
  const [fromVM, setFromVM] = useState("");
  const [clipNote, setClipNote] = useState("");
  const [typing, setTyping] = useState(0); // characters left to type; 0 when idle
  const [focus, setFocus] = useState(false);
  const busy = useRef(false);
  const mounted = useRef(true);
  const retry = useRef<number | undefined>(undefined);
  // noVNC reports every server-initiated close as clean; only a disconnect this page asked for is.
  const wanted = useRef(false);
  const stop = () => { wanted.current = true; window.clearTimeout(retry.current); rfb.current?.disconnect(); rfb.current = null; };
  useEffect(() => () => { mounted.current = false; stop(); }, []);
  // Focus mode hides the Controller chrome around the console. Escape leaves it, except while the
  // guest display has the keyboard: there Escape belongs to the guest.
  useEffect(() => {
    document.body.classList.toggle("console-focus", focus);
    if (!focus) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape" && !screen.current?.contains(document.activeElement)) setFocus(false); };
    document.addEventListener("keydown", onKey);
    return () => { document.body.classList.remove("console-focus"); document.removeEventListener("keydown", onKey); };
  }, [focus]);
  // Resize requires a guest report confirming a VirtIO display and a running agent.
  // Without one (host-local or before the first report), a saved "remote" view falls back to fit.
  const resize = Boolean(guest && guest.resize);
  const effective = (p: Prefs): View => (p.view === "remote" && !resize ? "fit" : p.view);
  function apply(client: RFB, p: Prefs) {
    const view = effective(p);
    client.scaleViewport = view === "fit";
    client.clipViewport = false;
    client.resizeSession = view === "remote";
    client.viewOnly = readOnly.current;
  }
  async function connect() {
    if (busy.current || !screen.current || !mounted.current) return;
    busy.current = true; setDetail(""); setPhase("connecting");
    try {
      const url = await open();
      if (!mounted.current) return;
      stop();
      wanted.current = false;
      const client = new RFB(screen.current, url, { shared: true });
      client.background = "#000";
      client.showDotCursor = true;
      apply(client, loadPrefs());
      client.addEventListener("connect", () => {
        setPhase("connected"); setDetail(""); client.focus({ preventScroll: true });
        // noVNC can receive ServerInit while React is still laying out a newly selected tab.
        // Reset its initial 0 × 0 autoscale after paint, then restore the chosen view.
        requestAnimationFrame(() => {
          if (rfb.current !== client) return;
          client.scaleViewport = false;
          requestAnimationFrame(() => { if (rfb.current === client) apply(client, loadPrefs()); });
        });
      });
      client.addEventListener("disconnect", () => {
        if (rfb.current === client) rfb.current = null;
        setPhase("closed");
        if (wanted.current || !mounted.current) return;
        setDetail("Console connection ended unexpectedly. Reconnecting…");
        retry.current = window.setTimeout(() => void connect(), retryDelay);
      });
      client.addEventListener("securityfailure", e => setDetail(`Console refused: ${(e as CustomEvent<{ reason?: string }>).detail?.reason || "security failure"}`));
      client.addEventListener("credentialsrequired", () => { setDetail("The VM display asks for credentials, which Nex consoles do not use."); stop(); });
      client.addEventListener("clipboard", e => {
        // Guest-controlled text is only shown; it reaches the operator's clipboard through Copy.
        setFromVM(((e as CustomEvent<{ text: string }>).detail?.text ?? "").slice(0, fromVMLimit));
        setClipNote("Text copied inside the VM is shown below; select Copy to place it on your clipboard.");
      });
      rfb.current = client;
    } catch (e) {
      setPhase("closed");
      setDetail(`${(e as Error).message || "Console could not be opened."} Retrying…`);
      if (mounted.current) retry.current = window.setTimeout(() => void connect(), retryDelay);
    } finally { busy.current = false; }
  }
  // Connect when shown and whenever the VM becomes eligible again; detach while it is not.
  useEffect(() => {
    if (disabled) { stop(); setPhase("idle"); setDetail(""); return; }
    void connect();
  }, [disabled]);
  function update(next: Partial<Prefs>) {
    const p = { ...prefs, ...next };
    setPrefs(p);
    try { localStorage.setItem(prefsKey, JSON.stringify(p)); } catch {}
    if (rfb.current) apply(rfb.current, p);
  }
  function toggleViewOnly(value: boolean) {
    readOnly.current = value;
    setViewOnly(value);
    if (rfb.current) rfb.current.viewOnly = value;
  }
  function sendCombo(keys: Key[]) {
    const client = rfb.current;
    if (!client) return;
    keys.forEach(([sym, code]) => client.sendKey(sym, code, true));
    [...keys].reverse().forEach(([sym, code]) => client.sendKey(sym, code, false));
    client.focus({ preventScroll: true });
  }
  async function readClipboard() {
    try {
      const value = await navigator.clipboard.readText();
      setText(value);
      setClipNote(value ? "Your clipboard text is ready to send." : "Your clipboard has no text.");
    } catch { setClipNote("The browser did not allow reading your clipboard; paste into the text box instead."); }
  }
  function pasteToVM() {
    if (!rfb.current || !text) return;
    rfb.current.clipboardPasteFrom(text);
    setClipNote(guest ? "Sent to the VM clipboard; press Ctrl+V in the VM to paste it." : "Sent to the VM clipboard; it only arrives when the guest tools (qemu-guest-agent and spice-vdagent) run in the guest. Press Ctrl+V in the VM to paste it.");
    rfb.current.focus({ preventScroll: true });
  }
  // typeToVM sends text as keystrokes, which works in any guest, including installers and
  // text consoles. QEMU queues key events with a small delay, so pacing keeps order intact.
  async function typeToVM() {
    const client = rfb.current;
    if (!client || !text || typing) return;
    const chars = Array.from(text.replace(/\r\n?/g, "\n"));
    setClipNote("");
    for (let i = 0; i < chars.length; i++) {
      if (rfb.current !== client) break;
      setTyping(chars.length - i);
      for (const [sym, code, down] of typedEvents(chars[i])) client.sendKey(sym, code, down);
      await new Promise(r => setTimeout(r, 25));
    }
    setTyping(0);
    client.focus({ preventScroll: true });
  }
  function copyFromVM() {
    navigator.clipboard?.writeText(fromVM).then(() => setClipNote("Copied to your clipboard."), () => setClipNote("The browser did not allow writing your clipboard; select the text and copy it."));
  }
  function screenshot() {
    rfb.current?.toBlob(blob => {
      if (!blob) return;
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `${name}-${new Date().toISOString().replace(/[:.]/g, "-")}.png`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    }, "image/png");
  }
  const live = phase === "connected";
  const view = effective(prefs);
  const connectionTone = live ? "ok" : phase === "connecting" ? "info" : "warn";
  const connectionLabel = live ? "Connected" : phase === "connecting" ? "Connecting" : phase === "closed" ? "Disconnected" : "Not connected";
  const connectionBadge = <span className={`badge ${connectionTone}`}>{connectionLabel}</span>;
  const clipboardHint = !guest ? "Clipboard readiness is unknown for this VM; sending works when spice-vdagent runs in the guest."
    : guest.clipboard === "ready" ? "Guest clipboard is ready: Paste into VM puts the text on the guest clipboard for Ctrl+V, and VM copies appear here. A Linux guest on a Wayland desktop may not take clipboard text; use Type into VM there."
    : guest.clipboard === "waiting" ? "The VM has a clipboard channel but the guest is not running both qemu-guest-agent and spice-vdagent. Install the guest tools, or use Type into VM."
    : "This VM was created before console clipboard support. Recreate it to gain a clipboard channel, or use Type into VM.";
  // One control group per CD drive; with a single drive there is no drive to choose, so the
  // controls are the ones this toolbar has always shown.
  const drives = media ? media.drives : [];
  const mediaOptions = media ? media.options : [];
  const mediaBusy = Boolean(media && media.busy);
  const oneDrive = drives.length === 1;
  return <section ref={section} className={`panel console${toolbarOpen ? "" : " console-collapsed"}`} aria-label={`Console for ${name}`}>
    <div id={toolbarID} className="console-controls" hidden={!toolbarOpen}>
    <div className="section-heading"><h2>Console</h2>{connectionBadge}</div>
    <div className="console-toolbar" role="toolbar" aria-label="Console controls">
      <span className="console-group">
      <button disabled={!live} onClick={() => rfb.current?.focus({ preventScroll: true })}><IconConsole size={16} />Focus console</button>
      <button disabled={!live || viewOnly} onClick={() => rfb.current?.sendCtrlAltDel()}><IconKey size={16} />Send Ctrl+Alt+Del</button>
      <select aria-label="Send key combination" disabled={!live || viewOnly} value="" onChange={e => { const combo = keyCombos[Number(e.target.value)]; if (combo) sendCombo(combo.keys); }}>
        <option value="">Send key…</option>
        {keyCombos.map((combo, i) => <option key={combo.label} value={i}>{combo.label}</option>)}
      </select>
      <button disabled={!live} aria-pressed={clipboardOpen} onClick={() => setClipboardOpen(v => !v)}><IconCopy size={16} />Clipboard</button>
      </span>
      {drives.length > 0 && <span className="console-group">{drives.map(drive => {
        // With one drive there is nothing to tell apart, so it keeps the name the toolbar has
        // always used; the caller's label names a drive only when the operator has a choice.
        const label = oneDrive ? "CD/DVD" : drive.label || (drive.drive === "drivers" ? "Driver disc" : "Install media");
        return <span key={drive.drive} className="console-drive">
          <label className="console-option">{label}
            <select aria-label={oneDrive ? "Attach ISO" : `Attach ISO to ${label}`} disabled={mediaBusy || !mediaOptions.length} value="" onChange={e => { if (e.target.value) drive.onInsert(e.target.value); }}>
              <option value="">{drive.currentName ? drive.currentName : "Empty"}</option>
              {mediaOptions.map(o => <option key={o.id} value={o.id}>{o.name}</option>)}
            </select>
          </label>
          <button type="button" className="console-eject" aria-label={oneDrive ? undefined : `Eject ${label}`} disabled={mediaBusy || !drive.currentID} onClick={() => drive.onEject()}>Eject</button>
        </span>;
      })}</span>}
      <span className="console-group">
      <label className="console-option">View
        <select aria-label="Display scaling" value={view} onChange={e => update({ view: e.target.value as View })}>
          <option value="fit">Fit to window</option>
          <option value="actual">Actual size</option>
          {/* Shown but disabled where no guest reports the capability: the option is a guest
              capability, and silently ignoring the request looked like a fault. */}
          <option value="remote" disabled={!resize}>Resize guest to window{resize ? "" : guest ? " (guest cannot resize)" : " (no guest report)"}</option>
        </select>
      </label>
      <label className="console-option"><input type="checkbox" checked={viewOnly} onChange={e => toggleViewOnly(e.target.checked)} /> View only</label>
      <button disabled={!live} onClick={screenshot}><IconSnapshot size={16} />Screenshot</button>
      <button disabled={Boolean(disabled) || phase === "connecting"} onClick={() => { stop(); void connect(); }}><IconRefresh size={16} />Reconnect</button>
      <button onClick={() => (document.fullscreenElement ? document.exitFullscreen() : section.current?.requestFullscreen?.())}><IconFullScreen size={16} />Full screen</button>
      <button aria-pressed={focus} onClick={() => setFocus(v => !v)}><IconFullScreen size={16} />{focus ? "Leave focus mode" : "Focus mode"}</button>
      </span>
      {popout && <a className="console-popout" href={popout} target="_blank" rel="noopener">Open in new window</a>}
    </div>
    {/* Two columns where there is room: the clipboard is a toolbar panel above the display,
        and a tall stack of it leaves only a strip of the guest visible. */}
    {clipboardOpen && <div className="console-clipboard" aria-label="Console clipboard">
      <p className="help console-clip-wide">{clipboardHint}</p>
      <div className="console-clip-column">
        <label>Text to send to the VM<textarea rows={3} value={text} onChange={e => setText(e.target.value)} spellCheck={false} /></label>
        <div className="actions">
          <button type="button" onClick={() => void readClipboard()}>Read my clipboard</button>
          <button type="button" disabled={!live || !text || viewOnly || !canPasteToGuest(guest)} onClick={pasteToVM}>Paste into VM</button>
          <button type="button" disabled={!live || !text || viewOnly || typing > 0} onClick={() => void typeToVM()}>{typing ? `Typing… ${typing} left` : "Type into VM"}</button>
        </div>
      </div>
      <div className="console-clip-column">
        <label>Latest text copied inside the VM<textarea rows={3} value={fromVM} readOnly spellCheck={false} /></label>
        <div className="actions"><button type="button" disabled={!fromVM} onClick={copyFromVM}>Copy</button></div>
      </div>
      {clipNote && <p className="help console-clip-wide" role="status">{clipNote}</p>}
    </div>}
    </div>
    {(media?.note || disabled || detail) && <p className="console-status banner warn" role="status">{[media?.note, disabled, detail].filter(Boolean).join(" ")}</p>}
    <div className="console-toolbar-edge">
      <button type="button" className="console-toolbar-toggle" aria-expanded={toolbarOpen} aria-controls={toolbarID} aria-label={toolbarOpen ? "Hide console toolbar" : "Show console toolbar"} title={toolbarOpen ? "Hide console toolbar" : "Show console toolbar"} onClick={() => setToolbarOpen(v => !v)}>
        <span className="console-toggle-icon" aria-hidden="true"><IconChevronDown size={14} /></span>
      </button>
      {!toolbarOpen && connectionBadge}
    </div>
    <div ref={screen} className="console-screen" data-phase={phase} data-view={view} tabIndex={-1} />
    <p hidden={!toolbarOpen} className="panel-note">Click the screen or use Focus console to type into the VM; keys then go to the guest, not this page. {view === "remote" ? "The guest is asked to match this window's size." : view === "actual" ? "Scroll to reach the rest of a large display." : "The display is scaled to fit this panel."}{resize ? "" : guest ? " Resize guest to window is unavailable: this guest has not reported that it can change its resolution. Install the guest tools, which include the display driver and the agent that applies it." : " Resize guest to window is unavailable: no guest report says this display can be resized."}</p>
  </section>;
}
