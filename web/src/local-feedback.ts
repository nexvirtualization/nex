// SPDX-License-Identifier: AGPL-3.0-only
import { useSyncExternalStore } from "react";

// Each input event can trigger synthesised Web Audio and a Web Animation on the target.
// All information must remain available as text. Preferences apply only to this browser,
// which starts silent if it can't read localStorage.
export type FeedbackEvent = "tick" | "press" | "back" | "step" | "toggle" | "blocked" | "error" | "success" | "celebrate" | "notify" | "armed" | "power-start" | "power-stop" | "power-force" | "stage";
// step: wizard step index from 0 (base note D5, E5, F#5, A5; larger values use the top one).
// stage: stage ordinal from 0, climbing the pentatonic D5 E5 F#5 A5 B5 D6 (larger values stay on D6).
export type FeedbackOptions = { target?: Element | null; step?: number; stage?: number };

/* Feedback rules exported for tests */

// Only a pointer press or a key other than Escape counts as the gesture that may start audio.
export function isGesture(type: string, key?: string): boolean {
  return type === "pointerdown" || (type === "keydown" && key !== "Escape");
}

const WINDOW_MS = 80, TICK_GAP_MS = 45;
const rank = (event: FeedbackEvent) => event === "error" || event === "celebrate" ? 2 : 1; // error and celebrate win the window
export type Verdict = "play" | "preempt" | "drop";
// Decides which sounds may start. Ticks only obey a 45 ms rate limit and never touch the window. Any other
// sound opens an 80 ms window in which nothing else may start, except that error and celebrate cut in
// over a lower-ranked sound ("preempt"); between those two the first one stays.
export function createArbiter(): { admit(event: FeedbackEvent, now: number): Verdict } {
  let lastTick = -Infinity, lastStart = -Infinity, lastRank = 0;
  return {
    admit(event, now) {
      if (event === "tick") {
        if (now - lastTick < TICK_GAP_MS) return "drop";
        lastTick = now; return "play";
      }
      const r = rank(event);
      const inWindow = now - lastStart < WINDOW_MS;
      if (inWindow && r <= lastRank) return "drop";
      lastStart = now; lastRank = r;
      return inWindow ? "preempt" : "play";
    },
  };
}

// One oscillator: a note (or a glide from `from` to `to` over `glide` seconds) with a short attack and an
// exponential decay to silence at `at + dur`. Seconds and hertz. Only sine and triangle are ever used.
export type Tone = { wave: "sine" | "triangle"; at: number; dur: number; from: number; to?: number; glide?: number; peak: number; cutoff?: number };

const semitone: Record<string, number> = { C: 0, D: 2, E: 4, F: 5, G: 7, A: 9, B: 11 };
// "F#5" -> hertz, equal temperament, A4 = 440. "#" raises and "b" lowers by one semitone.
export function note(name: string): number {
  const m = /^([A-G])([#b]?)(-?\d)$/.exec(name);
  if (!m) throw new Error(`bad note ${name}`);
  const midi = (Number(m[3]) + 1) * 12 + semitone[m[1]] + (m[2] === "#" ? 1 : m[2] === "b" ? -1 : 0);
  return 440 * 2 ** ((midi - 69) / 12);
}

const tone = (wave: Tone["wave"], at: number, dur: number, from: string | number, peak: number, extra: Partial<Tone> = {}): Tone =>
  ({ wave, at, dur, from: typeof from === "string" ? note(from) : from, peak, ...extra });
const stepBase = ["D5", "E5", "F#5", "A5"], stageScale = ["D5", "E5", "F#5", "A5", "B5", "D6"];
const clampIndex = (n: number | undefined, max: number) => Math.min(max, Math.max(0, Math.round(n ?? 0)));

// The palette. Tonal centre D major pentatonic: rising = forward, falling = back, a low double pulse =
// "can't", an open dyad = "careful", a resolved triad = "done". `on` is the new state of a toggle.
export function recipe(event: FeedbackEvent, opts: FeedbackOptions & { on?: boolean } = {}, rand: () => number = Math.random): Tone[] {
  switch (event) {
    case "tick": {
      const m = 2 ** (((rand() * 2 - 1) * 12) / 1200); // +-12 cents so repeated ticks do not machine-gun
      // The glide is the click; a 12 ms low sine "tock" under its first moments gives it a tactile body.
      return [tone("sine", 0, 0.035, note("B6") * m, 0.04, { to: note("G6") * m, glide: 0.015 }), tone("sine", 0, 0.012, note("G5") * m, 0.03)];
    }
    // A select: a 6 ms falling click, then the rising blip.
    case "press": return [tone("triangle", 0, 0.07, "G5", 0.08, { to: note("A5"), glide: 0.04 }), tone("sine", 0, 0.05, "A6", 0.02), tone("sine", 0, 0.008, note("A6") * 1.5, 0.04, { to: note("A6"), glide: 0.006 })];
    case "back": return [tone("triangle", 0, 0.09, "E5", 0.08, { to: note("C#5") })];
    case "step": {
      const base = note(stepBase[clampIndex(opts.step, 3)]);
      return [tone("triangle", 0, 0.045, base, 0.08), tone("triangle", 0.04, 0.045, base * 2 ** (7 / 12), 0.08)];
    }
    case "toggle": {
      const [a, b] = opts.on === false ? ["A5", "F#5"] : ["F#5", "A5"];
      return [tone("triangle", 0, 0.09, a, 0.08, { to: note(b), glide: 0.06 })];
    }
    case "blocked": return [tone("triangle", 0, 0.05, "F#3", 0.1, { cutoff: 700 }), tone("triangle", 0.08, 0.05, "F#3", 0.1, { cutoff: 700 })];
    case "error": return [tone("triangle", 0, 0.21, "E4", 0.1, { to: note("D#4"), glide: 0.15 })];
    case "success": return [tone("triangle", 0, 0.12, "D5", 0.09), tone("triangle", 0.07, 0.12, "F#5", 0.09), tone("triangle", 0.14, 0.12, "A5", 0.09)];
    case "celebrate": return [
      tone("triangle", 0, 0.2, "D5", 0.09), tone("triangle", 0.11, 0.2, "F#5", 0.09), tone("triangle", 0.22, 0.2, "A5", 0.09), tone("triangle", 0.33, 0.49, "D6", 0.09),
      tone("sine", 0.33, 0.49, "D7", 0.02), tone("sine", 0.33, 0.49, note("D7") * 1.003, 0.02), // two close partials beat slowly: the soft shimmer
    ];
    case "notify": return [
      tone("sine", 0, 0.05, "B5", 0.05),
      tone("sine", 0.06, 0.32, "E6", 0.06), tone("sine", 0.06, 0.18, note("E6") * 2.76, 0.015), // an inharmonic partial makes it bell-like
    ];
    case "armed": return [tone("triangle", 0, 0.32, "D5", 0.06), tone("triangle", 0, 0.32, "G5", 0.06)]; // a fourth left open
    case "power-start": return [tone("triangle", 0, 0.1, "D4", 0.09), tone("triangle", 0.09, 0.1, "A4", 0.09)];
    case "power-stop": return [tone("triangle", 0, 0.1, "A4", 0.09), tone("triangle", 0.09, 0.1, "D4", 0.09)];
    case "power-force": return [tone("triangle", 0, 0.12, "D3", 0.1, { cutoff: 700 })];
    case "stage": return [tone("triangle", 0, 0.12, stageScale[clampIndex(opts.stage, stageScale.length - 1)], 0.05)];
  }
}

/* Audio engine */

type Voice = { bus: GainNode; oscillators: OscillatorNode[] };
type AudioContextConstructor = typeof AudioContext;
const MASTER_GAIN = 0.6, LOW_PASS_HZ = 5000, GESTURE_GRACE_MS = 1000;
const arbiter = createArbiter();
let context: AudioContext | null = null;
let master: GainNode | null = null;
let lastGesture = -Infinity;
let gestureSeen = false;
const voices = new Set<Voice>();
let lastVoice: Voice | null = null;

const clock = () => typeof performance === "undefined" ? Date.now() : performance.now();

// The first pointer press or non-Escape key creates the context (and every later one resumes it if the
// browser suspended it). Nothing else ever creates or resumes it, so nothing plays or queues before then.
function onGesture(e: Event) {
  const key = "key" in e && typeof e.key === "string" ? e.key : undefined;
  if (!isGesture(e.type, key)) return;
  gestureSeen = true; lastGesture = clock();
  try {
    if (!context) {
      const prefixed = Reflect.get(globalThis, "webkitAudioContext") as AudioContextConstructor | undefined; // older Safari only has the prefixed name
      const Ctor: AudioContextConstructor | undefined = globalThis.AudioContext ?? prefixed;
      if (!Ctor) return;
      context = new Ctor();
      // Mix with other audio rather than pausing it, where the browser knows about audio sessions.
      const session = Reflect.get(navigator, "audioSession") as { type: string } | undefined; // not yet in the DOM typings
      if (session) { try { session.type = "ambient"; } catch { /* not settable here */ } }
      master = context.createGain();
      master.gain.value = MASTER_GAIN;
      const lowPass = context.createBiquadFilter();
      lowPass.type = "lowpass"; lowPass.frequency.value = LOW_PASS_HZ;
      master.connect(lowPass); lowPass.connect(context.destination);
    }
    if (context.state !== "running") void context.resume().catch(() => undefined);
  } catch { context = null; master = null; }
}
if (typeof document !== "undefined") {
  document.addEventListener("pointerdown", onGesture, { capture: true, passive: true });
  document.addEventListener("keydown", onGesture, { capture: true, passive: true });
}

// Playing needs a gesture-created context that is running, or one the browser is still resuming from the
// gesture that just happened; never a background tab, and never while sounds are off.
function canPlay(): boolean {
  if (!sound || !gestureSeen || !context || !master) return false;
  if (typeof document !== "undefined" && document.visibilityState === "hidden") return false;
  if (context.state === "running") return true;
  return context.state === "suspended" && clock() - lastGesture <= GESTURE_GRACE_MS;
}

function cut(voice: Voice) {
  if (!context) return;
  const now = context.currentTime;
  voice.bus.gain.setTargetAtTime(0, now, 0.004);
  for (const o of voice.oscillators) { try { o.stop(now + 0.03); } catch { /* already stopped */ } }
}
function silence() { voices.forEach(cut); }

function playSound(event: FeedbackEvent, opts: FeedbackOptions) {
  if (!canPlay() || !context || !master) return;
  const verdict = arbiter.admit(event, clock());
  if (verdict === "drop") return;
  if (verdict === "preempt" && lastVoice) cut(lastVoice);
  const target = opts.target as (Element & { checked?: boolean }) | null | undefined;
  const on = target?.getAttribute?.("aria-checked") === "false" ? false : target && "checked" in target ? target.checked !== false : undefined;
  const ctx = context, base = ctx.currentTime + 0.005;
  const voice: Voice = { bus: ctx.createGain(), oscillators: [] };
  voice.bus.connect(master);
  for (const t of recipe(event, { ...opts, on })) {
    const start = base + t.at, end = start + t.dur;
    const osc = ctx.createOscillator(), gain = ctx.createGain();
    osc.type = t.wave;
    osc.frequency.setValueAtTime(t.from, start);
    if (t.to !== undefined && t.to !== t.from) osc.frequency.exponentialRampToValueAtTime(t.to, start + (t.glide ?? t.dur));
    gain.gain.setValueAtTime(0.0001, start);
    gain.gain.linearRampToValueAtTime(t.peak, start + Math.min(0.006, t.dur * 0.2));
    gain.gain.exponentialRampToValueAtTime(0.0001, end);
    osc.connect(gain);
    if (t.cutoff) { const filter = ctx.createBiquadFilter(); filter.type = "lowpass"; filter.frequency.value = t.cutoff; gain.connect(filter); filter.connect(voice.bus); }
    else gain.connect(voice.bus);
    osc.start(start); osc.stop(end + 0.02);
    osc.onended = () => { osc.disconnect(); gain.disconnect(); voice.oscillators = voice.oscillators.filter(o => o !== osc); if (voice.oscillators.length === 0) { voice.bus.disconnect(); voices.delete(voice); if (lastVoice === voice) lastVoice = null; } };
    voice.oscillators.push(osc);
  }
  voices.add(voice); lastVoice = voice;
}

/* Motion */

const reducedMotion = () => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
const running = new WeakMap<Element, Animation>();
// Run a keyframe animation unless the target is already moving; nothing replays faster than it plays.
function animate(el: Element, keyframes: Keyframe[], options: KeyframeAnimationOptions) {
  if (typeof el.animate !== "function" || running.get(el)?.playState === "running") return;
  const a = el.animate(keyframes, options);
  running.set(el, a);
}

// Same keys as the .is-shaking rule in local.css, so a button that also carries the class does not double up.
const shake = (el: Element) => animate(el, [
  { translate: "0 0" }, { translate: "-6px 0", offset: 0.15 }, { translate: "5px 0", offset: 0.35 }, { translate: "-3px 0", offset: 0.55 }, { translate: "2px 0", offset: 0.75 }, { translate: "0 0" },
], { duration: 400, easing: "cubic-bezier(.2,.8,.2,1)" });
// Primary actions only: a small release pop from the pressed size.
const pop = (el: Element) => animate(el, [{ scale: "0.96" }, { scale: "1.035", offset: 0.55 }, { scale: "1" }], { duration: 200, easing: "ease-out" });

function playMotion(event: FeedbackEvent, target: Element | null) {
  if (reducedMotion() || !target) return;
  if (event === "blocked" || event === "error") shake(target);
  else if (event === "press" && target.classList.contains("primary")) pop(target);
}

// The one entry point. Call it at the call site that observed the outcome, never on request acceptance.
// Motion needs no gesture and ignores the Sounds switch; sound needs both (see canPlay()).
export function feedback(event: FeedbackEvent, opts: FeedbackOptions = {}): void {
  try { playMotion(event, opts.target ?? null); } catch { /* feedback is decoration: never break the page */ }
  try { playSound(event, opts); } catch { /* same */ }
}

export type ThemeChoice = "system" | "light" | "dark";
export const themeChoices: readonly ThemeChoice[] = ["system", "light", "dark"];
const SOUND_KEY = "nex.sound", THEME_KEY = "nex.theme";
// The browser's top-bar colour for each resolved theme; keep in step with --canvas in local.css.
const themeColor = { light: "#EBEBEB", dark: "#232323" } as const;

let sound = false;
let theme: ThemeChoice = "system";
const listeners = new Set<() => void>();
const emit = () => listeners.forEach(l => l());
function subscribe(listener: () => void) { listeners.add(listener); return () => { listeners.delete(listener); }; }

function resolvedTheme(choice: ThemeChoice): "light" | "dark" {
  if (choice !== "system") return choice;
  return typeof matchMedia === "function" && matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}
// An explicit choice sets data-theme on <html>; "system" removes it so the CSS media query decides.
function applyTheme() {
  const root = document.documentElement;
  if (theme === "system") root.removeAttribute("data-theme"); else root.setAttribute("data-theme", theme);
  document.querySelector('meta[name="theme-color"]')?.setAttribute("content", themeColor[resolvedTheme(theme)]);
}

// Read both preferences and apply the theme. Sounds default to on, but only when storage could be read:
// a browser that refuses storage starts silent, so a switch that cannot be remembered is never a surprise.
export function initPreferences(): void {
  try {
    const stored = localStorage.getItem(SOUND_KEY);
    sound = stored === null ? true : stored === "on";
  } catch { sound = false; }
  try {
    const stored = localStorage.getItem(THEME_KEY);
    theme = themeChoices.includes(stored as ThemeChoice) ? stored as ThemeChoice : "system";
  } catch { theme = "system"; }
  applyTheme();
  if (typeof matchMedia === "function") matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => { if (theme === "system") applyTheme(); });
  emit();
}

export const soundEnabled = () => sound;
export function setSoundEnabled(on: boolean): void {
  const turnedOn = on && !sound;
  sound = on;
  try { localStorage.setItem(SOUND_KEY, on ? "on" : "off"); } catch { /* kept for this page load only */ }
  emit();
  if (turnedOn) playSound("success", {}); // the preview: what a success sounds like
  else if (!on) silence();
}
export const themePreference = () => theme;
export function setThemePreference(choice: ThemeChoice): void {
  theme = choice;
  try { localStorage.setItem(THEME_KEY, choice); } catch { /* kept for this page load only */ }
  applyTheme(); emit();
}

export const useSoundEnabled = () => useSyncExternalStore(subscribe, soundEnabled);
export const useThemePreference = () => useSyncExternalStore(subscribe, themePreference);
