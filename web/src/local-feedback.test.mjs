// SPDX-License-Identifier: AGPL-3.0-only
// The feedback engine's decisions: when audio may start, which sound wins a crowded moment, how often a tick
// may play, what the palette is made of, and how the Sounds preference defaults. run with: node src/local-feedback.test.mjs
import { bundleTestModule } from "./test-helpers.mjs";
import assert from "node:assert/strict";

// Install browser fakes first because the module registers gesture listeners on import.
const handlers = new Map();
const spy = { contexts: 0, oscillators: [], resumed: 0 };
class Param {
  value = 0; events = [];
  setValueAtTime(v, t) { this.events.push(["set", v, t]); return this; }
  linearRampToValueAtTime(v, t) { this.events.push(["lin", v, t]); return this; }
  exponentialRampToValueAtTime(v, t) { this.events.push(["exp", v, t]); return this; }
  setTargetAtTime(v, t) { this.events.push(["target", v, t]); return this; }
}
class Node { connect() {} disconnect() {} }
class FakeAudioContext {
  currentTime = 0; state = "suspended"; destination = new Node();
  constructor() { spy.contexts++; }
  resume() { spy.resumed++; this.state = "running"; return Promise.resolve(); }
  createGain() { return Object.assign(new Node(), { gain: new Param() }); }
  createBiquadFilter() { return Object.assign(new Node(), { type: "", frequency: new Param() }); }
  createOscillator() {
    const o = Object.assign(new Node(), { type: "sine", frequency: new Param(), start() {}, stop() {} });
    spy.oscillators.push(o);
    return o;
  }
}
const store = new Map();
globalThis.localStorage = { getItem: k => store.has(k) ? store.get(k) : null, setItem: (k, v) => store.set(k, v) };
globalThis.AudioContext = FakeAudioContext;
Object.defineProperty(globalThis, "navigator", { value: { audioSession: { type: "auto" } }, configurable: true });
globalThis.document = {
  visibilityState: "visible",
  documentElement: { removeAttribute() {}, setAttribute() {} },
  querySelector: () => null,
  addEventListener: (type, fn, options) => handlers.set(type, { fn, options }),
};

const feedbackModule = await import(bundleTestModule(new URL("./local-feedback.ts", import.meta.url), "local-feedback"));
const { feedback, isGesture, createArbiter, recipe, note, initPreferences, soundEnabled, setSoundEnabled } = feedbackModule;
const gesture = (type, key) => handlers.get(type).fn({ type, key });
const sleep = ms => new Promise(r => setTimeout(r, ms));

// Gesture requirements
assert.equal(isGesture("pointerdown"), true);
assert.equal(isGesture("keydown", "Enter"), true);
assert.equal(isGesture("keydown", " "), true);
assert.equal(isGesture("keydown", "Escape"), false, "Escape does not unlock audio");
assert.equal(isGesture("pointerup"), false);
assert.equal(isGesture("mousemove"), false);
assert.deepEqual([...handlers.keys()].sort(), ["keydown", "pointerdown"]);
assert.ok([...handlers.values()].every(h => h.options.capture === true), "listeners are capturing");

// A missing preference enables sound. Invalid values and unreadable storage disable it.
initPreferences();
assert.equal(soundEnabled(), true, "no stored value: sounds default to on");
store.set("nex.sound", "off"); initPreferences();
assert.equal(soundEnabled(), false);
store.set("nex.sound", "on"); initPreferences();
assert.equal(soundEnabled(), true);
store.set("nex.sound", "banana"); initPreferences();
assert.equal(soundEnabled(), false, "anything but on is off");
const realStorage = globalThis.localStorage;
globalThis.localStorage = { getItem() { throw new Error("denied"); }, setItem() { throw new Error("denied"); } };
initPreferences();
assert.equal(soundEnabled(), false, "unreadable storage starts silent");
setSoundEnabled(true);
assert.equal(soundEnabled(), true, "the switch still works for this page load when storage cannot be written");
globalThis.localStorage = realStorage;
store.clear(); initPreferences();
assert.equal(soundEnabled(), true);

// Audio waits for a gesture.
for (const event of ["tick", "press", "success", "celebrate", "error", "stage"]) feedback(event);
assert.equal(spy.contexts, 0, "no AudioContext before a gesture");
assert.equal(spy.oscillators.length, 0, "nothing plays or queues before a gesture");
gesture("keydown", "Escape");
assert.equal(spy.contexts, 0, "Escape does not create the context");

// The first gesture creates the audio context. Turning Sounds off stops playback.
gesture("pointerdown");
assert.equal(spy.contexts, 1);
assert.equal(globalThis.navigator.audioSession.type, "ambient");
gesture("keydown", "a");
assert.equal(spy.contexts, 1, "one context for the page");
feedback("press");
assert.ok(spy.oscillators.length > 0, "a gesture unlocked sound");
assert.ok(spy.oscillators.every(o => o.type === "sine" || o.type === "triangle"), "only sine and triangle");
await sleep(100);
let before = spy.oscillators.length;
setSoundEnabled(false);
await sleep(100);
feedback("error"); feedback("success"); feedback("celebrate");
assert.equal(spy.oscillators.length, before, "nothing plays or queues while sounds are off");
before = spy.oscillators.length;
setSoundEnabled(true);
assert.ok(spy.oscillators.length > before, "turning Sounds on plays a preview");

// Ticks have a separate 45 ms limit. Error and celebrate take priority in the 80 ms window.
{
  const a = createArbiter();
  assert.equal(a.admit("press", 1000), "play");
  assert.equal(a.admit("back", 1079), "drop", "a second non-tick sound inside 80 ms is dropped");
  assert.equal(a.admit("back", 1080), "play", "the window is exactly 80 ms");
  assert.equal(a.admit("success", 1100), "drop");
  assert.equal(a.admit("error", 1100), "preempt", "error wins the window");
  assert.equal(a.admit("celebrate", 1120), "drop", "equal rank: the first stays");
  assert.equal(a.admit("press", 1130), "drop");
  assert.equal(a.admit("celebrate", 1300), "play");
  assert.equal(a.admit("error", 1310), "drop");
  const b = createArbiter();
  assert.equal(b.admit("success", 0), "play");
  assert.equal(b.admit("celebrate", 10), "preempt", "celebrate wins over success");
}
{
  const a = createArbiter();
  assert.equal(a.admit("tick", 0), "play");
  assert.equal(a.admit("tick", 44), "drop");
  assert.equal(a.admit("tick", 45), "play", "ticks are rate limited to 45 ms");
  assert.equal(a.admit("tick", 60), "drop", "a dropped tick does not extend the limit");
  assert.equal(a.admit("press", 50), "play", "ticks and the 80 ms window are independent");
  assert.equal(a.admit("tick", 95), "play");
  assert.equal(a.admit("tick", 96), "drop");
}

// Sound definitions
const allEvents = ["tick", "press", "back", "step", "toggle", "blocked", "error", "success", "celebrate", "notify", "armed", "power-start", "power-stop", "power-force", "stage"];
const frequent = ["tick", "press", "back", "step", "toggle"];
const end = tones => Math.max(...tones.map(t => t.at + t.dur));
for (const event of allEvents) {
  const tones = recipe(event, { step: 2, stage: 3 }, () => 0.5);
  assert.ok(tones.length > 0, event);
  for (const t of tones) {
    assert.ok(t.wave === "sine" || t.wave === "triangle", `${event}: never square or sawtooth`);
    assert.ok(t.peak > 0 && t.peak <= 0.1, `${event}: peak ${t.peak} stays at or under 0.10`);
    assert.ok(t.from > 0 && (t.to === undefined || t.to > 0) && t.dur > 0 && t.at >= 0, event);
  }
}
for (const event of frequent) assert.ok(end(recipe(event, {}, () => 0.5)) <= 0.1, `${event} stays under 100 ms`);
assert.ok(Math.abs(end(recipe("celebrate")) - 0.82) < 0.01, "celebrate is about 820 ms");
assert.ok(Math.abs(end(recipe("success")) - 0.26) < 0.01, "success is about 260 ms");
assert.ok(Math.abs(end(recipe("notify")) - 0.38) < 0.01, "notify is about 380 ms");
assert.ok(Math.abs(end(recipe("armed")) - 0.32) < 0.01, "armed is about 320 ms");
assert.ok(Math.abs(end(recipe("blocked")) - 0.13) < 0.01, "blocked is about 130 ms");
assert.ok(Math.abs(note("A4") - 440) < 1e-9);
assert.ok(Math.abs(note("D5") - 587.33) < 0.01);
// tick: B6 down to G6, jittered within +-12 cents.
{
  const lo = recipe("tick", {}, () => 0)[0], hi = recipe("tick", {}, () => 1)[0];
  const cents = (a, b) => Math.abs(1200 * Math.log2(a / b));
  assert.ok(cents(lo.from, note("B6")) <= 12.01 && cents(hi.from, note("B6")) <= 12.01 && cents(lo.from, hi.from) > 20);
  assert.ok(lo.to < lo.from);
}
// toggle direction follows the new state; step bases follow the wizard step; stage climbs.
assert.ok(recipe("toggle", { on: true })[0].to > recipe("toggle", { on: true })[0].from, "toggle on rises");
assert.ok(recipe("toggle", { on: false })[0].to < recipe("toggle", { on: false })[0].from, "toggle off falls");
const stepBase = n => recipe("step", { step: n })[0].from;
assert.ok(stepBase(0) < stepBase(1) && stepBase(1) < stepBase(2) && stepBase(2) < stepBase(3));
assert.equal(stepBase(9), stepBase(3), "steps past the last reuse the top note");
assert.ok(Math.abs(recipe("step", { step: 0 })[1].from / stepBase(0) - 2 ** (7 / 12)) < 1e-9, "the second note is a fifth up");
const stage = n => recipe("stage", { stage: n })[0].from;
for (let i = 0; i < 5; i++) assert.ok(stage(i) < stage(i + 1), "stage notes climb");
assert.ok(Math.abs(stage(5) - note("D6")) < 1e-9 && stage(50) === stage(5));
// error falls a semitone; power start rises, stop falls; success ends on the top of the triad.
const err = recipe("error")[0];
assert.ok(Math.abs(1200 * Math.log2(err.to / err.from) + 100) < 0.01, "error is a falling semitone");
assert.ok(recipe("power-start")[1].from > recipe("power-start")[0].from && recipe("power-stop")[1].from < recipe("power-stop")[0].from);
assert.equal(recipe("power-force").length, 1, "force stop is a single pulse");

console.log("local-feedback tests passed");
