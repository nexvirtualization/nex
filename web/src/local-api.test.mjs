// SPDX-License-Identifier: AGPL-3.0-only
// The host page's keep-alive policy: when to renew, when to warn, how remaining time is read.
// Run with: node src/local-api.test.mjs
import { bundleTestModule } from "./test-helpers.mjs";
import assert from "node:assert/strict";
import React from "react";

const { ApiError, createApi, useKeepAlive, KEEPALIVE_INTERVAL_MS: every, KEEPALIVE_WARN_MS: warn, keepAliveDue, keepAliveWarning, sessionRemainingMs } = await import(bundleTestModule(new URL("./local-api.ts", import.meta.url), "local-api"));

assert.equal(sessionRemainingMs({ idle_expires_in: 1800, expires_in: 28799 }), 1_800_000);
assert.equal(sessionRemainingMs({ idle_expires_in: 1800, expires_in: 120 }), 120_000, "the absolute limit wins when sooner");
assert.equal(sessionRemainingMs({ idle_expires_in: 90 }), 90_000);
assert.equal(sessionRemainingMs({}), undefined, "a sign-in reply carries no expiry");
assert.equal(sessionRemainingMs({ idle_expires_in: -5 }), 0);

const base = { now: 10 * every, lastCall: 0, input: false, watching: false, visible: true };
assert.equal(keepAliveDue(base), false, "an unattended page with nothing running is never renewed");
assert.equal(keepAliveDue({ ...base, input: true }), true, "operator input renews");
assert.equal(keepAliveDue({ ...base, watching: true }), true, "a running deploy or update renews while visible");
assert.equal(keepAliveDue({ ...base, watching: true, visible: false }), false, "a hidden tab does not renew for a running operation");
assert.equal(keepAliveDue({ ...base, input: true, visible: false }), true, "input implies the operator is there");
assert.equal(keepAliveDue({ ...base, input: true, lastCall: base.now - every + 1 }), false, "at most one call per five minutes");
assert.equal(keepAliveDue({ ...base, input: true, lastCall: base.now - every }), true);

assert.equal(keepAliveWarning(undefined), false);
assert.equal(keepAliveWarning(warn + 1), false);
assert.equal(keepAliveWarning(warn), true, "three minutes before idle expiry");
assert.equal(keepAliveWarning(1), true);
assert.equal(keepAliveWarning(0), false, "after expiry the sign-in sheet takes over");

// Run the real hook and API wrapper with controlled browser events, time and network replies.
// A small hook dispatcher stands in for React, so no DOM dependency is needed.
function keepAlivePage(watching = false) {
  const slots = [], effects = [], timers = new Map(), requests = [];
  const original = { window: globalThis.window, document: globalThis.document, fetch: globalThis.fetch, now: Date.now };
  const internals = React.__CLIENT_INTERNALS_DO_NOT_USE_OR_WARN_USERS_THEY_CANNOT_UPGRADE;
  const session = { username: "root", csrf_token: "csrf-test" };
  const api = createApi(() => session.csrf_token, () => {});
  let cursor = 0, now = 10 * every;
  globalThis.window = Object.assign(new EventTarget(), {
    setInterval(fn) { const id = timers.size + 1; timers.set(id, fn); return id; },
    clearInterval(id) { timers.delete(id); },
  });
  globalThis.document = { visibilityState: "visible" };
  globalThis.fetch = (url, init) => new Promise((resolve, reject) => { requests.push({ url, init, resolve, reject }); });
  Date.now = () => now;
  const dispatcher = {
    useState(initial) {
      const i = cursor++;
      slots[i] ??= { value: initial };
      return [slots[i].value, next => { slots[i].value = typeof next === "function" ? next(slots[i].value) : next; }];
    },
    useRef(initial) { const i = cursor++; slots[i] ??= { current: initial }; return slots[i]; },
    useCallback(fn, deps) {
      const i = cursor++, old = slots[i];
      if (!old || deps.some((value, index) => !Object.is(value, old.deps[index]))) slots[i] = { deps, value: fn };
      return slots[i].value;
    },
    useEffect(fn, deps) {
      const i = cursor++, old = slots[i];
      if (!old || deps.some((value, index) => !Object.is(value, old.deps[index]))) {
        effects.push(() => { old?.cleanup?.(); slots[i] = { deps, cleanup: fn() }; });
      }
    },
  };
  const render = () => {
    cursor = 0;
    const previous = internals.H;
    internals.H = dispatcher;
    let value;
    try { value = useKeepAlive(api, session, true, watching); } finally { internals.H = previous; }
    effects.splice(0).forEach(fn => fn());
    return value;
  };
  const settle = async () => { await new Promise(resolve => setImmediate(resolve)); render(); };
  render();
  return {
    requests,
    input(type = "pointerdown") { window.dispatchEvent(new Event(type)); },
    watch(value) { watching = value; render(); },
    async tick(ms = 5000) { now += ms; for (const fn of timers.values()) fn(); await settle(); },
    async fail(index) { requests[index].reject(new TypeError("Network unavailable")); await settle(); },
    async answer(index, reply = { idle_expires_in: 1800, expires_in: 28_000 }, status = 200) {
      requests[index].resolve(new Response(JSON.stringify(reply), { status, headers: { "Content-Type": "application/json" } }));
      await settle();
    },
    stay() { return render().stay(); },
    get warn() { return render().warn; },
    close() {
      for (const slot of slots) slot?.cleanup?.();
      Date.now = original.now;
      globalThis.fetch = original.fetch;
      for (const key of ["window", "document"]) {
        if (original[key] === undefined) delete globalThis[key];
        else globalThis[key] = original[key];
      }
    },
  };
}

const retry = keepAlivePage();
try {
  retry.input();
  await retry.tick(every - 5000);
  assert.equal(retry.requests.length, 0, "sign-in renewal still throttles the first input-triggered call");
  await retry.tick();
  assert.equal(retry.requests.length, 1);
  assert.equal(retry.requests[0].url, "/api/local/v1/session/refresh");
  assert.equal(retry.requests[0].init.method, "POST");
  await retry.tick();
  assert.equal(retry.requests.length, 1, "renewals never overlap");
  await retry.fail(0);
  await retry.tick();
  assert.equal(retry.requests.length, 2, "a failed input-triggered renewal retries without new input or a watched operation");
  await retry.answer(1);
  await retry.tick(every);
  assert.equal(retry.requests.length, 2, "a successful retry consumes the pending input instead of renewing unattended");
} finally { retry.close(); }

const inflightFailure = keepAlivePage(true);
try {
  await inflightFailure.tick(every);
  assert.equal(inflightFailure.requests.length, 1, "a visible running operation can renew without input");
  inflightFailure.watch(false);
  inflightFailure.input("keydown");
  await inflightFailure.fail(0);
  await inflightFailure.tick();
  assert.equal(inflightFailure.requests.length, 2, "input arriving during a failed watched renewal survives after the operation ends");
  await inflightFailure.answer(1);
  await inflightFailure.tick(every);
  assert.equal(inflightFailure.requests.length, 2, "the recovered page returns to unattended-idle policy");
} finally { inflightFailure.close(); }

const inflightSuccess = keepAlivePage();
try {
  inflightSuccess.input();
  await inflightSuccess.tick(every);
  inflightSuccess.input("wheel");
  await inflightSuccess.answer(0);
  await inflightSuccess.tick(every - 5000);
  assert.equal(inflightSuccess.requests.length, 1, "new in-flight input does not bypass throttling");
  await inflightSuccess.tick();
  assert.equal(inflightSuccess.requests.length, 2, "input arriving during a successful renewal remains pending");
  await inflightSuccess.answer(1);
  await inflightSuccess.tick(every);
  assert.equal(inflightSuccess.requests.length, 2);
} finally { inflightSuccess.close(); }

for (const status of [404, 405]) {
  const older = keepAlivePage();
  try {
    older.input();
    await older.tick(every);
    await older.answer(0, { error: "Refresh is unavailable" }, status);
    older.input();
    await older.tick(every);
    assert.equal(await older.stay(), false, `${status} disables automatic and manual renewal for this page`);
    assert.equal(older.requests.length, 1);
  } finally { older.close(); }
}

const manual = keepAlivePage();
try {
  const staying = manual.stay();
  assert.equal(manual.requests.length, 1, "Stay signed in renews immediately even without pending input");
  await manual.answer(0, { idle_expires_in: 1800, expires_in: 120 });
  assert.equal(await staying, true);
  await manual.tick();
  assert.equal(manual.warn, true, "a renewal reply's sooner absolute expiry controls the warning");
  await manual.tick(115_000);
  assert.equal(manual.warn, false, "the warning stops after the absolute deadline");
  assert.equal(manual.requests.length, 1, "manual renewal does not create unattended retries");
} finally { manual.close(); }

const manualFailure = keepAlivePage();
try {
  const rejected = assert.rejects(manualFailure.stay(), e => e instanceof ApiError && e.network);
  await manualFailure.fail(0);
  await rejected;
  await manualFailure.tick(every);
  assert.equal(manualFailure.requests.length, 1, "a failed manual call without input does not manufacture unattended activity");
} finally { manualFailure.close(); }

console.log("local-api keep-alive tests passed");
