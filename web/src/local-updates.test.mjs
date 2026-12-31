// SPDX-License-Identifier: AGPL-3.0-only
// The host-local Updates screen: which actions the engine's reported state allows, and what is shown.
// Run with: node src/local-updates.test.mjs
import { bundleTestModule } from "./test-helpers.mjs";
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

const { LocalUpdates, localUpdateActions, localPhaseLabel, phaseTrack, heroState, awaitOutcome, restartStep, parseAwaitMarker, formatElapsed, secondsLeft, rollbackFloorWords, runningVMCount, vmCountPhrase, sentence, isAwaitingRestart, RESTART_GIVE_UP_MS } = await import(bundleTestModule(new URL("./local-updates.tsx", import.meta.url), "local-updates"));

const booted = { slot: "a", role: "booted", label: "2026.10.2", sequence: 2, root_hash: "aa" };
const previous = { slot: "b", role: "previous", label: "2026.10.1", sequence: 1, root_hash: "bb" };
const staged = { slot: "b", role: "staged", label: "2026.10.3", sequence: 3, root_hash: "cc" };
const idle = { running: false, slots: [booted, previous], channel: "stable", phase: "committed", rollback_floor: 1 };

const none = localUpdateActions(null);
assert.ok(Object.values(none).every(a => !a.enabled), "nothing is offered before the host has reported");

const current = localUpdateActions(idle);
assert.equal(current.check.enabled, true);
assert.equal(current.apply.enabled, false, "no newer release is known");
assert.equal(current.activate.enabled, false, "nothing is staged");
assert.equal(current.rollback.enabled, true, "a committed host can return to the retained release");
assert.equal(current.cancel.enabled, false);

assert.equal(localUpdateActions({ ...idle, available: { label: "2026.10.3", sequence: 3 } }).apply.enabled, true);
assert.equal(localUpdateActions({ ...idle, available: { label: "2026.10.2", sequence: 2 } }).apply.enabled, false, "the running release is not newer");

const waiting = localUpdateActions({ ...idle, slots: [booted, previous, staged], phase: "staged" });
assert.equal(waiting.activate.enabled, true);
assert.equal(waiting.rollback.enabled, false, "a staged host has nothing to roll back from");
assert.equal(waiting.cancel.enabled, true, "a staged update can be discarded without rebooting");

const armed = localUpdateActions({ ...idle, slots: [booted, previous, staged], phase: "armed" });
assert.equal(armed.cancel.enabled, false, "cancel is refused once armed");
assert.equal(armed.apply.enabled, false);

const running = localUpdateActions({ ...idle, running: true, phase: "downloading" });
assert.equal(running.check.enabled, false);
assert.equal(running.cancel.enabled, true);

const pending = { id: "req-apply-0001", kind: "apply", phase: "downloading", started_at: "2026-10-25T00:00:00Z" };
for (const phase of ["checking", "downloading", "writing"]) {
  const interrupted = { ...idle, phase, available: { label: "2026.10.3", sequence: 3 }, operation: { ...pending, phase } };
  const actions = localUpdateActions(interrupted);
  assert.equal(actions.cancel.enabled, true, `an interrupted ${phase} can be cancelled after restart`);
  assert.equal(actions.apply.enabled, false, "a fresh apply must not bypass unfinished work");
  assert.equal(actions.activate.enabled, false, "unfinished work must not arm a release");
  assert.equal(heroState(interrupted).action, "cancel", "the recovery action must be reachable without the original request ID");
}
for (const phase of ["writing", "swapping"]) {
  assert.equal(localUpdateActions({ ...idle, running: true, phase, operation: { ...pending, phase } }).cancel.enabled, false, `active ${phase} cannot be interrupted safely`);
}
for (const kind of ["activate", "rollback"]) {
  assert.equal(localUpdateActions({ ...idle, running: true, operation: { ...pending, kind, phase: "checking" } }).cancel.enabled, false, `${kind} is not a cancellable download`);
  const stopped = { ...idle, operation: { ...pending, kind, phase: "checking" } };
  assert.equal(localUpdateActions(stopped).check.enabled, true, "a stopped action must not lock every control");
  assert.equal(localUpdateActions({ ...stopped, phase: "staged", slots: [booted, previous, staged] }).activate.enabled, true, "activation can be retried after its worker stopped");
  assert.equal(localUpdateActions(stopped).rollback.enabled, true, "rollback can be retried after its worker stopped");
}
assert.equal(localUpdateActions({ ...idle, phase: "booted" }).cancel.enabled, false);
assert.equal(localUpdateActions({ ...idle, operation: { ...pending, kind: "controller", phase: "swapping" } }).cancel.enabled, false, "an interrupted Controller swap must be resumed, not cancelled");
assert.equal(localUpdateActions({ ...idle, operation: { ...pending, finished_at: "2026-10-25T00:01:00Z" } }).cancel.enabled, false, "finished work is not interrupted");

assert.equal(localPhaseLabel("staged"), "Staged; the next boot is unchanged");
assert.equal(localPhaseLabel("something-new"), "something-new");

const html = renderToStaticMarkup(createElement(LocalUpdates, { api: async () => idle, busy: false }));
assert.match(html, /<button[^>]*aria-current="page"[^>]*>.*?This host/, "the first menu row is selected");
assert.match(html, /Update channel/, "the channel section is in the menu");
assert.match(html, /aria-label="Update actions"/);
assert.match(html, /This host/);
assert.match(html, /Software updates/, "the screen owns its heading");
assert.match(html, /Update actions/);
assert.equal(isAwaitingRestart(), false);

// phase track
assert.deepEqual(phaseTrack("checking").current, 0);
assert.equal(phaseTrack("armed").current, 4);
assert.equal(phaseTrack("committed").current, 7, "committed completes every stop");
assert.equal(phaseTrack("rolled_back").current, undefined);
assert.equal(phaseTrack("rolled_back").outcome, "rolled_back", "rolled back is an outcome, not a stop");
assert.equal(phaseTrack("idle").outcome, "up_to_date");
assert.equal(phaseTrack("checking").stops.length, 7);

// armed + reboot failure can be repeated
assert.equal(localUpdateActions({ ...idle, slots: [booted, previous, staged], phase: "armed", failure: { code: "reboot_failed", message: "x" } }).activate.enabled, true);
assert.equal(armed.activate.enabled, false);

// awaited operation outcome
const st = (phase, extra = {}) => ({ ...idle, phase, ...extra });
assert.equal(awaitOutcome(st("armed")), "restart");
assert.equal(awaitOutcome(st("armed", { failure: { code: "reboot_failed", message: "x" } })), "failed");
assert.equal(awaitOutcome(st("armed", { operation: { id: "a", kind: "activate", phase: "armed", started_at: "", error: { code: "e", message: "m" } } })), "failed");
assert.equal(awaitOutcome(st("booted")), "booting");
assert.equal(awaitOutcome(st("committed")), "committed");
assert.equal(awaitOutcome(st("rolled_back")), "rolled_back");
assert.equal(awaitOutcome(st("staged")), "abandoned");

// restart probe state machine: network wait, 200 reads the record, 401 reloads
assert.deepEqual(restartStep("network", null), { step: "wait" });
assert.deepEqual(restartStep("network", st("committed")), { step: "wait" }, "a failed probe never trusts an old record");
assert.deepEqual(restartStep("session", null), { step: "wait" });
assert.deepEqual(restartStep("session", st("armed")), { step: "wait" }, "answering but still armed: not rebooted yet");
assert.deepEqual(restartStep("session", st("armed", { failure: { code: "reboot_failed", message: "x" } })), { step: "leave", outcome: "failed" });
assert.deepEqual(restartStep("session", st("committed")), { step: "leave", outcome: "committed" });
assert.deepEqual(restartStep("signed-out", null), { step: "reload" });
assert.deepEqual(restartStep("signed-out", st("armed")), { step: "reload" });

// marker
assert.equal(parseAwaitMarker(null), null);
assert.equal(parseAwaitMarker("not json"), null);
assert.equal(parseAwaitMarker('{"op":"x","phase":"armed","since":1}'), null);
assert.deepEqual(parseAwaitMarker('{"op":"rollback","phase":"armed","since":5,"to":"2026.10.1"}'), { op: "rollback", phase: "armed", since: 5, to: "2026.10.1" });
assert.equal(parseAwaitMarker('{"op":"activate","phase":"booted","since":5}').to, "");

// countdown and elapsed
assert.equal(secondsLeft(10_000, 8_500), 2);
assert.equal(secondsLeft(10_000, 12_000), 0);
assert.equal(formatElapsed(1000), "1 second");
assert.equal(formatElapsed(42_000), "42 seconds");
assert.equal(formatElapsed(60_000), "1 minute");
assert.equal(formatElapsed(200_000), "3 minutes 20 seconds");
assert.equal(RESTART_GIVE_UP_MS, 900_000);

// words
assert.match(rollbackFloorWords(4), /older than sequence 4/);
assert.match(rollbackFloorWords(0), /No rollback limit/);
assert.equal(runningVMCount([{ state: "running" }, { state: "shut off" }, { state: "paused" }]), 2);
assert.equal(vmCountPhrase(0), "No virtual machines are running.");
assert.equal(vmCountPhrase(1), "1 virtual machine is running.");
assert.equal(vmCountPhrase(3), "3 virtual machines are running.");
// hero card
assert.equal(heroState(null).action, null);
assert.equal(heroState({ ...idle, slots: [booted, previous, staged], phase: "staged" }).action, "activate");
assert.match(heroState({ ...idle, slots: [booted, previous, staged], phase: "staged" }).title, /2026\.10\.3 is staged/);
assert.equal(heroState({ ...idle, available: { label: "2026.10.3", sequence: 3 } }).action, "apply");
assert.equal(heroState(idle).action, "check");
assert.equal(heroState({ ...idle, running: true, phase: "downloading" }).action, null);
assert.equal(heroState({ ...idle, phase: "armed" }).action, null);
assert.equal(heroState({ ...idle, phase: "armed", failure: { code: "reboot_failed", message: "x" } }).action, "activate");
assert.equal(heroState({ ...idle, phase: "rolled_back" }).action, "check");
assert.equal(sentence("running vms block the reboot"), "Running vms block the reboot.");
assert.equal(sentence("Done."), "Done.");
console.log("local-updates ok");
