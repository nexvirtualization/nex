// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { getEventListeners } from "node:events";
import { createRequire } from "node:module";
import { bundleTestModule } from "./test-helpers.mjs";

let close;
createRequire(import.meta.url)("react").useEffect = effect => { close = effect(); };
const { useReturnFocus } = await import(
  bundleTestModule(new URL("./controller-ui/use-return-focus.ts", import.meta.url), "use-return-focus"),
);

globalThis.window = new EventTarget();
globalThis.document = { body: {}, activeElement: null };
let watching = false;
globalThis.MutationObserver = class {
  observe() { watching = true; }
  disconnect() { watching = false; }
};

for (const input of ["pointerdown", "keydown"]) {
  for (let cycle = 0; cycle < 3; cycle++) {
    useReturnFocus(true);
    close();
    assert.ok(watching);
    window.dispatchEvent(new Event(input));
    assert.ok(!watching);
    assert.equal(getEventListeners(window, "pointerdown").length, 0);
    assert.equal(getEventListeners(window, "keydown").length, 0);
  }
}
