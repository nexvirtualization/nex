// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import React from "react";
import { build } from "esbuild";
import { mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { mountUI } from "./ui-state-test-helpers.mjs";

// Stub browser-only terminal deps so HostConsole can be exercised under Node.
const connects = [];
let phase = "idle";
let nextConnectCalls = [];
globalThis.__testTerminal = {
  useTerminal() {
    return {
      badge: null,
      actions: null,
      display: null,
      get live() { return phase === "connecting" || phase === "connected"; },
      connectedOnce: false,
      connect(open) {
        phase = "connecting";
        connects.push(open);
        const p = Promise.resolve(open());
        nextConnectCalls.push(p);
        return p;
      },
      disconnect() { phase = "ended"; },
    };
  },
};

const outdir = fileURLToPath(new URL("../node_modules/.cache/nex", import.meta.url));
mkdirSync(outdir, { recursive: true });
const outfile = `${outdir}/host-console.test-module.mjs`;
await build({
  entryPoints: [fileURLToPath(new URL("./host-console.tsx", import.meta.url))],
  bundle: true,
  format: "esm",
  outfile,
  jsx: "automatic",
  external: ["react", "react/jsx-runtime"],
  plugins: [{
    name: "stub-console-deps",
    setup(build) {
      build.onResolve({ filter: /^\.\/terminal$/ }, () => ({ path: "stub:terminal", namespace: "stub" }));
      build.onLoad({ filter: /^stub:terminal$/, namespace: "stub" }, () => ({
        contents: "export const useTerminal = (...a) => globalThis.__testTerminal.useTerminal(...a);",
        loader: "js",
      }));
      build.onResolve({ filter: /^@mantine\/core$/ }, () => ({ path: "stub:ui-core", namespace: "stub" }));
      build.onLoad({ filter: /^stub:ui-core$/, namespace: "stub" }, () => ({
        contents: "const passthrough = ({ children }) => children ?? null; export const Anchor = passthrough, Button = passthrough, Card = passthrough, Group = passthrough, Stack = passthrough, Text = passthrough;",
        loader: "js",
      }));
      build.onResolve({ filter: /\.css$/ }, args => ({ path: args.path, namespace: "css" }));
      build.onLoad({ filter: /.*/, namespace: "css" }, () => ({ contents: "", loader: "js" }));
    },
  }],
});

const { HostConsole } = await import(`file://${outfile}`);
const host = { id: "host-1", hostname: "core-1" };
const opened = [];
const open = async (id) => { opened.push(id); return "wss://example.test/term"; };

// An enabled terminal connects on open.
let currentProps = { host, disabled: "", open };
const rendered = mountUI(() => {
  const el = HostConsole(currentProps);
  return el.type(el.props);
}, {});
await Promise.all(nextConnectCalls);
assert.equal(connects.length, 1, "host terminal auto-connects on mount");
assert.deepEqual(opened, ["host-1"], "requests a terminal for the host");

// A re-render must respect an explicit disconnect.
phase = "ended";
currentProps = { host, disabled: "", open };
rendered.flush();
assert.equal(connects.length, 1, "does not auto-reconnect after initial connect/disconnect");
rendered.unmount();

// A disabled terminal waits until enabled, then connects once.
connects.length = 0;
opened.length = 0;
nextConnectCalls = [];
phase = "idle";
let gatedProps = { host, disabled: "Host is offline.", open };
let bump;
const gated = mountUI(() => {
  const [, setTick] = React.useState(0);
  bump = () => setTick(n => n + 1);
  const el = HostConsole(gatedProps);
  return el.type(el.props);
}, {});
assert.equal(connects.length, 0, "does not connect while disabled");
gatedProps = { host, disabled: "", open };
bump();
gated.flush();
await Promise.all(nextConnectCalls);
assert.equal(connects.length, 1, "auto-connects once disabled clears");
assert.deepEqual(opened, ["host-1"]);
gated.unmount();

console.log("host-console ok");
