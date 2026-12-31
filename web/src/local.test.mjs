// SPDX-License-Identifier: AGPL-3.0-only
// The Nex Core host page's theme/accessibility contracts and sign-in outage recovery.
// Reconnection executes the real shell, form handlers and session API with fixture responses.
// Run with: node src/local.test.mjs
import assert from "node:assert/strict";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { transformSync } from "esbuild";
import { bundleTestModule, testCacheDir } from "./test-helpers.mjs";

const read = (f) => readFileSync(new URL(`./${f}`, import.meta.url), "utf8");
const css = read("local.css");

// The text between "<selector> {" and its closing brace; token blocks hold no nested braces.
const block = (selector) => {
  const start = css.indexOf(`${selector} {`);
  assert.ok(start >= 0, `local.css has a ${selector} block`);
  return css.slice(start + selector.length + 2, css.indexOf("}", start));
};
const light = block(':root,\n:root[data-theme="light"]');
const dark = block(':root[data-theme="dark"]');
const systemDark = block(':root:not([data-theme="light"])');
const declarations = (b) => new Map([...b.matchAll(/(--[\w-]+):\s*([^;]+);/g)].map((m) => [m[1], m[2].trim()]));
const lightTokens = declarations(light), darkTokens = declarations(dark), systemTokens = declarations(systemDark);

// Both dark blocks hold the same declarations, and a dark theme exists for every light token.
assert.deepEqual([...systemTokens], [...darkTokens], "the system-dark block matches the explicit dark block");
assert.deepEqual([...darkTokens.keys()].sort(), [...lightTokens.keys()].sort(), "light and dark define the same tokens");

// Every custom property console.css reads is defined by the host page, in both themes or in the shared block.
const shared = css.slice(css.indexOf(":root {\n  --font:"), css.indexOf("/* ---------- Base"));
const consumed = new Set([...read("console.css").matchAll(/var\((--[\w-]+)/g)].map((m) => m[1]));
for (const name of consumed) {
  const defined = (lightTokens.has(name) && darkTokens.has(name)) || shared.includes(`${name}:`);
  assert.ok(defined, `console.css reads ${name}; local.css must define it`);
}
for (const cls of [".badge", ".badge.ok", ".badge.warn", ".badge.bad", ".badge.info", ".panel", ".section-heading", ".help"]) {
  assert.ok(css.includes(`${cls} {`) || css.includes(`${cls},`), `local.css styles ${cls}`);
}

const hex = (tokens, name) => {
  const v = tokens.get(`--${name}`);
  assert.match(v ?? "", /^#[0-9a-fA-F]{6}$/, `token --${name} is a six-digit hex colour`);
  return v;
};
const rgb = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
const luminance = (h) => {
  const [r, g, b] = rgb(h).map((v) => v / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
const ratio = (a, b) => { const [x, y] = [luminance(a), luminance(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
// A colour at the given opacity over a background: how a 12 % tint square or a translucent ring really looks.
const over = (fg, bg, alpha) => `#${rgb(fg).map((v, i) => Math.round(v * alpha + rgb(bg)[i] * (1 - alpha)).toString(16).padStart(2, "0")).join("")}`;

const surfaces = ["canvas", "panel", "sunken", "raised"];
const status = ["ok", "warn", "bad", "info", "neutral"];
const textPairs = [
  ...surfaces.flatMap((s) => [["text", s], ["muted", s]]),
  ["accent", "canvas"], ["accent", "panel"], ["accent", "sunken"], ["accent-press", "canvas"], ["accent-press", "panel"], ["accent-press", "sunken"],
  ["on-accent", "accent"], ["on-accent", "accent-press"],
  ["danger", "panel"], ["danger", "canvas"], ["danger", "bad-bg"], ["on-danger", "danger"],
  ["bad", "panel"], ["bad", "canvas"],
  ["text", "line"], ["muted", "info-bg"], ["panel", "ok"],
  ["on-topbar", "console-bg"],
  ...status.map((s) => [s, `${s}-bg`]),
  ...status.map((s) => ["text", `${s}-bg`]),
];
for (const [theme, tokens] of [["light", lightTokens], ["dark", darkTokens]]) {
  for (const [fg, bg] of textPairs) {
    assert.ok(ratio(hex(tokens, fg), hex(tokens, bg)) >= 4.5, `${theme} ${fg} on ${bg} is at least 4.5:1`);
  }
  // Controls, rings and graphics: 3:1 against every surface they can sit on.
  for (const s of surfaces) {
    assert.ok(ratio(hex(tokens, "control-border"), hex(tokens, s)) >= 3, `${theme} control border on ${s} is at least 3:1`);
    assert.ok(ratio(hex(tokens, "focus"), hex(tokens, s)) >= 3, `${theme} focus ring on ${s} is at least 3:1`);
  }
  // The cursor ring keeps its colour while it pulses (only the glow around it animates), so the 3:1 above is the whole requirement.
  // Saturated hues: the line icon on a round button / stat bar sits on panel or sunken; the glyph on a solid circle uses --on-hue.
  for (const hue of ["red", "orange", "green", "blue", "purple", "magenta", "teal", "yellow", "cyan", "grey", "black"]) {
    const c = hex(tokens, `c-${hue}`);
    for (const s of surfaces) assert.ok(ratio(c, hex(tokens, s)) >= 3, `${theme} hue ${hue} on ${s} is at least 3:1`);
    assert.ok(ratio(hex(tokens, "on-hue"), c) >= 3, `${theme} on-hue glyph on ${hue} is at least 3:1`);
  }
  assert.ok(ratio(hex(tokens, "accent"), hex(tokens, "sunken")) >= 3, `${theme} progress fill on its trough is at least 3:1`);
  // The primary bar carries only large bold text (28 px label, 19 px meta), so 3:1.
  assert.ok(ratio(hex(tokens, "on-bar"), hex(tokens, "bar")) >= 3, `${theme} primary bar text is at least 3:1`);
  assert.ok(ratio(hex(tokens, "c-cyan"), hex(tokens, "canvas")) >= 3, `${theme} cyan HOME title on the canvas is at least 3:1 (24 px+ bold)`);
  for (const dest of ["deploy", "vms", "console", "updates", "recovery", "system"]) {
    const hue = hex(tokens, `dest-${dest}`);
    for (const s of ["panel", "canvas"]) assert.ok(ratio(hue, hex(tokens, s)) >= 3, `${theme} destination ${dest} on ${s} is at least 3:1`);
    assert.ok(ratio(hex(tokens, "on-hue"), hue) >= 3, `${theme} on-hue glyph on destination ${dest} is at least 3:1`);
  }
}

// Fixed saturated colours (the same in both themes): tile labels and pills, avatar initials, header bands, hero cards, the toast.
const fixed = new Map([...shared.matchAll(/(--[\w-]+):\s*(#[0-9a-fA-F]{6})\s*;/g)].map((m) => [m[1], m[2]]));
const f = (name) => { assert.ok(fixed.has(`--${name}`), `shared block defines --${name}`); return fixed.get(`--${name}`); };
const WHITE = "#FFFFFF";
for (const hue of ["red", "orange", "green", "blue", "purple", "magenta", "teal", "yellow"]) {
  for (const stop of ["a", "b"]) {
    const tile = f(`g-${hue}-${stop}`);
    // Tile name and state labels sit on a dark pill (78 % near-black) over the tile colour: white text, 4.5:1.
    assert.ok(ratio(WHITE, over("#101010", tile, 0.72)) >= 4.5, `white label on the pill over tile ${hue}-${stop} is at least 4.5:1`);
    // Avatar initials: white on the tile colour mixed 60 % with black, large bold text: 3:1.
    assert.ok(ratio(WHITE, over("#000000", tile, 0.4)) >= 3, `white initial on avatar ${hue}-${stop} is at least 3:1`);
  }
}
for (const pill of ["ok", "warn", "bad", "info", "off"]) assert.ok(ratio(f(`pill-${pill}`), over("#101010", f("g-yellow-a"), 0.78)) >= 3, `pill dot ${pill} on the lightest pill background is at least 3:1`);
for (const band of ["green", "orange", "cyan", "blue", "purple", "red"]) {
  assert.ok(ratio(WHITE, f(`band-${band}`)) >= 4.5, `white text on the ${band} header band is at least 4.5:1`);
  assert.ok(ratio(WHITE, over("#000000", f(`band-${band}`), 0.18)) >= 4.5, `white text on the darker end of the ${band} band is at least 4.5:1`);
  for (const stop of ["a", "b"]) assert.ok(ratio(WHITE, f(`hg-${band}-${stop}`)) >= 4.5, `white text on the ${band} hero card (${stop}) is at least 4.5:1`);
  // The white pill button on a hero card shows the card's own deep colour.
  assert.ok(ratio(f(`hg-${band}-a`), WHITE) >= 4.5, `${band} hero colour on the white pill is at least 4.5:1`);
}
assert.ok(ratio(f("hg-grey-a"), WHITE) >= 4.5 && ratio(WHITE, f("hg-grey-b")) >= 4.5, "grey hero card holds 4.5:1");
assert.ok(ratio(f("toast-text"), f("toast-bg")) >= 4.5 && ratio(f("toast-muted"), f("toast-bg")) >= 4.5, "toast text on its dark pill is at least 4.5:1");

// Motion: the budget tokens exist, reduced motion zeroes every duration but the tap, and springs have a fallback.
for (const name of ["dur-tap", "dur-exit", "dur-enter", "dur-snap", "dur-decide", "ease-out", "ease-snap", "ease-pop"]) {
  assert.ok(new RegExp(`--${name}:`).test(shared), `motion token --${name} is defined`);
}
const reduced = css.slice(css.indexOf("@media (prefers-reduced-motion: reduce)"), css.indexOf("@media (prefers-contrast: more)"));
for (const name of ["dur-exit", "dur-enter", "dur-snap", "dur-decide"]) assert.match(reduced, new RegExp(`--${name}: \\.01ms`), `reduced motion zeroes --${name}`);
assert.ok(!/--dur-tap/.test(reduced), "reduced motion keeps --dur-tap");
assert.match(reduced, /--ease-snap: var\(--ease-out\)/, "reduced motion turns springs into the plain ease");
for (const rule of [".track.moving .fill", ".track.moving .breath", ".btn.is-shaking", ":focus-visible", ".tile.enter", ".dots i", ".switch input:focus-visible + .switch-track"]) assert.ok(reduced.includes(rule), `reduced motion removes ${rule} animation`);
// Every looping animation outside the reduced block is switched off inside it.
for (const [, selectors] of css.replace(reduced, "").matchAll(/^\s*([^{}\n]+)\{[^}]*animation:[^;}]*infinite/gm)) {
  for (const selector of selectors.split(",").map((s) => s.trim())) assert.ok(reduced.includes(selector), `reduced motion stops the looping ${selector}`);
}
assert.match(css, /@supports \(transition-timing-function: linear\(0, 1\)\)/, "linear() springs are guarded by @supports with a cubic-bezier fallback");
assert.match(css, /@media \(prefers-contrast: more\)/, "high-contrast rules exist");

// The browser's top-bar colour follows the canvas: the page's static tag and the theme code both use the canvas tokens.
const canvas = [lightTokens, darkTokens].map((tokens) => hex(tokens, "canvas").toUpperCase());
assert.ok(read("../public/local.html").toUpperCase().includes(`NAME="THEME-COLOR" CONTENT="${canvas[0]}"`), "local.html theme-color is the light canvas");
assert.ok(read("local-feedback.ts").toUpperCase().includes(`LIGHT: "${canvas[0]}", DARK: "${canvas[1]}"`), "local-feedback.ts theme colours are the canvas tokens");

// Assets and style rules: same-origin paths only (the CSP allows no other source), sentence case.
const urls = [...css.matchAll(/url\(\s*["']?([^"')]+)/g)].map((m) => m[1]);
assert.ok(urls.length >= 4, "local.css names its fonts and lockups");
for (const url of urls) assert.match(url, /^\/(fonts\/|nex-)/, `url(${url}) is a same-origin host asset`);
assert.ok(urls.includes("/fonts/nunito/Nunito-latin.woff2") && urls.includes("/fonts/atkinson-hyperlegible-mono/AtkinsonHyperlegibleMono-latin.woff2"), "font paths match the font contract");
assert.ok(urls.includes("/nex-core-lockup-dark.svg"), "the dark lockup is used");
assert.ok(!/text-transform:\s*uppercase/.test(css), "no uppercase transform: sentence case everywhere");
assert.ok(/--font: "Nex Host Sans"/.test(css) && /--font-mono: "Nex Host Mono"/.test(css), "font stacks lead with the host families");

// Execute the real shell, sign-in handlers and fetch wrapper with deterministic hooks.
// Only presentation, timers and unrelated screens are stubbed; no browser/host is required.
const apiModule = bundleTestModule(new URL("./local-api.ts", import.meta.url), "local-signin-api");
const hooksModule = "data:text/javascript," + encodeURIComponent(
  ["useState", "useRef", "useMemo", "useEffect", "useId"].map(name => `export const ${name}=(...args)=>globalThis.__nexSignInHooks.${name}(...args);`).join("\n")
);
const moduleURL = source => "data:text/javascript," + encodeURIComponent(source);
const uiNames = "Avatar Banner Button Clock ConnectionGlyph HintBar HostLabel LockClock PageHead ProgressTrack Segmented Sheet SoundButton SoundSwitch StatusBadge TopBar ToastHost".split(" ");
const uiModule = moduleURL(uiNames.map(name => `export const ${name}=${JSON.stringify(name)};`).join("\n") + `
  export const formatAge=()=>"", tileColour=()=>"", useHintKeys=()=>{}, useNow=()=>0, toast=()=>{};
  export const usePending=()=>[false, async task=>await task()];
`);
mkdirSync(testCacheDir, { recursive: true });
const signInFile = `${testCacheDir}/local-signin-interactive.mjs`;
writeFileSync(signInFile, transformSync(read("local.tsx")
  .replace(/initPreferences\(\);\s*createRoot\([^\n]+/, "")
  + "\nexport { App, SignInForm };", { loader: "tsx", format: "esm", jsx: "automatic" }).code
  .replace('from "react"', `from ${JSON.stringify(hooksModule)}`)
  .replace('from "react-dom/client"', `from ${JSON.stringify(moduleURL("export const createRoot=()=>({render(){}});"))}`)
  .replace('from "./console"', `from ${JSON.stringify(moduleURL('export const Console="Console";'))}`)
  .replace('from "./local-api"', `from ${JSON.stringify(moduleURL(`
    export { ApiError, createApi } from ${JSON.stringify(apiModule)};
    export const useKeepAlive=()=>({warn:false}), useUpdateRunning=()=>false;
    export const usePolling=(poll, interval, enabled)=>{if(enabled && interval===5000) globalThis.__nexSignInRefresh=poll;};
  `))}`)
  .replace('from "./local-deploy"', `from ${JSON.stringify(moduleURL('export const DeployView="DeployView";'))}`)
  .replace('from "./local-feedback"', `from ${JSON.stringify(moduleURL(`
    export const feedback=()=>{}, initPreferences=()=>{}, setThemePreference=()=>{}, themeChoices=[], useThemePreference=()=>"light";
  `))}`)
  .replace('from "./local-updates"', `from ${JSON.stringify(moduleURL('export const isAwaitingRestart=()=>!!globalThis.__nexRestarting, LocalUpdates="LocalUpdates";'))}`)
  .replace('from "./local-overview"', `from ${JSON.stringify(moduleURL('export const Overview="Overview";'))}`)
  .replace('from "./local-ui"', `from ${JSON.stringify(uiModule)}`)
  .replace('import "./local.css";', ""));
const { App, SignInForm } = await import(`file://${signInFile}`);
const nodes = node => Array.isArray(node) ? node.flatMap(nodes) : node?.props ? [node, ...nodes(node.props.children), ...nodes(node.props.actions), ...nodes(node.props.left), ...nodes(node.props.right)] : [];
const settle = () => new Promise(resolve => setImmediate(resolve));
function component(Component, props = {}) {
  const slots = [];
  let cursor, effects, tree;
  const hooks = {
    useState(initial) {
      const i = cursor++;
      if (!(i in slots)) slots[i] = typeof initial === "function" ? initial() : initial;
      return [slots[i], next => { slots[i] = typeof next === "function" ? next(slots[i]) : next; }];
    },
    useRef(initial) { const i = cursor++; return slots[i] ??= { current: initial }; },
    useMemo(factory) { const i = cursor++; return slots[i] ??= factory(); },
    useId() { return `signin-${cursor++}`; },
    useEffect(effect, deps) {
      const i = cursor++;
      if (!(i in slots) || deps.some((dep, j) => dep !== slots[i][j])) effects.push(effect);
      slots[i] = deps;
    },
  };
  return {
    props,
    render() {
      cursor = 0; effects = []; globalThis.__nexSignInHooks = hooks;
      tree = Component(props); effects.forEach(effect => effect()); return tree;
    },
    find(type) { return nodes(tree).find(node => node.type === type); },
  };
}
const response = (status, body) => () => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const unauthorized = response(401, { error: "Authentication required" });
const outage = () => { throw new TypeError("Connection lost"); };
const originalFetch = globalThis.fetch, originalWindow = globalThis.window;
globalThis.window = { setTimeout() {} };
try {
  async function scenario(replies, expired = false) {
    const calls = [];
    globalThis.fetch = async (url, options) => {
      calls.push([url, options.method]);
      assert.ok(replies.length, "every request has an explicit response");
      return replies.shift()();
    };
    const app = component(App);
    app.render(); await settle(); app.render();
    if (expired) {
      await app.find(SignInForm).props.onSignIn("example-password");
      await app.find(SignInForm).props.reconnect();
      app.render();
      assert.ok(app.find("Sheet"), "the existing session expires in place");
    }
    const form = component(SignInForm, { ...app.find(SignInForm).props });
    const render = () => {
      app.render(); Object.assign(form.props, app.find(SignInForm).props); form.render();
    };
    render();
    return {
      calls, app, form, render,
      async submit() {
        form.find("form").props.onSubmit({ preventDefault() {} }); await settle(); render();
      },
      async retry() {
        const retry = nodes(form.render()).find(node => node.type === "Button" && node.props.children === "Retry connection");
        assert.ok(retry, "the outage offers reconnection");
        retry.props.onClick(); await settle(); render();
      },
    };
  }
  for (const expired of [false, true]) {
    const replies = [
      unauthorized,
      ...(expired ? [response(200, { username: "root", csrf_token: "example-token" }), unauthorized] : []),
      outage, outage, response(503, { error: "Host is restarting" }), unauthorized,
    ];
    const test = await scenario(replies, expired);
    await test.submit();
    assert.equal(test.form.find("Banner").props.title, "Nex Core could not be reached", "failed login reports its outage");
    await test.retry();
    assert.equal(test.form.find("Banner").props.children, "This host did not answer.", "a failed reconnect still reports the current network outage");
    await test.retry();
    assert.equal(test.form.find("Banner").props.children, "Host is restarting", "the latest failed probe replaces the old login outage");
    await test.retry();
    assert.equal(test.form.find("Banner"), undefined, "a reachable unauthenticated host clears the obsolete outage");
    assert.equal(test.form.find("input").props.value, "root", "reconnection leaves sign-in available");
    assert.equal(test.form.find("SoundSwitch"), undefined, "sign-in does not include the large settings sound switch");
    assert.ok(test.app.find("SoundButton"), "sign-in recovery retains the compact shell sound control");
    assert.equal(replies.length, 0, "all retries actually probe the host");
    assert.ok(test.calls.every(([url]) => url === "/api/local/v1/session"), "session recovery uses the existing session API");
  }
  {
    const test = await scenario([outage, unauthorized, unauthorized]);
    await test.submit();
    assert.ok(nodes(test.form.render()).some(node => node.props.role === "alert" && /password was not accepted/.test(node.props.children)));
    await test.retry();
    assert.equal(test.form.find("Banner"), undefined, "reconnection clears the shell's outage");
    assert.ok(nodes(test.form.render()).some(node => node.props.role === "alert" && /password was not accepted/.test(node.props.children)), "reconnection preserves an unrelated credential error");
  }
  {
    const replies = [
      response(200, { username: "root", csrf_token: "example-token" }),
      response(200, { hostname: "example-host", preflight: { ready: true } }),
      response(200, [{ id: "example-vm", name: "Example VM", state: "running" }]),
      response(200, []),
    ];
    globalThis.fetch = async () => {
      assert.ok(replies.length, "each shell request has a fixture response");
      return replies.shift()();
    };
    const app = component(App);
    const connecting = app.render();
    assert.ok(app.find("SoundButton"), "connecting offers the compact sound control");
    assert.ok(nodes(connecting).some(node => node.props.className === "signin-tools"), "standalone sound control has a top-right placement");
    await settle(); app.render();
    assert.equal(app.find("ConnectionGlyph").props.label, "Connecting to host", "an authenticated session alone is not a fresh host observation");
    await globalThis.__nexSignInRefresh(); app.render();
    const home = () => nodes(app.render()).find(node => node.type === "button" && node.props["aria-label"] === "Nex Core home");
    assert.equal(home().props.type, "button", "the home logo uses a keyboard-operable native button");
    assert.equal(app.find("SoundButton").type, "SoundButton", "signed-in topbar retains the compact sound control");
    assert.equal(app.find("Meter"), undefined, "the redundant battery-like VM meter is removed");
    assert.equal(nodes(app.render()).filter(node => node.type === "Avatar").length, 1, "only the signed-in identity avatar remains");
    assert.equal(app.find("Avatar").props.online, undefined, "the identity does not imply host reachability");
    assert.equal(app.find("ConnectionGlyph").props.label, "Host connected", "host reachability follows fresh observations");
    app.find("Overview").props.onOpenSettings(); app.render();
    assert.ok(app.find("SoundSwitch"), "Settings keeps the labelled sound preference switch");
    app.find("Sheet").props.onClose(); app.render();

    app.find("Overview").props.setOpen("example-vm"); app.render();
    assert.equal(app.find("Overview").props.open, "example-vm");
    home().props.onClick(); app.render();
    assert.equal(app.find("Overview").props.open, null, "home clears the selected VM detail");
    app.find("Overview").props.onOpenConsole({ id: "example-vm", name: "Example VM" }); app.render();
    assert.ok(app.find("Console"), "opening a VM console changes the screen");
    home().props.onClick(); app.render();
    assert.ok(app.find("Overview"), "home returns from a VM console");
    assert.equal(app.find("Console"), undefined, "the console is no longer selected");

    app.find("Overview").props.onDeploy(); app.render();
    app.find("DeployView").props.onPendingChange(true); app.render();
    assert.equal(home().props.disabled, true, "home is unavailable during host acceptance");
    home().props.onClick(); app.render();
    assert.equal(app.find("Sheet"), undefined, "a pending deployment cannot be abandoned through home");
    assert.ok(app.find("DeployView"));
    app.find("DeployView").props.onPendingChange(false); app.render();
    home().props.onClick(); app.render();
    assert.equal(app.find("Sheet").props.title, "Leave deployment?", "home confirms loss of deployment settings");
    assert.ok(nodes(app.render()).some(node => node.type === "p" && /leaving does not cancel it/.test(node.props.children)), "the confirmation explains that accepted host work continues");
    const button = label => nodes(app.render()).find(node => node.type === "Button" && node.props.children === label);
    button("Keep editing").props.onClick(); app.render();
    assert.ok(app.find("DeployView"), "canceling discard keeps the deployment screen mounted");
    assert.equal(app.find("Sheet"), undefined);
    home().props.onClick(); app.render();
    button("Discard settings and go home").props.onClick(); app.render();
    assert.ok(app.find("Overview"), "confirmed discard returns home");

    app.find("Overview").props.onOpenUpdates(); app.render();
    globalThis.__nexRestarting = true;
    assert.equal(home().props.disabled, true, "home is disabled while the host restarts");
    home().props.onClick(); app.render();
    assert.ok(app.find("LocalUpdates"), "home does not bypass the restart lock");
    globalThis.__nexRestarting = false;
    home().props.onClick(); app.render();
    assert.ok(app.find("Overview"), "home becomes available once the restart lock clears");
    assert.equal(replies.length, 0);
  }
} finally {
  globalThis.fetch = originalFetch; globalThis.window = originalWindow;
  delete globalThis.__nexSignInHooks;
  delete globalThis.__nexSignInRefresh; delete globalThis.__nexRestarting;
}
console.log("local ok");
