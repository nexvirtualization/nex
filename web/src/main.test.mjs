// SPDX-License-Identifier: AGPL-3.0-only
// Deterministic hooks drive the App shell in main.tsx.
import assert from "node:assert/strict";
import { getEventListeners } from "node:events";
import { transformSync } from "esbuild";
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { bundleTestModule, testCacheDir } from "./test-helpers.mjs";

mkdirSync(testCacheDir, { recursive: true });
const srcRoot = fileURLToPath(new URL(".", import.meta.url));
const moduleURL = code => "data:text/javascript," + encodeURIComponent(code);
const read = name => readFileSync(new URL(name, import.meta.url), "utf8");

// Source checks

// App recreates api on every render, so a useEffect that depends on it would rerun each time.
function collectTsxFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...collectTsxFiles(full));
    else if (entry.isFile() && entry.name.endsWith(".tsx")) out.push(full);
  }
  return out;
}

const tsxFiles = collectTsxFiles(srcRoot);
assert.ok(tsxFiles.length > 0, "must discover .tsx files under web/src/");
assert.ok(
  tsxFiles.some(file => file.includes("/controller-ui/")),
  "recursive .tsx scan must include web/src/controller-ui/",
);
for (const file of tsxFiles) {
  const rel = file.slice(srcRoot.length);
  assert.doesNotMatch(
    readFileSync(file, "utf8"),
    /\}, \[[^\]]*\bapi\b[^\]]*\]\);/,
    `${rel} must not list api as an effect dependency`,
  );
}

// The sign-in form hides the Controller's raw 401 message.
const mainSource = read("./main.tsx");
const lazySource = read("./lazy-screens.tsx");
assert.match(
  mainSource,
  /status === 401 \? new Error\("The username or password is incorrect\."\)/,
  "main.tsx must translate 401 sign-in failures to a friendly sentence",
);

for (const [label, source] of [
  ["main.tsx", mainSource],
  ["lazy-screens.tsx", lazySource],
]) {
  assert.doesNotMatch(source, /\bmap-console\b/, `${label} must not import map-console`);
  assert.doesNotMatch(source, /\buplot\b/i, `${label} must not import uplot`);
}

// Interactive shell harness

const uiCoreMockFile = `${testCacheDir}/main-controller-core-mock.mjs`;
writeFileSync(
  uiCoreMockFile,
  "export function MantineProvider({ children }) { return children; }\n",
);

const themeMockFile = `${testCacheDir}/main-controller-theme-mock.mjs`;
writeFileSync(
  themeMockFile,
  "export const nexTheme = {};\nexport const nexCssVariablesResolver = () => ({});\n",
);

const authMockFile = `${testCacheDir}/main-auth-views-mock.mjs`;
writeFileSync(
  authMockFile,
  "export function ConnectingView(props) { return props; }\nexport function LoginView(props) { return props; }\n",
);

const lazyMockFile = `${testCacheDir}/main-lazy-screens-mock.mjs`;
writeFileSync(
  lazyMockFile,
  "export function LazyControllerConsole(props) { return props; }\nexport function LazyScreen({ children }) { return children; }\n",
);

const modules = {
  react: moduleURL(
    'export const Fragment = Symbol.for("react.fragment");\n' +
      ["useState", "useRef", "useEffect", "useMemo", "startTransition"]
        .map(name => `export const ${name} = (...args) => globalThis.__nexMainHooks.${name}(...args);`)
        .join("\n"),
  ),
  "react-dom/client": moduleURL("export const createRoot = () => ({ render() {} });"),
  "@mantine/core": `file://${uiCoreMockFile}`,
  "./controller-ui/theme": `file://${themeMockFile}`,
  "./controller-ui/pages/AuthViews": `file://${authMockFile}`,
  "./lazy-screens": `file://${lazyMockFile}`,
  "./vm-operations": bundleTestModule(new URL("./vm-operations.ts", import.meta.url), "main-vm-operations"),
  "./labels": moduleURL(
    "export const capitalize = value => value.charAt(0).toUpperCase() + value.slice(1), taskTitle = task => task.kind, statusLabel = value => value, sentence = value => value;",
  ),
  "./cluster-convergence": bundleTestModule(
    new URL("./cluster-convergence.ts", import.meta.url),
    "main-cluster-convergence",
  ),
  "./inventory-data": bundleTestModule(
    new URL("./inventory-data.ts", import.meta.url),
    "main-inventory-data",
  ),
  "./dock": bundleTestModule(new URL("./dock.ts", import.meta.url), "main-dock-model"),
  "./overview-model": bundleTestModule(
    new URL("./overview-model.ts", import.meta.url),
    "main-overview-model",
  ),
  "./session": moduleURL(
    "export const signedInBefore = () => globalThis.__nexMainSignedInBefore !== false, rememberSignedIn = () => {};",
  ),
  "./vm-draft": moduleURL("export const dropSucceededDrafts = () => {};"),
  "./access": bundleTestModule(new URL("./access.ts", import.meta.url), "main-access"),
  "./backup-held": moduleURL("export const forgetHeld = () => {}; export const shownInSetup = new Set();"),
  "./theme": moduleURL(
    'export const themeKey = "theme", applyTheme = () => {}, resolvedTheme = t => t === "dark" ? "dark" : "light", watchSystemTheme = () => {};',
  ),
  "./apps-model": moduleURL(
    "export const useApps = () => ({ reports: {}, catalogues: {}, errors: {}, catalogueErrors: {}, find() {}, refresh() {}, loadCatalogue() {}, soon() {} });",
  ),
  "./app-files-model": bundleTestModule(
    new URL("./app-files-model.ts", import.meta.url),
    "main-app-files-model",
  ),
  "./controller-ui/routes": bundleTestModule(new URL("./controller-ui/routes.ts", import.meta.url), "main-controller-routes"),
};

const appFile = `${testCacheDir}/main-interactive.mjs`;
writeFileSync(
  appFile,
  transformSync(mainSource, {
    loader: "tsx",
    format: "esm",
    jsx: "automatic",
    define: { __NEX_DEMO__: "false" },
  })
    .code.replace(/import\s+"[^"]+\.css";/g, "")
    .replace(/from "([^"]+)"/g, (original, path) =>
      modules[path] ? `from ${JSON.stringify(modules[path])}` : original,
    ),
);

const nodes = node =>
  Array.isArray(node)
    ? node.flatMap(nodes)
    : node?.props
      ? [
          node,
          ...Object.values(node.props).flatMap(value =>
            typeof value === "object" && value ? nodes(value) : [],
          ),
        ]
      : [];
const settle = () => new Promise(resolve => setImmediate(resolve));
const deferred = () => {
  let resolve;
  const promise = new Promise(done => {
    resolve = done;
  });
  return { promise, resolve };
};

const host = {
  id: "h1",
  cluster_id: "moving",
  hostname: "host-1",
  connection: "fresh",
  revoked: false,
  inventory: {},
};
const initial = {
  sites: [
    { id: "source", name: "Source" },
    { id: "destination", name: "Destination" },
  ],
  clusters: [
    { id: "existing", site_id: "destination", name: "Existing" },
    { id: "moving", site_id: "source", name: "Moving", master_host_id: "h1" },
  ],
  hosts: [host],
  operations: [],
  audit: [],
  storage: [],
  networks: [],
  media: [],
  vms: [
    {
      id: "vm-1",
      name: "Guest",
      host_id: "h1",
      cluster_id: "moving",
      state: "shut off",
      freshness: "fresh",
    },
  ],
};

const mounted = new Set();
function component(Comp) {
  const slots = [];
  const transitions = [];
  const cleanups = new Map();
  let cursor;
  let effects;
  let tree;
  let transitioning = false;
  const hooks = {
    useState(init) {
      const i = cursor++;
      if (!(i in slots)) slots[i] = typeof init === "function" ? init() : init;
      return [
        slots[i],
        next => {
          const update = () => {
            slots[i] = typeof next === "function" ? next(slots[i]) : next;
          };
          if (transitioning) transitions.push(update);
          else update();
        },
      ];
    },
    useRef(init) {
      const i = cursor++;
      return (slots[i] ??= { current: init });
    },
    useMemo(compute, deps) {
      const i = cursor++;
      const previous = slots[i];
      if (!previous || !deps || deps.some((value, j) => value !== previous.deps[j])) {
        slots[i] = { deps, value: compute() };
      }
      return slots[i].value;
    },
    useEffect(effect, deps) {
      const i = cursor++;
      const previous = slots[i];
      if (!previous || !deps || deps.some((value, j) => value !== previous[j])) {
        effects.push(() => {
          cleanups.get(i)?.();
          cleanups.set(i, effect());
        });
      }
      slots[i] = deps;
    },
    startTransition(apply) {
      transitioning = true;
      try {
        apply();
      } finally {
        transitioning = false;
      }
    },
  };
  const app = {
    render() {
      cursor = 0;
      effects = [];
      globalThis.__nexMainHooks = hooks;
      tree = Comp();
      effects.forEach(effect => effect());
      return tree;
    },
    find(predicate) {
      return nodes(tree).find(predicate);
    },
    flushTransition() {
      assert.ok(transitions.length, "inventory update is scheduled as a transition");
      transitions.splice(0).forEach(apply => apply());
    },
    unmount() {
      for (const cleanup of cleanups.values()) cleanup?.();
      cleanups.clear();
      transitions.length = 0;
      mounted.delete(app);
    },
  };
  mounted.add(app);
  return app;
}

const original = Object.fromEntries(
  [
    "window",
    "document",
    "location",
    "fetch",
    "EventSource",
    "setInterval",
    "clearInterval",
    "setTimeout",
    "clearTimeout",
    "localStorage",
    "devicePixelRatio",
    "matchMedia",
  ].map(key => [key, globalThis[key]]),
);

const preferences = new Map();
const timeouts = new Map();
let timeoutID = 0;
let inventory = initial;
let sessionGate = null;
let inventoryGate = null;
let inventoryFailure = false;
let mediaFailure = false;
let snapshotFailure = false;
let recheckFailure = false;
let refreshFailure = false;
let expired = false;
let signInStatus = 200;
let sessionAccess;
let mediaOperation = { id: "media-op", kind: "vm-media", status: "queued" };

try {
  globalThis.window = new EventTarget();
  globalThis.window.history = { state: null, replaceState(state) { this.state = state; } };
  globalThis.setTimeout = (callback, _delay) => {
    const id = ++timeoutID;
    timeouts.set(id, callback);
    return id;
  };
  globalThis.clearTimeout = id => timeouts.delete(id);
  globalThis.window.setTimeout = globalThis.setTimeout;
  globalThis.window.clearTimeout = globalThis.clearTimeout;
  globalThis.devicePixelRatio = 1;
  globalThis.matchMedia = () => new EventTarget();
  globalThis.document = {
    getElementById() {},
    querySelector() {},
    addEventListener() {},
    removeEventListener() {},
    visibilityState: "visible",
    activeElement: null,
  };
  globalThis.location = {
    hash: "#/",
    origin: "https://controller.example.test",
    host: "controller.example.test",
    replace(url) {
      this.hash = url;
    },
  };
  globalThis.localStorage = {
    getItem: key => preferences.get(key) ?? null,
    setItem: (key, value) => preferences.set(key, value),
  };
  const timers = [];
  globalThis.setInterval = (callback, delay) => {
    timers.push({ callback, delay });
    return timers.length;
  };
  globalThis.clearInterval = () => {};

  const requests = [];
  globalThis.fetch = async (url, options = {}) => {
    const path = String(url).replace("/api/v1/", "");
    const method = options.method || "GET";
    requests.push([path, method, options.body]);

    if (path === "session" && method === "POST") {
      if (signInStatus !== 200) {
        return new Response(JSON.stringify({ error: "unauthorized" }), { status: signInStatus });
      }
      return new Response(
        JSON.stringify({
          username: "operator",
          csrf_token: "csrf",
          credential: "session",
          full_access: true,
          access: [],
          ...sessionAccess,
        }),
        { status: 200 },
      );
    }

    if (expired) {
      return new Response(JSON.stringify({ error: "Authentication required" }), { status: 401 });
    }

    let body;
    if (path === "session" && method === "GET") {
      if (sessionGate) await sessionGate.promise;
      body = {
        username: "operator",
        csrf_token: "csrf",
        credential: "session",
        full_access: true,
        access: [],
        ...sessionAccess,
      };
    } else if (path === "session" && method === "DELETE") {
      body = { ok: true };
    } else if (path === "permissions") {
      body = [];
    } else if (method === "POST" && path === "vms/vm-1/snapshots") {
      if (snapshotFailure) throw new Error("Snapshot response lost.");
      body = { operation: { id: "snap-op" } };
    } else if (method === "POST" && path === "storage/s1/recheck") {
      if (recheckFailure) {
        return new Response(JSON.stringify({ error: "Core refused the recheck" }), { status: 409 });
      }
      body = { operation: { id: "recheck-op" } };
    } else if (method === "POST" && /^hosts\/[^/]+\/operations$/.test(path)) {
      if (refreshFailure) throw new Error("Refresh response lost.");
      body = { id: "refresh-op", status: "queued" };
    } else if (method === "POST" && path === "vms/vm-1/media") {
      if (mediaFailure) throw new Error("Media response lost. Inspect the tray before retrying.");
      body = { operation: mediaOperation };
    } else if (method === "POST" && path === "sites") {
      body = inventory.sites[0];
    } else if (path.startsWith("state")) {
      if (inventoryFailure) throw new Error("Inventory unavailable");
      body = inventory;
      if (inventoryGate) await inventoryGate.promise;
    } else {
      if (inventoryFailure) throw new Error("Inventory unavailable");
      if (inventoryGate) await inventoryGate.promise;
      assert.ok(path in inventory, `explicit inventory fixture for ${path}`);
      body = inventory[path];
    }
    return new Response(JSON.stringify(body), { status: 200 });
  };

  const { App } = await import(`file://${appFile}`);
  const { ConnectingView, LoginView } = await import(`file://${authMockFile}`);
  const { LazyControllerConsole } = await import(`file://${lazyMockFile}`);
  const consoleNode = app => app.find(node => node.type === LazyControllerConsole);
  const loginNode = app => app.find(node => node.type === LoginView);
  const connectingNode = app => app.find(node => node.type === ConnectingView);

  async function startApp(fixture = initial, opts = {}) {
    for (const app of mounted) app.unmount();
    assert.equal(getEventListeners(window, "keydown").length, 0, "unmount releases the previous app's keyboard handler");
    inventory = fixture;
    sessionGate = opts.sessionGate ?? null;
    inventoryGate = opts.inventoryGate ?? null;
    inventoryFailure = false;
    mediaFailure = false;
    snapshotFailure = false;
    recheckFailure = false;
    refreshFailure = false;
    signInStatus = 200;
    expired = opts.signedOut === "expired";
    globalThis.__nexMainSignedInBefore = opts.signedOut !== "never";
    const app = component(App);
    app.render();
    if (!opts.skipSettle) {
      await settle();
      app.render();
      await settle();
      app.render();
    }
    return app;
  }

  // Only a successful task can leave a completion notice.
  for (const [status, done, shown] of [
    ["succeeded", "web-1 deleted.", "web-1 deleted."],
    ["failed", "web-1 deleted.", ""],
    ["succeeded", undefined, ""],
  ]) {
    const app = await startApp(initial);
    const poll = timers.findLast(timer => timer.delay === 10000).callback;
    const turn = async state => {
      inventory = { ...initial, operations: [{ id: "delete-1", kind: "vm-delete", host_id: host.id, status: state }] };
      poll();
      await settle();
      app.flushTransition();
      app.render();
      app.render();
      return consoleNode(app).props.notice;
    };
    consoleNode(app).props.ctx.onNotice("Delete queued for web-1.", "delete-1", done);
    app.render();
    if (done) assert.equal(await turn("running"), "Delete queued for web-1.", "the queued notice stays while the task runs");
    assert.equal(await turn(status), shown, `${status} task, done text ${done}`);
  }
  inventory = initial;

  // An open setup window tells its own failure, so the page stays quiet about that one and no other.
  {
    const { shownInSetup } = await import(modules["./backup-held"]);
    const app = await startApp(initial);
    const poll = timers.findLast(timer => timer.delay === 10000).callback;
    const fail = async id => {
      for (const status of ["running", "failed"]) {
        inventory = { ...initial, operations: [{ id, kind: "backup-repository-register", host_id: host.id, status, error: `${id} refused.` }] };
        poll();
        await settle();
        app.flushTransition();
        app.render();
        app.render();
      }
      return consoleNode(app).props.actionError;
    };
    shownInSetup.add("register-1");
    assert.equal(await fail("register-1"), "", "the open window tells it");
    assert.match(await fail("register-2"), /Register-2 refused\.$/, "any other failure still shows");
    shownInSetup.delete("register-1");
    assert.match(await fail("register-1"), /Register-1 refused\.$/, "the same one shows once the window is closed");
  }
  inventory = initial;

  // Escape closes the newest result, and only a press with none showing reaches the dialog behind it.
  {
    const app = await startApp(initial);
    let dialogClosed = 0;
    const dialog = event => { if (event.key === "Escape") dialogClosed++; };
    globalThis.window.addEventListener("keydown", dialog, { capture: true });
    const press = (extra = {}) => {
      globalThis.window.dispatchEvent(Object.assign(new Event("keydown", { cancelable: true }), { key: "Escape", ...extra }));
      app.render();
      app.render();
      return [consoleNode(app).props.actionError, consoleNode(app).props.notice, dialogClosed];
    };
    await consoleNode(app).props.onAction(async () => { throw new Error("Start refused."); });
    app.render();
    consoleNode(app).props.ctx.onNotice("Delete queued for web-1.", "", "", "error");
    app.render();
    app.render();
    assert.equal(consoleNode(app).props.noticeTone, "error");
    assert.deepEqual(press({ key: "Enter" }), ["Start refused.", "Delete queued for web-1.", 0]);
    assert.deepEqual(press(), ["Start refused.", "", 0], "the newest result closes first");
    assert.deepEqual(press({ repeat: true }), ["Start refused.", "", 0], "holding the key closes nothing more");
    assert.deepEqual(press(), ["", "", 0]);
    assert.deepEqual(press({ repeat: true }), ["", "", 0], "holding the key does not close the dialog either");
    assert.deepEqual(press(), ["", "", 1], "the next press closes the dialog");

    // A console or terminal keeps its own Escape, whatever is showing.
    consoleNode(app).props.ctx.onNotice("Delete queued for web-1.");
    app.render();
    app.render();
    for (const screen of ["terminal-screen", "console-screen"]) {
      const before = dialogClosed;
      const sent = Object.defineProperty(new Event("keydown", { cancelable: true }), "target", {
        value: { closest: selectors => selectors.split(", ").includes(`.${screen}`) ? {} : null },
      });
      globalThis.window.dispatchEvent(Object.assign(sent, { key: "Escape" }));
      app.render();
      assert.deepEqual([consoleNode(app).props.notice, dialogClosed, sent.defaultPrevented], ["Delete queued for web-1.", before + 1, false], screen);
    }

    // A console page has one line for both results: Escape closes the one it shows, not the newer notice behind it.
    location.hash = "#/console/vm/vm-1";
    globalThis.window.dispatchEvent(new Event("hashchange"));
    app.render();
    app.render();
    await consoleNode(app).props.onAction(async () => { throw new Error("Start refused."); });
    app.render();
    consoleNode(app).props.ctx.onNotice("Delete queued for web-1.");
    app.render();
    app.render();
    assert.deepEqual(press().slice(0, 2), ["", "Delete queued for web-1."]);
    assert.deepEqual(press().slice(0, 2), ["", ""]);
    location.hash = "#/overview";
    globalThis.window.dispatchEvent(new Event("hashchange"));
    globalThis.window.removeEventListener("keydown", dialog, { capture: true });
  }

  // An unresolved session shows the connecting screen until sign-in status is known.
  {
    const pendingSession = deferred();
    const connecting = await startApp(initial, { sessionGate: pendingSession, skipSettle: true });
    assert.ok(connectingNode(connecting), "ConnectingView shown while session is undefined");
    assert.equal(loginNode(connecting), undefined);
    assert.equal(consoleNode(connecting), undefined);
    pendingSession.resolve();
    await settle();
    connecting.render();
    await settle();
    connecting.render();
    assert.ok(consoleNode(connecting), "renders LazyControllerConsole once session resolves");

    const signedOut = await startApp(initial, { signedOut: "never" });
    assert.ok(loginNode(signedOut), "LoginView shown when signed out");
    assert.equal(consoleNode(signedOut), undefined);

    // 401 sign-in error produces friendly sentence.
    signInStatus = 401;
    await loginNode(signedOut).props.onSignIn("operator", "wrong");
    signedOut.render();
    assert.equal(
      loginNode(signedOut).props.error,
      "The username or password is incorrect.",
      "401 sign-in surfaces friendly error sentence",
    );

    // Successful sign-in mounts LazyControllerConsole.
    signInStatus = 200;
    await loginNode(signedOut).props.onSignIn("operator", "correct");
    await settle();
    signedOut.render();
    await settle();
    signedOut.render();
    assert.ok(consoleNode(signedOut), "successful sign-in renders LazyControllerConsole");
  }

  // Session expiry closes management forms and returns to sign-in.
  {
    const app = await startApp(initial);
    const poll = timers.findLast(timer => timer.delay === 10000).callback;
    consoleNode(app).props.ctx.dialogs.removeCluster("moving");
    app.render();
    assert.equal(consoleNode(app).props.managementForm, "remove-cluster");
    assert.equal(consoleNode(app).props.managementTargetID, "moving");

    expired = true;
    poll();
    await settle();
    app.render();
    assert.ok(loginNode(app), "session expiry returns to LoginView");

    expired = false;
    await loginNode(app).props.onSignIn("operator", "correct");
    await settle();
    app.render();
    await settle();
    app.render();
    assert.ok(consoleNode(app), "re-sign-in mounts LazyControllerConsole");
    assert.equal(
      consoleNode(app).props.managementForm,
      null,
      "managementForm stays closed after session expiry and re-sign-in",
    );
  }

  // Dismissals stay in localStorage without API calls. They survive failed refreshes
  // and must leave new failures visible.
  {
    const failed = id => ({
      id,
      kind: "app-backup-now",
      host_id: host.id,
      status: "failed",
      updated_at: new Date(Date.now() - 15 * 60 * 60 * 1000).toISOString(),
    });
    const operations = Array.from({ length: 7 }, (_, i) => failed(`failure-${i}`));
    operations.push({ ...failed("unlisted-host-failure"), host_id: "unlisted-host" });
    const fixture = {
      ...initial,
      hosts: [{ ...host, connection: "stale" }],
      operations,
    };
    const clearing = await startApp(fixture);
    const links = app => consoleNode(app).props.conditionsFor("").map(c => c.href);
    const poll = timers.findLast(timer => timer.delay === 10000).callback;
    assert.equal(links(clearing).length, 6, "one live condition and five recent failures");

    const beforeClear = requests.length;
    consoleNode(clearing).props.onClearConditions("");
    clearing.render();
    assert.deepEqual(links(clearing), [], "clear empties conditions immediately");
    assert.deepEqual(
      JSON.parse(preferences.get("nex.dismissed-tasks")),
      operations.slice(0, 7).map(o => o.id),
      "clear dismisses only eligible tasks into localStorage",
    );
    assert.equal(requests.length, beforeClear, "clear makes no API request");

    inventoryFailure = true;
    poll();
    await settle();
    clearing.render();
    assert.deepEqual(links(clearing), [], "a failed refresh does not restore cleared observations");

    inventoryFailure = false;
    inventory = { ...fixture, operations: [failed("new-failure"), ...operations] };
    poll();
    await settle();
    clearing.flushTransition();
    clearing.render();
    assert.deepEqual(
      links(clearing),
      ["#/hosts/h1", "#/tasks/new-failure"],
      "continuing live fault and new failure appear while cleared failures stay hidden",
    );

    const reopened = await startApp(inventory);
    assert.deepEqual(
      links(reopened),
      links(clearing),
      "cleared failures stay hidden after reopening",
    );
    preferences.delete("nex.dismissed-tasks");
  }

  // Management dialog permissions
  {
    const revokedSoleHost = {
      ...host,
      id: "h-revoked",
      cluster_id: "existing",
      hostname: "host-revoked",
      revoked: true,
    };
    const gatingFixture = {
      ...initial,
      clusters: [
        { id: "existing", site_id: "destination", name: "Existing", master_host_id: "h-revoked" },
        { id: "moving", site_id: "source", name: "Moving", master_host_id: "h1" },
      ],
      hosts: [host, revokedSoleHost],
    };

    const cases = [
      ["createSite", d => d.createSite(), "site", ""],
      ["addHost", d => d.addHost("source"), "enroll", "source"],
      ["moveCluster", d => d.moveCluster("moving"), "move", "moving"],
      ["removeCluster", d => d.removeCluster("moving"), "remove-cluster", "moving"],
      ["deleteSite", d => d.deleteSite("source"), "delete-site", "source"],
      ["revokeHost", d => d.revokeHost("h1"), "revoke", "h1"],
      ["removeHost", d => d.removeHost("h-revoked"), "remove", "h-revoked"],
      ["reenrollHost", d => d.reenrollHost("h-revoked"), "reenroll", "h-revoked"],
    ];

    // Full access opens every management form.
    sessionAccess = undefined;
    const fullApp = await startApp(gatingFixture);
    for (const [name, trigger, expectedForm, expectedTarget] of cases) {
      trigger(consoleNode(fullApp).props.ctx.dialogs);
      fullApp.render();
      assert.equal(
        consoleNode(fullApp).props.managementForm,
        expectedForm,
        `full access opens ${name} (${expectedForm})`,
      );
      assert.equal(consoleNode(fullApp).props.managementTargetID, expectedTarget);
      consoleNode(fullApp).props.onCloseManagement();
      fullApp.render();
      assert.equal(consoleNode(fullApp).props.managementForm, null);
    }

    // Scoped read-only access refuses every management form.
    sessionAccess = {
      full_access: false,
      access: [{ scope: { global: true }, permissions: ["inventory.read"] }],
    };
    const scopedApp = await startApp(gatingFixture);
    for (const [name, trigger] of cases) {
      trigger(consoleNode(scopedApp).props.ctx.dialogs);
      scopedApp.render();
      assert.equal(
        consoleNode(scopedApp).props.managementForm,
        null,
        `scoped read-only access refuses ${name}`,
      );
    }

    // Out-of-scope permission (granted only on destination site) refuses source/moving dialogs.
    sessionAccess = {
      full_access: false,
      access: [
        {
          scope: { site_id: "destination" },
          permissions: [
            "site.manage",
            "host.enroll",
            "cluster.configure",
            "cluster.delete",
            "host.remove",
          ],
        },
      ],
    };
    const crossScopeApp = await startApp(gatingFixture);
    for (const [name, trigger] of [
      ["createSite (requires global site.manage)", d => d.createSite()],
      ["addHost on source", d => d.addHost("source")],
      ["moveCluster moving (in source)", d => d.moveCluster("moving")],
      ["removeCluster moving (in source)", d => d.removeCluster("moving")],
      ["deleteSite source", d => d.deleteSite("source")],
      ["revokeHost h1 (in source)", d => d.revokeHost("h1")],
    ]) {
      trigger(consoleNode(crossScopeApp).props.ctx.dialogs);
      crossScopeApp.render();
      assert.equal(
        consoleNode(crossScopeApp).props.managementForm,
        null,
        `out-of-scope grant refuses ${name}`,
      );
    }
    // Same grant allows destination-scoped hosts (removeHost / reenrollHost on h-revoked in destination).
    consoleNode(crossScopeApp).props.ctx.dialogs.removeHost("h-revoked");
    crossScopeApp.render();
    assert.equal(
      consoleNode(crossScopeApp).props.managementForm,
      "remove",
      "matching site grant allows removeHost on revoked sole host",
    );
    consoleNode(crossScopeApp).props.onCloseManagement();
    crossScopeApp.render();
    consoleNode(crossScopeApp).props.ctx.dialogs.reenrollHost("h-revoked");
    crossScopeApp.render();
    assert.equal(
      consoleNode(crossScopeApp).props.managementForm,
      "reenroll",
      "matching site grant allows reenrollHost on revoked host",
    );
    sessionAccess = undefined;
  }

  // Running task counts with fresh, unavailable or stale convergence data
  {
    const convergenceApp = await startApp(initial);
    const convergencePoll = timers.findLast(timer => timer.delay === 10000).callback;
    const convergence = {
      operation_id: "converge-1",
      status: "running",
      phase: "media",
      completed_items: 1,
      total_items: 3,
      current_item: "installer.iso",
      started_at: "2026-10-25T10:00:00Z",
      observed_at: "2026-10-25T10:00:05Z",
    };
    inventory = {
      ...initial,
      hosts: [{ ...host, inventory: { managed: { cluster_convergence: convergence } } }],
    };
    convergencePoll();
    await settle();
    convergenceApp.flushTransition();
    convergenceApp.render();
    assert.equal(
      consoleNode(convergenceApp).props.runningTasks,
      1,
      "includes live fresh Core convergence in runningTasks",
    );

    inventoryFailure = true;
    convergencePoll();
    await settle();
    convergenceApp.render();
    assert.equal(
      consoleNode(convergenceApp).props.runningTasks,
      0,
      "unreachable Controller returns 0 runningTasks",
    );

    inventoryFailure = false;
    inventory = {
      ...initial,
      hosts: [
        { ...host, connection: "stale", inventory: { managed: { cluster_convergence: convergence } } },
      ],
    };
    convergencePoll();
    await settle();
    convergenceApp.flushTransition();
    convergenceApp.render();
    assert.equal(
      consoleNode(convergenceApp).props.runningTasks,
      0,
      "stale host observation returns 0 runningTasks",
    );
    inventory = initial;
  }

  // Send eject requests immediately for running and stopped VMs. Retries reuse request_id.
  {
    const mediaFixture = state => ({
      ...initial,
      hosts: [
        host,
      ],
      media: [
        {
          id: "iso-1",
          name: "installer.iso",
          host_id: host.id,
          cluster_id: host.cluster_id,
          status: "succeeded",
        },
        {
          id: "iso-2",
          name: "drivers.iso",
          host_id: host.id,
          cluster_id: host.cluster_id,
          status: "succeeded",
        },
      ],
      vms: [
        {
          ...initial.vms[0],
          state,
          spec: { media_id: "iso-1", drivers_media_id: "iso-2" },
          guest: { media: "loaded", drivers_media: "loaded" },
        },
      ],
    });
    const mediaRequests = () =>
      requests.filter(([path, method]) => path === "vms/vm-1/media" && method === "POST");

    for (const [entry, expectedDriveField] of [
      ["console-install", undefined],
      ["console-drivers", "drivers"],
      ["install-action", undefined],
    ]) {
      const mediaApp = await startApp(mediaFixture("running"));
      const ctx = () => consoleNode(mediaApp).props.ctx;
      const requestEject = () =>
        entry === "install-action"
          ? ctx().media.install(inventory.vms[0]).onEject()
          : ctx()
              .media.controls(inventory.vms[0])
              .drives.find(d => d.drive === (entry === "console-drivers" ? "drivers" : "install"))
              .onEject();

      const before = mediaRequests().length;
      requestEject();
      await settle();
      mediaApp.flushTransition();
      mediaApp.render();
      assert.equal(mediaRequests().length, before + 1, `${entry} sends POST immediately`);
      const payload = JSON.parse(mediaRequests().at(-1)[2]);
      assert.equal(payload.action, "eject");
      assert.equal(payload.drive, expectedDriveField);
      assert.ok(payload.request_id, "sends request_id on media eject");
    }

    const stopped = await startApp(mediaFixture("shut off"));
    const beforeStopped = mediaRequests().length;
    consoleNode(stopped).props.ctx.media.controls(inventory.vms[0]).drives[0].onEject();
    stopped.render();
    assert.equal(mediaRequests().length, beforeStopped + 1, "stopped VM sends POST immediately");
    await settle();

    // Uncertain media eject preserves request_id on retry.
    const uncertainMedia = await startApp(mediaFixture("running"));
    const mediaCtrl = () => consoleNode(uncertainMedia).props.ctx.media.controls(inventory.vms[0]);
    mediaFailure = true;
    mediaCtrl().drives[0].onEject();
    await settle();
    uncertainMedia.render();
    const uncertainRequest = JSON.parse(mediaRequests().at(-1)[2]);
    assert.match(mediaCtrl().note, /Media response lost/);

    mediaFailure = false;
    mediaOperation = {
      ...mediaOperation,
      status: "needs_attention",
      error: "Observe the tray before retrying.",
    };
    inventory = { ...inventory, operations: [mediaOperation] };
    mediaCtrl().drives[0].onEject();
    await settle();
    uncertainMedia.flushTransition();
    uncertainMedia.render();
    assert.equal(
      JSON.parse(mediaRequests().at(-1)[2]).request_id,
      uncertainRequest.request_id,
      "retried media eject preserves request_id",
    );
    assert.equal(mediaCtrl().note, mediaOperation.error);
  }

  // Snapshot, storage recheck and host refresh requests need stable identities.
  {
    const opsApp = await startApp(initial);
    snapshotFailure = true;
    const snapFrom = requests.length;
    await assert.rejects(
      () => consoleNode(opsApp).props.ctx.vmOps.snapshot("vm-1", "before", ""),
      /Snapshot response lost/,
    );
    snapshotFailure = false;
    await consoleNode(opsApp).props.ctx.vmOps.snapshot("vm-1", "before", "");
    const snapIDs = requests
      .slice(snapFrom)
      .filter(([p, m]) => p === "vms/vm-1/snapshots" && m === "POST")
      .map(([, , b]) => JSON.parse(b).request_id);
    assert.equal(snapIDs.length, 2);
    assert.equal(snapIDs[0], snapIDs[1], "retried snapshot keeps its request identity");

    const storageFixture = {
      ...initial,
      hosts: [host],
      storage: [
        {
          id: "s1",
          name: "Disks",
          cluster_id: "moving",
          host_id: "h1",
          kind: "local",
          status: "succeeded",
          generation: 3,
        },
      ],
    };
    const storageApp = await startApp(storageFixture);
    recheckFailure = true;
    const recheckFrom = requests.length;
    consoleNode(storageApp).props.ctx.dialogs.recheckStorage("s1");
    consoleNode(storageApp).props.ctx.dialogs.recheckStorage("s1");
    await settle();
    storageApp.render();
    assert.match(consoleNode(storageApp).props.actionError, /Core refused the recheck/);
    recheckFailure = false;
    consoleNode(storageApp).props.ctx.dialogs.recheckStorage("s1");
    await settle();
    storageApp.flushTransition();
    storageApp.render();
    const rechecks = requests
      .slice(recheckFrom)
      .filter(([p]) => p === "storage/s1/recheck")
      .map(([, , b]) => JSON.parse(b).request_id);
    assert.equal(new Set(rechecks).size, 1, "double-click and retry share one request identity");

    const fleetApp = await startApp({
      ...initial,
      hosts: [host, { ...host, id: "h2", hostname: "host-2" }],
    });
    refreshFailure = true;
    const refreshFrom = requests.length;
    for (const id of ["h1", "h2", "h1"]) {
      consoleNode(fleetApp).props.ctx.dialogs.refreshHost(id);
      await settle();
      fleetApp.render();
    }
    refreshFailure = false;
    const refreshes = requests
      .slice(refreshFrom)
      .filter(([p]) => /^hosts\/[^/]+\/operations$/.test(p))
      .map(([, , b]) => JSON.parse(b).request_id);
    assert.equal(refreshes.length, 3);
    assert.equal(refreshes[0], refreshes[2], "refreshHost retry reuses the host's request identity");
    assert.notEqual(refreshes[0], refreshes[1], "distinct hosts use distinct request identities");
  }

  {
    const app = await startApp(initial);
    const ctx = () => consoleNode(app).props.ctx;
    for (const route of ["workloads", "overview", "hosts", "storage", "networks", "backups", "activity", "settings", "workloads?drawer=vm-1"]) {
      inventory = { ...initial, sites: [{ id: route }] };
      location.hash = "#/" + route;
      window.dispatchEvent(new Event("hashchange"));
      app.render();
      await settle();
      app.flushTransition();
      app.render();
      assert.equal(ctx().data.sites[0]?.id, route, "navigation reads current inventory for " + route);
    }
    const version = ctx().sseVersion;
    inventory = { ...initial, sites: [{ id: "new" }] };
    await ctx().api("sites", "POST", { name: "new" });
    app.render();
    await settle();
    app.flushTransition();
    app.render();
    assert.equal(ctx().data.sites[0]?.id, "new", "a write without a task or explicit reload updates inventory");
    assert.ok(ctx().sseVersion > version, "secondary reads refresh without an event stream");
  }

  {
    const app = await startApp(initial);
    const poll = timers.findLast(timer => timer.delay === 10000).callback;
    const first = deferred(), second = deferred();
    inventory = { ...initial, sites: [{ id: "first" }] };
    inventoryGate = first;
    poll();
    inventory = { ...initial, sites: [{ id: "second" }] };
    inventoryGate = second;
    poll();
    first.resolve();
    await settle();
    app.flushTransition();
    app.render();
    assert.equal(consoleNode(app).props.ctx.data.sites[0].id, "first", "overlapping polls still paint");
    inventoryGate = null;
    inventory = { ...initial, sites: [{ id: "saved" }] };
    await consoleNode(app).props.ctx.reload();
    second.resolve();
    await settle();
    app.flushTransition();
    app.render();
    assert.equal(consoleNode(app).props.ctx.data.sites[0].id, "saved", "a late poll cannot undo a save");
  }

  // A host reports while its full read is still downloading, and the newer answer lands first:
  // a summary without disks, or another full read.
  for (const newerDisks of [undefined, [{ name: "newer-disk" }]]) {
    const reported = (second, extra) => ({
      ...host,
      inventory: { hostname: "host-1", observed_at: `2026-12-24T00:00:0${second}Z`, uptime_seconds: second, ...extra },
    });
    const app = await startApp({ ...initial, hosts: [reported(1)] });
    const ctx = () => consoleNode(app).props.ctx;
    const gate = deferred();
    const details = {
      "hosts?include=inventory": [reported(2, { disks: [{ name: "sda" }], managed: { bond_member_choices: [{ name: "eno1" }] } })],
    };
    inventory = { ...initial, ...details };
    inventoryGate = gate;
    const full = ctx().ensureFullHosts();
    inventoryGate = null;
    inventory = { ...initial, ...details, hosts: [reported(3, { disks: newerDisks })] };
    await ctx().reload();
    app.flushTransition();
    app.render();
    gate.resolve();
    await full;
    app.render();
    const shown = ctx().data.hosts[0].inventory;
    assert.equal(shown.uptime_seconds, 3, "the newer summary stays");
    assert.equal(shown.disks?.[0].name, newerDisks ? "newer-disk" : "sda", "an overtaken full read only fills in missing details");
    if (!newerDisks) assert.deepEqual(shown.managed.bond_member_choices, [{ name: "eno1" }]);
  }

  // POSTs that only read, or only open a stream, leave the inventory alone.
  {
    const reads = [
      "clusters/moving/members/h1/evacuation/preview",
      "hosts/probe",
      "storage/discover",
      "storage/s1/files",
      "vms/vm-1/console",
      "vms/vm-1/migrate-preview",
      "vms/vm-1/migrate-preflight",
      "vms/vm-1/cross-site/preflight",
      "hosts/h1/console",
      "clusters/moving/master/promote/preflight",
      "clusters/moving/backup-restore/preview",
      "clusters/moving/recovery/discover",
      "clusters/moving/recovery/preflight",
      "clusters/moving/apps/describe",
      "clusters/moving/apps/backup-point",
      "clusters/moving/apps/app-1/logs/follow",
      "clusters/moving/apps/app-1/console",
      "clusters/moving/apps/app-1/files",
    ];
    const app = await startApp({ ...initial, ...Object.fromEntries(reads.map(path => [path, {}])) });
    const ctx = () => consoleNode(app).props.ctx;
    for (const path of reads) {
      const version = ctx().sseVersion;
      const from = requests.length;
      await ctx().api(path, "POST", {});
      app.render();
      await settle();
      assert.deepEqual(requests.slice(from).map(([sent]) => sent), [path], `${path} does not reload the inventory`);
      assert.equal(ctx().sseVersion, version, `${path} does not refresh the open page`);
    }
  }

  {
    let source;
    globalThis.EventSource = class extends EventTarget {
      constructor() {
        super();
        source = this;
      }
      close() {}
    };
    const app = await startApp(initial);
    await consoleNode(app).props.ctx.api("vms/vm-1/snapshots", "POST", {});
    const before = requests.length;
    source.dispatchEvent(new MessageEvent("change", { data: JSON.stringify({ topics: ["vms"] }) }));
    const eventTimer = timeoutID;
    const flush = timeouts.get(eventTimer);
    timeouts.delete(eventTimer);
    flush();
    assert.ok(
      requests.slice(before).some(([path]) => path.startsWith("state?")),
      "a new VM definition reloads inventory even while following a task",
    );
    await settle();
    await startApp(initial);
    globalThis.EventSource = original.EventSource;
  }
} finally {
  for (const app of mounted) app.unmount();
  sessionGate?.resolve();
  sessionGate = null;
  inventoryGate?.resolve();
  inventoryGate = null;
  inventoryFailure = false;
  inventory = {
    ...initial,
    operations: [
      { ...mediaOperation, status: "succeeded" },
      { id: "snap-op", kind: "vm-snapshot", status: "succeeded" },
      { id: "recheck-op", kind: "storage-recheck", status: "succeeded" },
    ],
  };
  await settle();
  for (let turn = 0; timeouts.size && turn < 10; turn++) {
    const pending = [...timeouts.values()];
    timeouts.clear();
    pending.forEach(callback => callback());
    await settle();
  }
  assert.equal(timeouts.size, 0, "all background task followers settle before globals are restored");
  Object.assign(globalThis, original);
  delete globalThis.__nexMainHooks;
  delete globalThis.__nexMainSignedInBefore;
}

// App moves in the migration bar
{
  const { moveWords } = await import(bundleTestModule(new URL("./apps-model.ts", import.meta.url), "main-apps-model-real"));
  const host = id => ({ a: "alpha", b: "beta" })[id] ?? id;
  const move = (phase, extra = {}) => ({ from: "a", to: "b", phase, since: "2026-12-08T00:00:00Z", ...extra });
  assert.equal(moveWords(move("precopy"), host).text, "Migrating to beta: copying data while it runs on alpha");
  assert.equal(moveWords(move("copy"), host).text, "Migrating to beta: copying data from alpha");
  assert.equal(moveWords(move("copy", { seeded: true }), host).text, "Migrating to beta: copying the changes from alpha");
  assert.deepEqual(moveWords(move("later"), host), { text: "Migrating to beta", bad: false }, "an unknown phase still reads as a migration");
  assert.equal(
    moveWords(move("precopy"), host, { pass: "precopy", done_bytes: 1.5e9, total_bytes: 4.25e9 }).text,
    "Migrating to beta: copying data while it runs on alpha (1.5 of 4.3 GB)",
  );
  assert.equal(
    moveWords(move("copy"), host, { pass: "catchup", done_bytes: 2e9 }).text,
    "Migrating to beta: copying data from alpha (2.0 GB copied)",
  );
  assert.equal(moveWords(move("start"), host, undefined).text, "Migrating to beta: starting");
}

console.log("main.test.mjs: ok");
