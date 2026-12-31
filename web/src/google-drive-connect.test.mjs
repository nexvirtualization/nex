// SPDX-License-Identifier: AGPL-3.0-only
// Connecting Google Drive: the app file, the sign-in and its messages, saved progress, the policy
// limit, and what a full or signed-out Drive looks like to the rest of the Backups page.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { bundleExports, fullAccess } from "./test-helpers.mjs";
import { mountUI, uiNodes } from "./ui-state-test-helpers.mjs";

const store = new Map();
const storage = { getItem: k => store.get(k) ?? null, setItem: (k, v) => void store.set(k, String(v)), removeItem: k => void store.delete(k), key: i => [...store.keys()][i] ?? null, get length() { return store.size; } };
globalThis.sessionStorage = storage;
const local = new Map([["nex-signed-in", "1"]]);
globalThis.localStorage = { getItem: k => local.get(k) ?? null, setItem: (k, v) => void local.set(k, v), removeItem: k => void local.delete(k) };
globalThis.window = globalThis;
const events = new EventTarget();
globalThis.addEventListener = events.addEventListener.bind(events);
globalThis.removeEventListener = events.removeEventListener.bind(events);
const page = new EventTarget();
globalThis.document = Object.assign(page, { visibilityState: "visible", documentElement: {}, getElementById: () => null });
globalThis.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });

const m = await bundleExports(`
  export * from "./controller-ui/pages/backups/google-drive-model";
  export { useGoogleDriveConnect, GoogleDriveWizard } from "./controller-ui/pages/backups/GoogleDriveConnect";
  export * as policy from "./controller-ui/pages/backups/policy-model";
  export { ScheduleStep } from "./controller-ui/pages/backups/PolicySteps";
  export { repositoryHostAccess } from "./controller-ui/pages/backups/RestoreModal";
  export { repositoryTarget, backupKinds } from "./backup-types";
  export { backupKindLabel } from "./labels";
  export { googleSetups, forgetHeld, shownInSetup, heldFor } from "./backup-held";
  export { RepositoryModal } from "./controller-ui/pages/backups/BackupModals";
  export { BackupPolicyModal } from "./controller-ui/pages/backups/PolicyModal";
`, "google-drive-connect");

// The return address is Core's, to the letter.
const core = readFileSync(new URL("../../internal/protocol/backup_sign_in.go", import.meta.url), "utf8");
assert.equal(m.googleReturnURL, core.match(/GoogleReturnURL = "([^"]+)"/)[1]);

// Google app file
const id = "123456789012-madeupclient.apps.googleusercontent.com";
const web = { client_id: id, project_id: "made-up-project", client_secret: "made-up-secret", redirect_uris: [m.googleReturnURL] };
const file = value => m.readAppFile(typeof value === "string" ? value : JSON.stringify(value));
{
  const good = file({ web });
  assert.deepEqual(good, { passed: [true, true, true, true], app: { client_id: id, client_secret: "made-up-secret", project: "made-up-project" } });
  for (const bad of ["", "hello", "[]", "null", "{}", { web: { ...web, client_id: "someone-else" } }]) {
    assert.deepEqual([file(bad).problem, file(bad).app, file(bad).passed], ["not-app-file", undefined, [false, false, false, false]]);
  }
  assert.deepEqual(file({ installed: web }), { problem: "wrong-type", passed: [true, false, false, false] });
  assert.equal(file({ type: "service_account", client_email: "x@example.com" }).problem, "wrong-type");
  const noAddress = file({ web: { ...web, redirect_uris: ["https://nexvirtualization.com/google"] } });
  assert.deepEqual([noAddress.problem, noAddress.passed, noAddress.app.client_id], ["no-address", [true, true, true, false], id], "the address is added at Google, so the same file still works");
  assert.equal(file({ web: { ...web, redirect_uris: undefined } }).problem, "no-address");
  assert.deepEqual([file({ web: { ...web, client_secret: undefined } }).problem, file({ web: { ...web, client_secret: undefined } }).app], ["no-secret", undefined]);
  const texts = ["not-app-file", "wrong-type", "no-address", "no-secret"].map(p => m.fileProblems[p]);
  assert.equal(new Set(texts).size, 4, "each wrong file has its own fix");
  assert.equal(m.fileProblems["wrong-type"], "This app is the wrong type. Make a new one and choose Web application.");
  assert.equal(m.fileProblems["no-address"], "The return address is missing. Add it at Google, then continue.");
  assert.deepEqual(m.typedApp(` ${id} `, " s3cret "), { client_id: id, client_secret: "s3cret" });
  assert.equal(m.typedApp("nope", "s3cret"), undefined);
  assert.equal(m.typedApp(id, "two words"), undefined);
  assert.equal(m.clientPage(id, "made-up-project"), `https://console.cloud.google.com/auth/clients/${id}?project=made-up-project`);
  assert.equal(m.clientPage(id), `https://console.cloud.google.com/auth/clients/${id}?project=123456789012`);
  assert.equal(m.clientPage(), "https://console.cloud.google.com/auth/clients");
}

// Sign-in window response
{
  const google = {}, other = {};
  const event = change => ({ origin: "https://nexvirtualization.com", source: google, data: { type: "nex-google-return", state: "st", code: "4/abc" }, ...change });
  assert.deepEqual(m.readReturn(event(), google, "st"), { state: "st", code: "4/abc" });
  assert.deepEqual(m.readReturn(event({ data: { type: "nex-google-return", state: "st", error: "access_denied" } }), google, "st"), { state: "st", error: "access_denied" });
  assert.equal(m.readReturn(event({ origin: "https://nexvirtualization.com.example.com" }), google, "st"), undefined, "another website");
  assert.equal(m.readReturn(event({ source: other }), google, "st"), undefined, "another window");
  assert.equal(m.readReturn(event({ data: { type: "nex-google-return", state: "old", code: "4/abc" } }), google, "st"), undefined, "another sign-in");
  assert.equal(m.readReturn(event(), google, ""), undefined, "nothing is expected");
  assert.equal(m.readReturn(event({ data: { state: "st", code: "4/abc" } }), google, "st"), undefined, "another message");
  assert.equal(m.readReturn(event({ data: null }), google, "st"), undefined);
  assert.deepEqual(m.readReturn(event(), null, "st"), { state: "st", code: "4/abc" }, "after a refresh the window is not known, and the state proves the sign-in");

  assert.deepEqual(m.readPasted(" st.4/abc.def \n", "st"), { answer: { state: "st", code: "4/abc.def" } }, "split at the first dot");
  assert.match(m.readPasted("old.4/abc", "st").problem, /earlier sign-in/);
  for (const bad of ["", "nothing", "st.", ".4/abc"]) assert.match(m.readPasted(bad, "st").problem, /select Copy/);
  assert.equal(m.expectedState("https://accounts.google.com/o/oauth2/v2/auth?state=st-1&x=2"), "st-1");
  assert.equal(m.expectedState(undefined), "");
}

// Status and error messages
{
  const setup = { ...m.newSetup("Google Drive"), started: true };
  const at = (view, registration) => m.screenOf(setup, view && { request_id: "r", ...view }, registration ?? { status: "none" });
  assert.equal(at({ status: "pending", sign_in_url: "https://accounts.google.com/" }), "waiting");
  assert.equal(at({ status: "pending" }), "checking", "the code was sent");
  assert.equal(at(undefined), "checking");
  assert.equal(at(undefined, { status: "running" }), "connecting", "after a refresh the registration alone says how far it is");
  assert.equal(at({ status: "drive_off" }), "drive-off");
  assert.equal(at({ status: "needs_folder" }), "folder");
  assert.equal(at({ status: "done" }), "connecting");
  for (const status of ["failed", "expired", "cancelled"]) assert.equal(at({ status }), "failed");
  assert.equal(at({ status: "done" }, { status: "failed", error: "x" }), "not-connected");
  assert.equal(at({ status: "expired" }, { status: "succeeded" }), "connected", "a registered repository no longer needs its sign-in");
  for (const step of ["account", "app", "file", "sign-in"]) assert.equal(m.screenOf({ ...setup, started: false, step }, undefined, { status: "none" }), step);

  // Core's codes, read from its source, so a new one cannot be forgotten here.
  const source = readFileSync(new URL("../../internal/agent/backup_sign_in.go", import.meta.url), "utf8");
  const codes = [...new Set([...source.matchAll(/backupSignInFailure\{"([a-z_]+)"/g)].map(x => x[1]))];
  assert.ok(codes.length >= 12, codes.join());
  for (const code of codes) {
    const fresh = m.failureHelp({ status: "failed", error_code: code, error: "Core's words." }, false);
    assert.ok(fresh.title && !/_/.test(fresh.title), code);
    assert.equal(fresh.title === "The sign-in ended.", code === "failed", `${code} has its own title`);
    assert.deepEqual([fresh.text, fresh.next], ["Core's words.", "file"], "a new repository's file is not kept, so it is asked for again");
  }
  assert.equal(new Set(codes.map(code => m.failureHelp({ status: "failed", error_code: code }, false).title)).size > 6, true);
  assert.equal(m.failureHelp({ status: "failed", error_code: "app_refused", error: "x" }, true).next, "file", "a changed secret needs a new file");
  assert.equal(m.failureHelp({ status: "failed", error_code: "not_approved", error: "x" }, true).next, "sign-in", "a saved app needs no file");
  assert.ok(m.failureHelp({ status: "cancelled" }, false).text, "a status without words still says something");
  assert.ok(m.failureHelp({ status: "failed", error_code: "something_new", error: "New words." }, false).title);

  // The two mistakes of the first real try come first, and every message has a fix.
  for (const type of ["personal", "work"]) {
    const messages = m.googleErrors(type);
    assert.match(messages[0].says, /restricted to personal use only/);
    assert.match(messages[1].says, /has not completed the Google verification process/);
    for (const e of messages) assert.ok(e.fix && e.next, e.says);
  }
  assert.equal(m.pictures("personal").length, 4);
  assert.match(m.pictures("personal").map(p => p.note ?? "").join(), /This one belongs to Nex and you may use it/);
}

// Saved progress
{
  const mine = m.googleSetups("operator", "c1");
  const setup = m.newSetup("Google Drive");
  assert.deepEqual([setup.name, setup.folder, setup.step, setup.started], ["Google Drive", "Nex Backups", "account", false]);
  assert.equal(new Set([setup.request_id, setup.registration_request_id, setup.repository_id]).size, 3);
  mine.set(setup);
  assert.deepEqual(m.googleSetups("operator", "c1").get(), setup);
  assert.equal(m.googleSetups("someone", "c1").get(), undefined, "another account sees nothing");
  assert.equal(m.googleSetups("operator", "c2").get(), undefined);
  m.forgetHeld();
  assert.deepEqual(mine.get(), setup, "a refresh, before the session is read again, keeps it");
  local.delete("nex-signed-in");
  m.forgetHeld();
  assert.equal(mine.get(), undefined, "signing out clears it");
  assert.equal(store.size, 0);
  local.set("nex-signed-in", "1");

  assert.equal(m.resumeSetup({ ...setup, step: "sign-in" }).step, "file", "the file is not kept, so a refresh before sign-in asks for it again");
  assert.equal(m.resumeSetup({ ...setup, step: "sign-in", started: true }).step, "sign-in", "after it Core holds the sign-in");
  assert.equal(m.resumeSetup({ ...setup, step: "sign-in", replacing: "a@example.com" }).step, "sign-in", "a registered repository has its app");
  const again = m.startAgain({ ...setup, started: true, step: "sign-in" }, "file");
  assert.deepEqual([again.started, again.step, again.repository_id, again.name], [false, "file", setup.repository_id, setup.name]);
  assert.notEqual(again.request_id, setup.request_id);
  assert.notEqual(again.registration_request_id, setup.registration_request_id);
  const retry = m.registerAgain(setup);
  assert.equal(retry.request_id, setup.request_id, "a failed registration keeps the sign-in");
  assert.notEqual(retry.registration_request_id, setup.registration_request_id);
  assert.equal(m.freeName([{ name: "Google Drive" }, { name: "Google Drive 2" }]), "Google Drive 3");
}

// Sign-in with a stub Core
const tick = () => new Promise(resolve => setTimeout(resolve, 0));
const popup = () => ({ closed: false, location: { href: "" }, posted: [], postMessage(data, origin) { this.posted.push([data, origin]); }, close() { this.closed = true; }, focus() {}, document: { title: "", body: { textContent: "" } } });
const refused = (status, message) => Object.assign(new Error(message), { status });
const cluster = { id: "c1", name: "Alpha", master_host_id: "h1" };
function connect(answer, change = {}) {
  const calls = [];
  const api = async (path, method = "GET", body) => {
    calls.push({ path, method, body });
    const reply = await answer({ path, method, body }, calls.length);
    if (reply instanceof Error) throw reply;
    return reply;
  };
  // A getter in change stays one, so a test can move the operations on.
  const props = Object.defineProperties({ api, cluster, account: "operator", repos: [], operations: [], allowed: true, onNotify() {}, onConnected: async () => {} },
    Object.getOwnPropertyDescriptors(change));
  const view = mountUI(p => ({ props: { drive: m.useGoogleDriveConnect(p) } }), props);
  const settle = async () => { for (let i = 0; i < 4; i++) { await tick(); await view.settle(); } };
  return { calls, props, view, settle, drive: () => view.nodes()[0].props.drive, posts: () => calls.filter(c => c.method === "POST") };
}
const url = "https://accounts.google.com/o/oauth2/v2/auth?state=st-1&client_id=" + id;
const source = { account_id: "1000", account_email: "name@example.com", folder_id: "f1", folder_name: "Nex Backups" };
{
  let status = { status: "pending", sign_in_url: url };
  let operations = [];
  const ui = connect(({ path, method, body }) => {
    if (path.endsWith("/backup-repositories") && method === "POST") return { operation: { id: body.request_id } };
    if (path.endsWith("/backup-repositories")) return [{ id: ui.drive().setup.repository_id, health: { status: "online" } }];
    if (path.endsWith("/complete")) status = { status: "done", source, receipt: "receipt-1" };
    return { request_id: "r", repository_id: "x", expires_at: "2026-12-28T10:00:00Z", ...status };
  }, { get operations() { return operations; } });
  const google = popup();
  globalThis.open = () => google;
  ui.drive().open();
  await ui.settle();
  assert.equal(ui.drive().screen, "account");
  ui.drive().choose({ account: "personal", step: "app" });
  ui.drive().useApp({ client_id: id, client_secret: "made-up-secret" });
  await ui.settle();
  assert.equal(ui.drive().screen, "sign-in");
  assert.ok(![...store.values()].join().includes("made-up-secret"), "the secret is never stored");
  await ui.drive().signIn();
  await ui.settle();
  const start = ui.posts()[0];
  assert.equal(start.path, "clusters/c1/backup-sign-ins");
  assert.deepEqual(Object.keys(start.body).sort(), ["client_id", "client_secret", "folder_name", "registration_request_id", "repository_id", "request_id"]);
  assert.equal(google.location.href, url, "the window opened on the click goes to Google once Core answers");
  assert.equal(ui.drive().hasFile, false, "the secret is cleared once Core has it");
  assert.equal(ui.drive().screen, "waiting");

  // Closing the wizard does not stop it.
  ui.drive().close();
  await ui.settle();
  assert.deepEqual([ui.drive().opened, ui.drive().waiting], [false, "Google sign-in waiting"]);
  const send = (data, source = google, origin = "https://nexvirtualization.com") => events.dispatchEvent(Object.assign(new Event("message"), { data, source, origin }));
  send({ type: "nex-google-return", state: "st-1", code: "4/x" }, popup());
  send({ type: "nex-google-return", state: "st-1", code: "4/x" }, google, "https://example.com");
  send({ type: "nex-google-return", state: "st-0", code: "4/x" });
  await ui.settle();
  assert.equal(ui.posts().length, 1, "other messages do nothing");
  assert.equal(google.posted.length, 0);
  send({ type: "nex-google-return", state: "st-1", code: "4/x" });
  assert.deepEqual(google.posted, [[{ type: "nex-google-received" }, "https://nexvirtualization.com"]], "the page is answered at once");
  await ui.settle();
  const [, complete, register] = ui.posts();
  assert.deepEqual(complete.body, { state: "st-1", code: "4/x" });
  assert.equal(register.path, "clusters/c1/backup-repositories");
  assert.deepEqual(register.body, {
    request_id: start.body.registration_request_id, id: start.body.repository_id, name: "Google Drive", kind: "gdrive",
    gdrive_source: source, credential_ref: "receipt-1", credential_request_id: start.body.request_id,
  });
  assert.equal(ui.drive().screen, "connecting");
  assert.equal(m.shownInSetup.has(register.body.request_id), false, "with the wizard closed the page announces a failure");
  operations = [{ id: register.body.request_id, status: "failed", error: "Google Drive is full." }];
  ui.drive().show();
  await ui.settle();
  assert.deepEqual([...m.shownInSetup], [register.body.request_id], "the open wizard tells it itself");
  assert.deepEqual([ui.drive().screen, ui.drive().error], ["not-connected", "Google Drive is full."]);
  ui.drive().close();
  await ui.settle();
  assert.equal(m.shownInSetup.size, 0, "a later failure shows on the page once the wizard is closed");
  ui.drive().show();
  await ui.settle();

  // Try again needs no file and no Google window.
  globalThis.open = () => assert.fail("no window");
  await ui.drive().tryAgain();
  await ui.settle();
  const [, , , restart, registerAgain] = ui.posts();
  assert.equal(restart.path, "clusters/c1/backup-sign-ins");
  assert.equal(restart.body.request_id, start.body.request_id);
  assert.notEqual(restart.body.registration_request_id, start.body.registration_request_id);
  assert.equal(registerAgain.body.request_id, restart.body.registration_request_id);
  operations = [{ id: registerAgain.body.request_id, status: "succeeded" }];
  ui.drive().choose({});
  await ui.settle();
  assert.equal(ui.drive().screen, "connected");
  assert.equal(store.size, 0, "finishing clears the saved progress");
  assert.deepEqual([...m.shownInSetup], [registerAgain.body.request_id]);
  ui.view.unmount();
  assert.equal(m.shownInSetup.size, 0);
}

// A refusal before Core holds the sign-in keeps the file for another try and closes the window.
{
  const ui = connect(() => refused(403, "Read-only simulated demo: infrastructure changes are disabled."));
  const google = popup();
  globalThis.open = () => google;
  ui.drive().open();
  ui.drive().useApp({ client_id: id, client_secret: "made-up-secret" });
  await ui.settle();
  await ui.drive().signIn();
  await ui.settle();
  assert.deepEqual([ui.drive().screen, ui.drive().hasFile, google.closed], ["sign-in", true, true]);
  assert.match(ui.drive().error, /Read-only simulated demo/);
  await ui.drive().cancel();
  await ui.settle();
  assert.deepEqual([ui.drive().opened, store.size, ui.drive().hasFile], [false, 0, false]);
  ui.view.unmount();
}

// A start whose reply was lost may have reached Core: the same request again is safe, another app or folder needs a new ID.
{
  const ui = connect(() => refused(503, "The cluster master is not answering."));
  globalThis.open = () => popup();
  ui.drive().open();
  ui.drive().useApp({ client_id: id, client_secret: "made-up-secret" });
  await ui.settle();
  const start = async () => { await ui.drive().signIn(); await ui.settle(); return ui.posts().at(-1).body; };
  const first = await start();
  assert.deepEqual(await start(), first);
  ui.drive().choose({ name: "Offsite" });
  await ui.settle();
  assert.deepEqual(await start(), first, "the name in Nex is not part of the sign-in");
  ui.drive().choose({ folder: "Office" });
  await ui.settle();
  const folder = await start();
  assert.notEqual(folder.request_id, first.request_id);
  assert.deepEqual([folder.repository_id, folder.folder_name], [first.repository_id, "Office"]);
  ui.drive().useApp({ client_id: id, client_secret: "another-made-up-secret" });
  await ui.settle();
  assert.notEqual((await start()).request_id, folder.request_id);
  ui.view.unmount();
  store.clear();
}

// Core refuses to reuse a finished sign-in: its words stay on screen and a new sign-in is offered.
{
  let operations = [];
  let starts = 0;
  const ui = connect(({ path, body }) => {
    if (path.endsWith("/backup-repositories")) { operations = [{ id: body.request_id, status: "failed", error: "x" }]; return { operation: { id: body.request_id } }; }
    return ++starts > 1 ? refused(409, "This sign-in has ended.") : { status: "done", source, receipt: "receipt-3" };
  }, { get operations() { return operations; } });
  globalThis.open = () => popup();
  ui.drive().open();
  ui.drive().useApp({ client_id: id, client_secret: "made-up-secret" });
  await ui.settle();
  await ui.drive().signIn();
  await ui.settle();
  ui.drive().choose({});
  await ui.settle();
  assert.deepEqual([ui.drive().screen, ui.drive().spent], ["not-connected", false]);
  await ui.drive().tryAgain();
  await ui.settle();
  assert.deepEqual([ui.drive().screen, ui.drive().spent, ui.drive().error], ["not-connected", true, "This sign-in has ended."]);
  const [first] = ui.posts();
  assert.deepEqual(Object.keys(ui.posts().at(-1).body).sort(), ["folder_name", "registration_request_id", "repository_id", "request_id"], "no app means the same app");
  ui.drive().restart("file");
  await ui.settle();
  assert.deepEqual([ui.drive().screen, ui.drive().spent], ["file", false]);
  assert.notEqual(ui.drive().setup.request_id, first.body.request_id);
  ui.view.unmount();
  store.clear();
}

// A blocked window: the wizard says so, and opening it again uses the address Core gave.
{
  const ui = connect(() => ({ status: "pending", sign_in_url: url }));
  globalThis.open = () => null;
  ui.drive().open();
  ui.drive().useApp({ client_id: id, client_secret: "made-up-secret" });
  await ui.settle();
  await ui.drive().signIn();
  await ui.settle();
  assert.deepEqual([ui.drive().screen, ui.drive().blocked], ["waiting", true]);
  const opened = [];
  globalThis.open = (...args) => { opened.push(args); return popup(); };
  ui.drive().openGoogle();
  await ui.settle();
  assert.equal(opened[0][0], url);
  assert.ok(!/noopener/.test(opened[0][2]), "the return page needs its opener");
  assert.equal(ui.drive().blocked, false);
  await ui.drive().cancel();
  assert.ok(ui.posts().at(-1).path.endsWith("/cancel"));
  ui.view.unmount();
}

// A Google window left over from an earlier sign-in shows another site, so its page cannot be written. It is used all the same.
{
  const ui = connect(() => ({ status: "pending", sign_in_url: url }));
  const old = popup();
  Object.defineProperty(old, "document", { get() { throw new Error("Blocked a frame from accessing a cross-origin frame."); } });
  globalThis.open = () => old;
  ui.drive().open();
  ui.drive().useApp({ client_id: id, client_secret: "made-up-secret" });
  await ui.settle();
  await ui.drive().signIn();
  await ui.settle();
  assert.equal(ui.posts().length, 1);
  assert.deepEqual([ui.drive().screen, ui.drive().busy, old.location.href, old.closed], ["waiting", false, url, false]);
  ui.view.unmount();
  store.clear();
}

// A setup that waits is never dropped without asking, whichever way the other one is opened.
{
  const repo = { id: "repo-1", name: "Offsite", kind: "gdrive", cluster_id: "c1", gdrive_source: source };
  const wait = async () => {
    const ui = connect(({ path }) => path.endsWith("/cancel") ? {} : { status: "pending", sign_in_url: url }, { repos: [repo] });
    globalThis.open = () => popup();
    return ui;
  };
  const ui = await wait();
  ui.drive().open();
  ui.drive().useApp({ client_id: id, client_secret: "made-up-secret" });
  await ui.settle();
  await ui.drive().signIn();
  ui.drive().close();
  await ui.settle();
  const first = ui.drive().setup;
  ui.drive().open(repo);
  await ui.settle();
  assert.deepEqual([ui.drive().opened, ui.drive().asking, ui.drive().setup.request_id], [true, true, first.request_id]);
  assert.equal(ui.posts().length, 1, "asking ends nothing");
  ui.drive().close();
  await ui.settle();
  assert.deepEqual([ui.drive().opened, ui.drive().asking, ui.drive().waiting], [false, false, "Google sign-in waiting"], "closing the question keeps the setup");
  ui.drive().open(repo);
  await ui.settle();
  ui.drive().show();
  await ui.settle();
  assert.deepEqual([ui.drive().asking, ui.drive().screen, ui.drive().setup.request_id], [false, "waiting", first.request_id]);
  ui.drive().close();
  ui.drive().open(repo);
  await ui.settle();
  ui.drive().startOver();
  await ui.settle();
  assert.deepEqual([ui.drive().asking, ui.drive().opened, ui.drive().screen, ui.drive().setup.repository_id], [false, true, "sign-in", "repo-1"]);
  assert.equal(ui.posts().at(-1).path, `clusters/c1/backup-sign-ins/${first.request_id}/cancel`, "Core is told that the first one ended");

  // The other way: Add repository does not carry on with a Sign in again.
  ui.drive().close();
  ui.drive().open();
  await ui.settle();
  assert.deepEqual([ui.drive().asking, ui.drive().setup.replacing], [true, "name@example.com"]);
  ui.drive().startOver();
  await ui.settle();
  assert.deepEqual([ui.drive().screen, ui.drive().setup.replacing], ["account", undefined]);
  // Nothing was done on the first screen, so there is nothing to ask about.
  ui.drive().close();
  ui.drive().open(repo);
  await ui.settle();
  assert.deepEqual([ui.drive().asking, ui.drive().setup.repository_id], [false, "repo-1"]);
  ui.view.unmount();
  store.clear();
}

// What the wizard says, as plain text.
const text = node => [node].flat(9).map(n => n?.props ? text(n.props.children) : typeof n === "string" ? n : "").join("");
const wizard = drive => {
  const ui = mountUI(m.GoogleDriveWizard, { drive, onCreatePolicy() {} });
  const nodes = ui.nodes();
  ui.unmount();
  return { title: text(nodes.find(n => n.props.id === "gd-title")), lede: text(nodes.find(n => n.props.className === "gw-lede")), said: text(nodes), buttons: nodes.filter(n => n.type === "button" && !n.props["aria-label"]).map(text) };
};

// Core goes on adding a repository after a refresh. That cannot be cancelled or started over, and the other setup waits for it.
{
  const repo = { id: "repo-1", name: "Offsite", kind: "gdrive", cluster_id: "c1", gdrive_source: source };
  const setup = { ...m.newSetup("Google Drive"), step: "sign-in", started: true, open: false };
  m.googleSetups("operator", "c1").set(setup);
  let operations = [{ id: setup.registration_request_id, status: "running" }];
  const said = [];
  const ui = connect(({ path }) => path.startsWith("operations") ? operations : path.endsWith("/backup-repositories") ? [repo, { id: setup.repository_id, health: { status: "online" } }] : {}, { repos: [repo], get operations() { return operations; }, onNotify: t => said.push(t) });
  await ui.settle();
  assert.deepEqual([ui.drive().waiting, ui.drive().canCancel, ui.drive().screen], ["Connecting Google Drive", false, "connecting"]);
  ui.drive().open(repo);
  await ui.settle();
  const shown = wizard(ui.drive());
  assert.deepEqual([shown.title, shown.buttons], ["One moment.", []]);
  assert.doesNotMatch(shown.said, /Starting over/);
  operations = [{ id: setup.registration_request_id, status: "succeeded" }];
  ui.drive().choose({});
  await ui.settle();
  assert.deepEqual([ui.drive().asking, ui.drive().opened, ui.drive().screen, ui.drive().setup.repository_id], [false, true, "sign-in", "repo-1"], "then the other one opens");
  assert.deepEqual([said, ui.posts()], [["Google Drive is connected"], []]);
  ui.view.unmount();
  store.clear();
}

// The page knows only the newest tasks, so the wizard also reads its own.
{
  const setup = { ...m.newSetup("Google Drive"), step: "sign-in", started: true };
  m.googleSetups("operator", "c1").set(setup);
  const ui = connect(({ path }) => path === `operations?id=${setup.registration_request_id}` ? [{ id: setup.registration_request_id, status: "failed", error: "Google Drive could not be reached" }] : { status: "done", source, receipt: "receipt-6" });
  await ui.settle();
  assert.deepEqual([ui.drive().screen, ui.drive().error], ["not-connected", "Google Drive could not be reached"]);
  assert.equal(wizard(ui.drive()).lede, "Google Drive could not be reached.");
  ui.view.unmount();
  store.clear();
}

// A result that needs attention can still succeed, and a finished task beats an older report of it. The page and the
// wizard read the task apart, so either may be the one that is behind.
for (const [read, listed, screen] of [
  ["needs_attention", "succeeded", "connected"], ["succeeded", "needs_attention", "connected"],
  ["succeeded", "running", "connected"], ["failed", "running", "not-connected"], ["running", "failed", "not-connected"],
]) {
  const setup = { ...m.newSetup("Google Drive"), step: "sign-in", started: true };
  m.googleSetups("operator", "c1").set(setup);
  const task = status => [{ id: setup.registration_request_id, status }];
  let operations = task("running");
  const ui = connect(({ path }) => path.startsWith("operations") ? task(read) : path.endsWith("/backup-repositories") ? [{ id: setup.repository_id, health: { status: "online" } }] : {},
    { get operations() { return operations; } });
  await ui.settle();
  operations = task(listed);
  ui.drive().choose({});
  await ui.settle();
  assert.equal(ui.drive().screen, screen, `the wizard read ${read}, the page ${listed}`);
  ui.view.unmount();
  store.clear();
}

// The connected screen waits for the health Core found with the registration. The row on the page can be older.
for (const replacing of [undefined, "name@example.com"]) {
  const real = globalThis.setTimeout;
  const limits = [];
  globalThis.setTimeout = (run, ms, ...rest) => ms === 10_000 ? (limits.push(run), 0) : real(run, ms === 1000 ? 0 : ms, ...rest);
  const full = { status: "online", code: "storage_full", error: "Google Drive is full." };
  const begin = async (list, health) => {
    const setup = { ...m.newSetup("Google Drive"), step: "sign-in", started: true, ...(replacing ? { replacing } : {}) };
    m.googleSetups("operator", "c1").set(setup);
    const ui = connect(({ path }) => path.endsWith("/backup-repositories") ? list(setup) : {}, {
      operations: [{ id: setup.registration_request_id, status: "succeeded" }],
      repos: replacing ? [{ id: setup.repository_id, name: "Google Drive", kind: "gdrive", health }] : [],
    });
    await ui.settle();
    return ui;
  };
  const row = (setup, health) => [{ id: setup.repository_id, name: "Google Drive", kind: "gdrive", health }];

  let answer;
  const slow = await begin(() => new Promise(resolve => { answer = health => resolve(row(slow.drive().setup, health)); }), { status: "online" });
  assert.deepEqual([slow.drive().screen, wizard(slow.drive()).title], ["connecting", "Almost there."], "nothing is promised yet");
  assert.equal(slow.drive().canCancel, false);
  answer(full);
  await slow.settle();
  assert.deepEqual([slow.drive().screen, slow.drive().full], ["connected", true]);
  slow.view.unmount();
  store.clear();

  // It was full before; it is not now.
  const freed = await begin(setup => row(setup, { status: "online" }), full);
  assert.deepEqual([freed.drive().screen, freed.drive().full], ["connected", false], "the old row says nothing about the new sign-in");
  freed.view.unmount();
  store.clear();

  // The list fails, does not answer, does not have it, or does not know its health: ten seconds, then connected.
  for (const list of [() => refused(503, "cluster master cannot answer"), () => new Promise(() => {}), () => [], setup => row(setup, { status: "unknown" }), () => null]) {
    limits.length = 0;
    const ui = await begin(list, full);
    assert.equal(ui.drive().screen, "connecting");
    assert.equal(limits.length, 1);
    limits[0]();
    await ui.settle();
    assert.deepEqual([ui.drive().screen, ui.drive().full], ["connected", false], "it never waits for ever, and does not guess");
    ui.view.unmount();
    store.clear();
  }
  globalThis.setTimeout = real;
}

// A full Drive can be connected: it is said plainly, and a policy is not the next thing to do.
{
  const go = async (health, replacing) => {
    const setup = { ...m.newSetup("Google Drive"), step: "sign-in", started: true, ...(replacing ? { replacing } : {}) };
    m.googleSetups("operator", "c1").set(setup);
    const ui = connect(({ path }) => path.endsWith("/backup-repositories") ? [{ id: setup.repository_id, name: "Google Drive", kind: "gdrive", health }] : {}, { operations: [{ id: setup.registration_request_id, status: "succeeded" }] });
    await ui.settle();
    const shown = wizard(ui.drive());
    ui.view.unmount();
    store.clear();
    return shown;
  };
  // Core's codes and words.
  const client = readFileSync(new URL("../../internal/agent/gdrive_client.go", import.meta.url), "utf8");
  const words = name => client.match(new RegExp(`${name} += errors\\.New\\("([^"]+)"\\)`))[1];
  const codes = readFileSync(new URL("../../internal/protocol/backup.go", import.meta.url), "utf8");
  for (const code of ["storage_full", "upload_limit", "sign_in"]) assert.ok(codes.includes(`= "${code}"`), code);

  const well = await go({ status: "online" });
  assert.deepEqual([well.title, well.buttons], ["Google Drive is connected.", ["Create a backup policy", "Not now"]]);
  const full = await go({ status: "online", code: "storage_full", error: words("errDriveStorageFull") });
  assert.deepEqual([full.title, full.lede], ["Google Drive is connected, but full.", "Restores work. Backups do not, until you free up space or buy more."]);
  assert.deepEqual(full.buttons, ["Done", "Create a backup policy"]);
  const again = await go({ status: "online", code: "storage_full", error: words("errDriveStorageFull") }, "name@example.com");
  assert.deepEqual([again.title, again.lede, again.buttons], ["Signed in again, but it is full.", full.lede, ["Done"]]);
  const limit = await go({ status: "online", code: "upload_limit", error: words("errDriveUploadLimit") });
  assert.equal(limit.title, "Google Drive is connected.");
  assert.ok(limit.said.includes(words("errDriveUploadLimit")));
  const old = await go({ status: "offline", code: "sign_in", error: words("errDriveSignIn") }, "name@example.com");
  assert.deepEqual([old.title, old.said.includes(words("errDriveSignIn"))], ["Signed in again.", false], "the row's old problem is over");
}

// A status read before an answer was sent arrives after it, and changes nothing.
{
  let late;
  const ui = connect(({ path, method }) => {
    if (path.endsWith("/complete")) return { status: "needs_folder", folders: [] };
    if (method === "GET") return new Promise(resolve => { late = resolve; });
    return { status: "pending", sign_in_url: url };
  });
  globalThis.open = () => popup();
  ui.drive().open();
  ui.drive().useApp({ client_id: id, client_secret: "made-up-secret" });
  await ui.settle();
  await ui.drive().signIn();
  await ui.settle();
  assert.ok(late, "the status is being read");
  await ui.drive().answer({ state: "st-1", code: "4/x" });
  await ui.settle();
  late({ status: "pending", sign_in_url: url });
  await ui.settle();
  assert.equal(ui.drive().screen, "folder");
  ui.view.unmount();
  store.clear();
}

// A registration whose reply was lost is sent again as it was. An answer Core refuses is sent once.
{
  let lost = true, completes = 0;
  const ui = connect(({ path, body }) => {
    if (path.endsWith("/backup-repositories")) { if (lost) { lost = false; return refused(503, "The cluster master is not answering."); } return { operation: { id: body.request_id } }; }
    if (path.endsWith("/complete")) { completes++; return refused(409, "This sign-in has its answer already."); }
    return { status: "done", source, receipt: "receipt-4" };
  });
  globalThis.open = () => popup();
  ui.drive().open();
  ui.drive().useApp({ client_id: id, client_secret: "made-up-secret" });
  await ui.settle();
  await ui.drive().signIn();
  await ui.settle();
  assert.equal(ui.drive().screen, "not-connected");
  await ui.drive().tryAgain();
  await ui.settle();
  const [, first, second, ...more] = ui.posts();
  assert.deepEqual([first.path, second, more], ["clusters/c1/backup-repositories", first, []]);
  await ui.drive().answer({ create_folder: true });
  await ui.settle();
  assert.deepEqual([completes, ui.drive().error], [1, "This sign-in has its answer already."]);
  ui.view.unmount();
  store.clear();
}

// Cancelled while the start was on its way: the window closes and Core is told once it has answered.
{
  let answer;
  const ui = connect(({ path }) => path.endsWith("/cancel") ? {} : new Promise(resolve => { answer = resolve; }));
  const google = popup();
  globalThis.open = () => google;
  ui.drive().open();
  ui.drive().useApp({ client_id: id, client_secret: "made-up-secret" });
  await ui.settle();
  const starting = ui.drive().signIn();
  await ui.drive().cancel();
  answer({ status: "pending", sign_in_url: url });
  await starting;
  await ui.settle();
  const [start, cancel] = ui.posts();
  assert.equal(cancel.path, `clusters/c1/backup-sign-ins/${start.body.request_id}/cancel`);
  assert.deepEqual([google.closed, google.location.href, ui.drive().setup, store.size], [true, "", undefined, 0]);
  ui.view.unmount();
}

// The name follows the server's rule and is checked before the sign-in. A registration refused for it can be renamed.
{
  const server = readFileSync(new URL("../../internal/protocol/managed.go", import.meta.url), "utf8").match(/func ValidResourceName[^]*?\n}/)[0];
  assert.match(server, /len\(name\) <= 200 && strings\.TrimSpace\(name\) != ""/);
  assert.match(server, /return r == '\/' \|\| unicode\.IsControl\(r\) \|\| r == '\ufffe' \|\| r == '\uffff'\n/, "the server's rule changed: change nameProblem too");
  for (const good of ["Google Drive", " Office ", "é".repeat(100), ""]) assert.equal(m.nameProblem(good), "", good);
  for (const slash of ["Home/Drive", "/"]) assert.equal(m.nameProblem(slash), "A name cannot have a / in it.");
  for (const bad of ["a\u0001b", "a\u0085b", "a\ufffeb", "a\uffffb"]) assert.match(m.nameProblem(bad), /cannot be used in a name/);
  assert.equal(m.nameProblem("é".repeat(101)), "That name is too long.");

  let refuse = true;
  const ui = connect(({ path, body }) => {
    if (!path.endsWith("/backup-repositories")) return { status: "done", source, receipt: "receipt-5" };
    return refuse ? refused(400, "stable request_id and valid backup repository required") : { operation: { id: body.request_id } };
  });
  globalThis.open = () => assert.fail("no window for a name that cannot work");
  ui.drive().open();
  ui.drive().choose({ name: "Home/Drive" });
  ui.drive().useApp({ client_id: id, client_secret: "made-up-secret" });
  await ui.settle();
  await ui.drive().signIn();
  await ui.settle();
  assert.equal(ui.posts().length, 0);
  assert.equal(ui.drive().hasFile, true, "the file is kept");
  globalThis.open = () => popup();
  ui.drive().choose({ name: "Home" });
  await ui.settle();
  await ui.drive().signIn();
  await ui.settle();
  assert.deepEqual([ui.drive().screen, ui.drive().rename], ["not-connected", true]);
  refuse = false;
  ui.drive().choose({ name: "Office" });
  await ui.settle();
  await ui.drive().tryAgain();
  await ui.settle();
  assert.deepEqual([ui.drive().screen, ui.posts().at(-1).body.name], ["connecting", "Office"]);
  assert.equal(ui.drive().canCancel, false, "Nex is adding it already, so there is nothing to cancel");
  ui.view.unmount();
  store.clear();
}

// Until the person says which account it is, the words fit both.
{
  const says = (type, text) => m.googleErrors(type).find(e => e.says.includes(text));
  assert.match(says(undefined, "verification").fix, /Gmail[^]*Internal/);
  assert.deepEqual([says(undefined, "verification").next, says(undefined, "verification").newApp], ["audience-page", true]);
  assert.deepEqual([says("personal", "verification").next, says("work", "verification").next, says("work", "verification").newApp], ["new-app", "audience-page", undefined]);
  const lines = m.pictures("work").map(p => p.line);
  assert.deepEqual(lines.map(l => lines.indexOf(l)), lines.map((_, i) => i));
  assert.match(m.pictures("work").find(p => p.id === "internal").note, /name and your email address/);
  for (const step of ["Create", "Select the new project", "Internal", "Add or remove scopes", "Update", "Save", "Web application", "Download JSON"]) assert.ok(lines.some(l => l.includes(step)), step);
}

// A refresh picks the sign-in up again; one Core forgot says so.
{
  const setup = { ...m.newSetup("Google Drive"), step: "sign-in", started: true, open: true };
  m.googleSetups("operator", "c1").set(setup);
  const ui = connect(() => ({ status: "needs_folder", folders: [] }));
  await ui.settle();
  assert.deepEqual([ui.drive().opened, ui.drive().screen], [true, "folder"]);
  assert.equal(ui.calls[0].path, `clusters/c1/backup-sign-ins/${setup.request_id}`);
  ui.view.unmount();
  const gone = connect(() => refused(404, "This sign-in is no longer open. Start again."));
  await gone.settle();
  assert.equal(gone.drive().screen, "failed");
  assert.equal(gone.drive().signInView.error, "This sign-in is no longer open. Start again.");
  gone.view.unmount();
  const offline = connect(() => refused(503, "cluster master cannot answer"));
  await offline.settle();
  assert.deepEqual([offline.drive().screen, offline.drive().reconnecting], ["checking", true], "a master that does not answer ends nothing");
  offline.view.unmount();
  store.clear();
}

// Signing in again: one button, no file, and the existing replace confirmation.
{
  const repo = { id: "repo-1", name: "Offsite", kind: "gdrive", cluster_id: "c1", gdrive_source: source };
  const ui = connect(({ path, body }) => path.endsWith("/backup-repositories") ? { operation: { id: body.request_id } } : { status: "done", source, receipt: "receipt-2" }, { repos: [repo] });
  globalThis.open = () => popup();
  ui.drive().open(repo);
  await ui.settle();
  assert.equal(ui.drive().screen, "sign-in");
  assert.equal(ui.drive().setup.replacing, "name@example.com");
  await ui.drive().signIn();
  await ui.settle();
  const [start, register] = ui.posts();
  assert.deepEqual([start.body.repository_id, "client_id" in start.body, "client_secret" in start.body, "folder_name" in start.body], ["repo-1", false, false, false]);
  assert.deepEqual([register.body.replace_confirmation, register.body.id, register.body.name], ["repo-1", "repo-1", "Offsite"]);
  ui.view.unmount();
  store.clear();
}

// Signing in again with a new app: the make-an-app step for either account, then the same repository goes on.
for (const [choice, address] of [["My own", "overview/personal"], ["Work or school", "projectcreate"]]) {
  const repo = { id: "repo-1", name: "Offsite", kind: "gdrive", cluster_id: "c1", gdrive_source: source };
  const ui = connect(({ path, body }) => path.endsWith("/backup-repositories") ? { operation: { id: body.request_id } } : { status: "done", source, receipt: "receipt-7" }, { repos: [repo] });
  globalThis.open = () => popup();
  const press = async (name) => {
    const view = mountUI(m.GoogleDriveWizard, { drive: ui.drive(), onCreatePolicy() {} });
    view.nodes().find(n => typeof n.props.onClick === "function" && (n.props.title === name || text(n).trim() === name)).props.onClick();
    view.unmount();
    await ui.settle();
  };
  ui.drive().open(repo);
  await ui.settle();
  await press("Use a new file");
  await press("Make a new app");
  assert.equal(ui.drive().screen, "account", "which app to make depends on the account");
  assert.match(wizard(ui.drive()).lede, /name@example\.com/);
  await press("Back");
  assert.equal(ui.drive().screen, "sign-in");
  await press("Use a new file");
  await press("Make a new app");
  await press(choice);
  assert.equal(ui.drive().screen, "app");
  assert.match(wizard(ui.drive()).lede, /name@example\.com/, "the same account has to make it");
  const make = mountUI(m.GoogleDriveWizard, { drive: ui.drive(), onCreatePolicy() {} });
  const step = make.nodes().find(n => n.props.onHaveFile).props;
  make.unmount();
  assert.ok(step.page.includes(address), step.page);
  step.onHaveFile();
  await ui.settle();
  assert.equal(ui.drive().screen, "file");
  ui.drive().useApp({ client_id: id, client_secret: "made-up-secret" });
  await ui.settle();
  await ui.drive().signIn();
  await ui.settle();
  const [start, register] = ui.posts();
  assert.deepEqual([start.body.repository_id, start.body.client_id, "folder_name" in start.body], ["repo-1", id, false]);
  assert.deepEqual([register.body.id, register.body.replace_confirmation, register.body.name], ["repo-1", "repo-1", "Offsite"], "never a new repository");
  ui.view.unmount();
  store.clear();
}

// Without both permissions the wizard does not open.
{
  const ui = connect(() => ({}), { allowed: false });
  ui.drive().open();
  await ui.settle();
  assert.equal(ui.drive().opened, false);
  assert.equal(store.size, 0, "nothing is set up either");
  ui.view.unmount();
  store.clear();
}

// Polling
{
  let visible = true, runs = 0;
  const stop = m.pollWhile(async () => ++runs < 4, () => visible, 5);
  const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
  await wait(12);
  assert.ok(runs >= 1);
  visible = false;
  await wait(10);
  const hidden = runs;
  await wait(40);
  assert.equal(runs, hidden, "a hidden page asks nothing");
  visible = true;
  document.dispatchEvent(new Event("visibilitychange"));
  await wait(60);
  assert.equal(runs, 4, "it goes on when the page is shown, and stops when told it is finished");
  stop();
  let after = 0;
  m.pollWhile(async () => { after++; return true; }, () => true, 5)();
  await wait(20);
  assert.ok(after <= 1, "stopping stops it");
}

// Repository rows, policies and restores
{
  assert.deepEqual(m.backupKinds.map(m.backupKindLabel), ["NFS", "SMB3", "S3", "SFTP", "Google Drive"]);
  const host = (hostID) => ({ id: hostID, hostname: hostID, cluster_id: "c1", connection: "fresh" });
  const repo = (error, access) => ({
    id: "g", cluster_id: "c1", name: "Drive", kind: "gdrive", gdrive_source: source, health: { status: "online", error },
    access: { status: "ok", error, ...access }, member_access: [{ repository_id: "g", host_id: "h2", error, ...access }],
  });
  assert.equal(m.repositoryTarget(repo()), "name@example.com / Nex Backups");
  assert.equal(m.repositoryTarget({ kind: "gdrive", gdrive_source: { ...source, account_email: undefined } }), "Nex Backups");
  const access = r => m.repositoryHostAccess(r, [host("h1"), host("h2")], "h1").map(h => [h.status, h.label]);
  assert.deepEqual(access(repo("", { readable: true, writable: true })), [["online", "Accessible"], ["online", "Accessible"]]);
  const full = "Google Drive is full. Free up space or buy more. Restores still work.";
  assert.deepEqual(access(repo(full, { readable: true, writable: false })), [["online", "Restores only"], ["online", "Restores only"]], "a full Drive can still be restored from, on every host");
  assert.equal(m.repositoryHostAccess(repo(full, { readable: true, writable: false }), [host("h2")], "h1")[0].detail, full);
  assert.deepEqual(access({ ...repo(full, { readable: true, writable: false }), health: { status: "offline", error: full } })[0], ["offline", "No access"], "an offline repository serves no restores");
  assert.deepEqual(access(repo("Google sign-in has ended. Sign in again.", { readable: false, writable: false })), [["offline", "No access"], ["offline", "Error"]]);

  const { policyForm, policyIssues, chooseRepository, driveLimitText } = m.policy;
  const repos = [{ id: "g", kind: "gdrive" }, { id: "n", kind: "nfs" }];
  const form = policyForm(null);
  assert.equal(driveLimitText, "Google Drive backups can run at most twice a day.");
  assert.deepEqual(chooseRepository({ ...form, frequency: "hourly", every_hours: 1 }, "g", repos), { repository_id: "g", every_hours: 12, hours_before: 1 }, "a faster schedule moves to every 12 hours");
  assert.deepEqual(chooseRepository({ ...form, frequency: "hourly", every_hours: 1 }, "n", repos), { repository_id: "n" });
  assert.deepEqual(chooseRepository({ ...form, frequency: "hourly", every_hours: 12 }, "g", repos), { repository_id: "g" });
  assert.deepEqual(chooseRepository(form, "g", repos), { repository_id: "g" });
  // Another kind gives the schedule back, unless it was changed on the way.
  const fast = { ...form, frequency: "hourly", every_hours: 1 };
  const onDrive = { ...fast, ...chooseRepository(fast, "g", repos) };
  assert.deepEqual(chooseRepository(onDrive, "n", repos), { repository_id: "n", every_hours: 1, hours_before: undefined });
  assert.deepEqual(chooseRepository(onDrive, "g", repos), { repository_id: "g" }, "another Drive keeps the limit");
  let picked;
  const pick = uiNodes(m.ScheduleStep({ form: onDrive, disabled: false, onChange: c => { picked = c; }, runs: [], drive: true })).find(n => n.props["aria-labelledby"] === "bp-repeat").props.onChange;
  pick("daily");
  const changed = { ...onDrive, ...picked };
  assert.deepEqual(chooseRepository(changed, "n", repos), { repository_id: "n" });
  pick("hourly");
  assert.deepEqual(chooseRepository({ ...changed, ...picked }, "n", repos), { repository_id: "n" }, "every 12 hours was chosen");
  const hourly = every_hours => policyIssues({ ...form, frequency: "hourly", every_hours, repository_id: "g" }, "", true).schedule;
  assert.deepEqual([1, 8, 12].map(hourly), [driveLimitText, driveLimitText, ""]);
  assert.equal(policyIssues({ ...form, frequency: "hourly", every_hours: 1 }).schedule, "", "other kinds keep every hour");
  for (const frequency of ["daily", "weekly", "monthly"]) assert.equal(policyIssues({ ...form, frequency }, "", true).schedule, "");

  const step = (frequency, drive, onChange = () => {}, every_hours = 12) => uiNodes(m.ScheduleStep({ form: { ...form, frequency, every_hours }, disabled: false, onChange, runs: [], drive }));
  const repeat = nodes => nodes.find(n => n.props["aria-labelledby"] === "bp-repeat");
  assert.deepEqual(repeat(step("daily", true)).props.data.map(d => d.label), ["Every 12 hours", "Daily", "Weekly", "Monthly"]);
  assert.deepEqual(repeat(step("daily", false)).props.data.map(d => d.label), ["Hourly", "Daily", "Weekly", "Monthly"]);
  assert.equal(step("hourly", true).some(n => n.props.label === "Interval"), false, "there is no faster interval to pick");
  assert.deepEqual(step("hourly", true, undefined, 6).find(n => n.props.label === "Interval").props.data.map(d => d.label), ["Every 12 hours"], "a schedule that is too fast can be put right");
  // "Create a backup policy" at the end of the wizard starts with the new repository.
  const opened = change => {
    const ui = mountUI(m.BackupPolicyModal, {
      opened: true, cluster: { id: "c1", name: "C", master_host_id: "h1" }, busy: false, unavailable: false, policies: [], editing: null, repos: repos.map(r => ({ ...r, name: r.id })),
      data: { hosts: [], clusters: [], operations: [], vms: [] }, api: async () => ({}), onClose() {}, onNotify() {}, async onSaved() {}, ...change,
    });
    ui.nodes().filter(n => n.props.className === "bp-step").at(-1).props.onClick();
    ui.flush();
    const chosen = ui.nodes().find(n => n.props.repos).props.form.repository_id;
    ui.unmount();
    return chosen;
  };
  assert.equal(opened({ repository: "g" }), "g");
  assert.equal(opened({}), "");
  const saved = { id: "p", name: "P", enabled: true, paused: false, repository_id: "n", capture_mode: "auto", time_zone: "UTC", rule: { frequency: "daily", hour: 1, minute: 0 }, vm_ids: [], apps: [], retention: { keep_latest: 7 }, revision: 1 };
  assert.equal(opened({ repository: "g", editing: saved }), "n", "a saved policy keeps its own repository");
  m.heldFor("c1").bodies["policy-create"] = { ...saved, request_id: "bpol-1" };
  assert.equal(opened({ repository: "g" }), "n", "a policy that may have arrived is sent again as it was");
  delete m.heldFor("c1").bodies["policy-create"];

  let change;
  repeat(step("daily", true, c => { change = c; })).props.onChange("hourly");
  assert.deepEqual(change, { frequency: "hourly", every_hours: 12, hours_before: undefined });
}

// Pressing the destination that is chosen already changes nothing.
{
  const cluster = { id: "c1", site_id: "s", name: "C", master_host_id: "h1" };
  let drives = 0;
  const ui = mountUI(m.RepositoryModal, {
    opened: true, cluster, data: { sites: [{ id: "s" }], clusters: [cluster], hosts: [], vms: [], storage: [], networks: [], operations: [] }, access: fullAccess, repos: [], replacing: null,
    busy: false, unavailable: false, api: async () => ({}), onClose() {}, onNotify() {}, async onSaved() {}, onGoogleDrive() { drives++; },
  });
  assert.equal(text(ui.nodes().find(n => n.props.title).props.title), "Add backup repository");
  const card = text => ui.nodes().find(n => n.props.className === "gd-kind" && [n.props.children].flat().includes(text)).props;
  const directory = () => ui.nodes().find(n => /^Directory/.test(n.props.label ?? "")).props;
  directory().onChange({ currentTarget: { value: "backups/nex" } });
  ui.flush();
  card("NFS export").onClick();
  ui.flush();
  assert.equal(directory().value, "backups/nex");
  card("SMB3 share").onClick();
  ui.flush();
  assert.equal(directory().value, "", "another kind starts empty, as before");
  card("Google Drive").onClick();
  assert.equal(drives, 1);
  ui.unmount();
}
console.log("google-drive-connect ok");
