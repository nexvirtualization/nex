// SPDX-License-Identifier: AGPL-3.0-only
// The Google Drive wizard's rules and words: the app file, the messages of Google's window, what each
// sign-in status shows and the saved progress. Everything here is plain, so it is tested without the wizard.
import { rid, type BackupRepository, type BackupSignIn } from "../../../backup-types";
import type { GoogleSetup } from "../../../backup-held";

// GoogleReturnURL in internal/protocol/backup_sign_in.go, to the letter.
export const googleReturnURL = "https://nexvirtualization.com/google/";
const returnOrigin = new URL(googleReturnURL).origin;

export type AccountType = "personal" | "work";

// The server's rule for a name (ValidResourceName in internal/protocol/managed.go), so a wrong one is
// said before the sign-in. An empty name gets the usual one.
export function nameProblem(name: string): string {
  const text = name.trim();
  if (text.includes("/")) return "A name cannot have a / in it.";
  if (/[\p{Cc}\ufffe\uffff]/u.test(text)) return "That name has a character that cannot be used in a name.";
  return new TextEncoder().encode(text).length > 200 ? "That name is too long." : "";
}

// Google app file

export type GoogleApp = { client_id: string; client_secret: string; project?: string };
export type FileProblem = "not-app-file" | "wrong-type" | "no-address" | "no-secret";
export type AppFile = {
  // Missing when the file cannot be used. With "no-address" the same file works once Google has the address.
  app?: GoogleApp;
  problem?: FileProblem;
  // A Google app file, the right type of app, its secret, the right address.
  passed: [boolean, boolean, boolean, boolean];
};

export const maxAppFile = 64 * 1024;

export const fileProblems: Record<FileProblem, string> = {
  "not-app-file": "This is not the file from Google. Choose the one that starts with client_secret.",
  "wrong-type": "This app is the wrong type. Make a new one and choose Web application.",
  "no-address": "The return address is missing. Add it at Google, then continue.",
  "no-secret": "This file has no secret. At Google, select Add secret, download the file and choose it here.",
};

// The same rule as Core's, so a wrong ID is refused before the sign-in starts.
const clientID = /^[0-9]{1,32}(-[a-z0-9_]{1,128})?\.apps\.googleusercontent\.com$/;

export function typedApp(id: string, secret: string): GoogleApp | undefined {
  const app = { client_id: id.trim(), client_secret: secret.trim() };
  return clientID.test(app.client_id) && /^[!-~]{1,256}$/.test(app.client_secret) ? app : undefined;
}

export function readAppFile(text: string): AppFile {
  let file: { web?: Record<string, unknown>; installed?: unknown; type?: unknown } | null = null;
  try {
    file = JSON.parse(text);
  } catch { /* not JSON */ }
  if (file?.installed || file?.type === "service_account") return { problem: "wrong-type", passed: [true, false, false, false] };
  const web = file?.web;
  if (!web || !clientID.test(String(web.client_id))) return { problem: "not-app-file", passed: [false, false, false, false] };
  const address = Array.isArray(web.redirect_uris) && web.redirect_uris.includes(googleReturnURL);
  const app = typedApp(String(web.client_id), String(web.client_secret ?? ""));
  if (!app) return { problem: "no-secret", passed: [true, true, false, address] };
  if (typeof web.project_id === "string") app.project = web.project_id;
  return { app, passed: [true, true, true, address], ...(address ? {} : { problem: "no-address" as const }) };
}

// Google setup pages

const console_ = "https://console.cloud.google.com";
export const makeAppPage: Record<AccountType, string> = {
  personal: `${console_}/auth/overview/personal?clientType=web`,
  work: `${console_}/projectcreate`,
};

// The page of the app itself. A client ID starts with the number of its project.
export function clientPage(id = "", project = id.match(/^[0-9]+/)?.[0]): string {
  return id && project ? `${console_}/auth/clients/${encodeURIComponent(id)}?project=${encodeURIComponent(project)}` : `${console_}/auth/clients`;
}

export type Picture = { id: string; line: string; note?: string; page?: string };

const addressNote = "Google warns about addresses you don't own. This one belongs to Nex and you may use it. Your app file only goes to your own Nex.";

export function pictures(type: AccountType): Picture[] {
  if (type === "personal") return [
    { id: "type", line: "Choose Web application. It may be chosen already.", note: "Does Google ask for an app name, or External or Internal? That is the wrong page. Come back and select Copy and open Google again." },
    { id: "address", line: "Paste the address.", note: addressNote },
    { id: "create", line: "Accept the terms, then select Create." },
    { id: "download", line: "Select Download JSON.", note: "Google offers this file only once." },
  ];
  return [
    { id: "project", line: "Name the project, then select Create." },
    { id: "select", line: "Select the new project at the top.", note: "Google may still show another project. Check the name at the top on every page." },
    { id: "internal", line: "Select Get started and choose Internal.", note: "Google also asks for an app name and your email address. Any name will do.", page: `${console_}/auth/overview` },
    { id: "scopes", line: "Select Add or remove scopes.", page: `${console_}/auth/scopes` },
    { id: "access", line: "Tick .../auth/drive, then select Update." },
    { id: "save", line: "Select Save." },
    { id: "client", line: "Choose Web application, paste the address, then select Create.", note: addressNote, page: `${console_}/auth/clients/create` },
    { id: "download", line: "Select Download JSON.", note: "Google offers this file only once." },
  ];
}

export type GoogleError = {
  says: string;
  fix: string;
  // What the button does: open the Google window again, make a new app, or open the app's page at Google.
  next: "open-again" | "new-app" | "app-page" | "audience-page";
  // A new app may be the answer as well.
  newApp?: true;
};

export const audiencePage = `${console_}/auth/audience`;

// Without a type the person has not said whose account it is, so the words fit both.
export function googleErrors(type?: AccountType): GoogleError[] {
  return [
    { says: "This client is restricted to personal use only", fix: "This is not the account that made the app. Choose that account.", next: "open-again", newApp: true },
    !type
      ? { says: "…has not completed the Google verification process", fix: "With Gmail, make a new app from Nex. With a work or school account, change the app to Internal at Google, then open the window again.", next: "audience-page", newApp: true }
      : type === "personal"
      ? { says: "…has not completed the Google verification process", fix: "This app is the wrong type and cannot be changed. Make a new one from Nex.", next: "new-app" }
      : { says: "…has not completed the Google verification process", fix: "The app must be Internal. Change it at Google, then open the window again.", next: "audience-page" },
    { says: "redirect_uri_mismatch", fix: "The return address is missing or different. Paste it at Google, then open the window again.", next: "app-page" },
    { says: "The OAuth client was not found, or invalid_client", fix: "Google is still setting up your app. Wait a few minutes, then try again.", next: "open-again" },
    { says: "org_internal", fix: "Choose your work or school account.", next: "open-again" },
    { says: "Access blocked by your administrator", fix: "Ask your Google administrator to allow the app, then try again.", next: "open-again" },
  ];
}

// Sign-in window response

export type GoogleAnswer = { state: string; code: string } | { state: string; error: string };

export function expectedState(signInURL: string | undefined): string {
  return signInURL ? new URL(signInURL).searchParams.get("state") ?? "" : "";
}

// readReturn takes the return page's message, and nothing else. After a refresh the window that was
// opened is not known any more (opened is null); the state alone then proves which sign-in it answers.
export function readReturn(event: Pick<MessageEvent, "origin" | "source" | "data">, opened: unknown, state: string): GoogleAnswer | undefined {
  const { data } = event;
  if (event.origin !== returnOrigin || (opened && event.source !== opened) || data?.type !== "nex-google-return" || !state || data.state !== state) return undefined;
  if (typeof data.error === "string" && data.error) return { state, error: data.error };
  return typeof data.code === "string" && data.code ? { state, code: data.code } : undefined;
}

export function answerReturn(source: Pick<Window, "postMessage">) {
  source.postMessage({ type: "nex-google-received" }, returnOrigin);
}

// readPasted reads what the return page's Copy button gives: the state and the code joined by a dot.
export function readPasted(text: string, state: string): { answer?: GoogleAnswer; problem?: string } {
  const pasted = text.trim();
  const dot = pasted.indexOf(".");
  if (dot < 1 || dot === pasted.length - 1) return { problem: "That is not it. In the Google window, select Copy, then paste here." };
  if (pasted.slice(0, dot) !== state) return { problem: "This is from an earlier sign-in. Open the Google window again." };
  return { answer: { state, code: pasted.slice(dot + 1) } };
}

// Saved progress

export const defaultFolder = "Nex Backups";

export function newSetup(name: string): GoogleSetup {
  return { step: "account", open: true, started: false, name, folder: defaultFolder, request_id: rid("gsign"), registration_request_id: rid("brepo"), repository_id: rid("brepo") };
}

export const reconnectSetup = (repo: BackupRepository): GoogleSetup => ({
  ...newSetup(repo.name), step: "sign-in", repository_id: repo.id,
  folder: repo.gdrive_source?.folder_name || defaultFolder,
  replacing: repo.gdrive_source?.account_email || "the same account",
});

// The app file is never kept, so before the sign-in starts a refresh asks for it again.
export const resumeSetup = (setup: GoogleSetup): GoogleSetup =>
  setup.step === "sign-in" && !setup.started && !setup.replacing ? { ...setup, step: "file" } : setup;

// A sign-in that ended, or that asks for another app or folder, needs new IDs. The repository keeps its own.
export const startAgain = (setup: GoogleSetup, step: GoogleSetup["step"]): GoogleSetup =>
  ({ ...setup, step, started: false, request_id: rid("gsign"), registration_request_id: rid("brepo") });

export const registerAgain = (setup: GoogleSetup): GoogleSetup => ({ ...setup, registration_request_id: rid("brepo") });

export function freeName(repos: Pick<BackupRepository, "name">[], name = "Google Drive"): string {
  const taken = new Set(repos.map((r) => r.name));
  for (let n = 1; ; n++) {
    const free = n === 1 ? name : `${name} ${n}`;
    if (!taken.has(free)) return free;
  }
}

export type Registration = { status: "none" | "running" | "succeeded" | "failed"; error?: string };
export type Screen = GoogleSetup["step"] | "waiting" | "checking" | "drive-off" | "folder" | "connecting" | "connected" | "failed" | "not-connected";

export function screenOf(setup: GoogleSetup, view: BackupSignIn | undefined, registration: Registration): Screen {
  if (registration.status === "succeeded") return "connected";
  if (registration.status === "failed") return "not-connected";
  if (registration.status === "running") return "connecting";
  if (!setup.started) return setup.step;
  switch (view?.status) {
    case "drive_off": return "drive-off";
    case "needs_folder": return "folder";
    case "done": return "connecting";
    case "failed":
    case "expired":
    case "cancelled": return "failed";
    default: return view?.sign_in_url ? "waiting" : "checking";
  }
}

export const signInEnded = (view: BackupSignIn | undefined) => ["done", "failed", "expired", "cancelled"].includes(view?.status ?? "");

const failureTitles: Record<string, string> = {
  not_approved: "Nex was not approved.",
  google_refused: "Google refused.",
  app_refused: "Google does not accept the app.",
  code_refused: "That sign-in was too old.",
  no_drive_access: "Nex needs your Google Drive.",
  no_lasting_access: "The sign-in did not stick.",
  wrong_account: "That is another account.",
  folder_missing: "The folder is missing.",
  master_changed: "Another host took over.",
  cluster_changed: "The cluster changed.",
  clock_wrong: "The clock is wrong.",
  unreachable: "Google cannot be reached.",
  certificate_refused: "Nex could not check it is Google.",
  drive_full: "Google Drive is full.",
  not_saved: "Nex could not save the sign-in.",
  not_writable: "Nex could not save the sign-in.",
};

// failureHelp is what an ended sign-in shows: Core's own words, and the step that starts the next one.
export function failureHelp(view: Pick<BackupSignIn, "status" | "error_code" | "error">, replacing: boolean): { title: string; text: string; next: "file" | "sign-in" } {
  return {
    title: failureTitles[view.error_code ?? ""] ?? (view.status === "expired" ? "That took too long." : "The sign-in ended."),
    text: view.error || "This sign-in was closed. Start again.",
    next: replacing && view.error_code !== "app_refused" ? "sign-in" : "file",
  };
}

// pollWhile runs until run answers false. A hidden page asks nothing, and asks at once when it is shown again.
export function pollWhile(run: () => Promise<boolean>, visible: () => boolean, every = 2000): () => void {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let running = false, stopped = false;
  const stop = () => {
    stopped = true;
    clearTimeout(timer);
    document.removeEventListener("visibilitychange", next);
  };
  async function next() {
    clearTimeout(timer);
    if (stopped || running || !visible()) return;
    running = true;
    const more = await run();
    running = false;
    if (!more) stop();
    else if (!stopped) timer = setTimeout(next, every);
  }
  document.addEventListener("visibilitychange", next);
  void next();
  return stop;
}
