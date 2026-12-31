// SPDX-License-Identifier: AGPL-3.0-only
// Core manages Google sign-in. The hook stays on the Backups page so closing the wizard
// doesn't interrupt sign-in.
import { useEffect, useRef, useState, type DragEvent, type ReactNode, type RefObject } from "react";
import { Group, Loader, Modal, PasswordInput, TextInput, type SelectProps } from "@mantine/core";
import { useMediaQuery } from "@mantine/hooks";
import { IconAccount, IconArrowLeft, IconCheck, IconChevronLeft, IconChevronRight, IconClose, IconCopy, IconFolder, IconFolderNew, IconSite, IconUpload, IconWarning } from "../../../icons";
import { NexBrandMark } from "../..";
import { googleSetups, isDefinitive, shownInSetup, type GoogleSetup } from "../../../backup-held";
import { backupOpID, repositoryHealth, type BackupOpReply, type BackupRepository, type BackupSignIn } from "../../../backup-types";
import { unfinished } from "../../../dock";
import { sentence } from "../../../labels";
import type { API, Cluster, Operation } from "../../../types";
import { formatBytes } from "../../format";
import type { ToastMessage } from "../../page-types";
import { errorMessage } from "./RestoreModal";
import {
  answerReturn,
  audiencePage,
  clientPage,
  defaultFolder,
  expectedState,
  failureHelp,
  fileProblems,
  freeName,
  googleErrors,
  googleReturnURL,
  makeAppPage,
  maxAppFile,
  nameProblem,
  newSetup,
  pictures,
  pollWhile,
  readAppFile,
  readPasted,
  readReturn,
  reconnectSetup,
  registerAgain,
  resumeSetup,
  screenOf,
  signInEnded,
  startAgain,
  typedApp,
  type AccountType,
  type AppFile,
  type GoogleApp,
  type GoogleError,
  type Picture,
  type Registration,
  type Screen,
} from "./google-drive-model";
import "../vms/CreateVMWizard.css";
import "./GoogleDriveConnect.css";

type SignInAnswer = { state: string; code: string } | { state: string; error: string } | { create_folder: true } | { folder_id: string };

export type GoogleDriveProps = {
  api: API;
  cluster: Cluster | null;
  account: string;
  repos: BackupRepository[];
  operations: Operation[];
  // The account may configure backups and submit storage credentials here.
  allowed: boolean;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
  onConnected: () => Promise<void>;
};

// Opened on the click itself, or the browser blocks it. It keeps its opener: the return page answers to it.
const openGoogleWindow = (address = "") => window.open(address, "nex-google", "popup,width=560,height=720");

function focusRepositoryAction(repositoryID?: string) {
  const again = repositoryID && `gd-again-${repositoryID}`;
  for (const id of [again, "gd-add", "gd-repositories"]) {
    const target = id && document.getElementById(id);
    if (target && !target.matches(":disabled")) return target.focus();
  }
}

export function useGoogleDriveConnect({ api, cluster, account, repos, operations, allowed, onNotify, onConnected }: GoogleDriveProps) {
  const apiRef = useRef(api);
  apiRef.current = api;
  const clusterID = cluster?.id ?? "";
  const saved = googleSetups(account, clusterID);
  // A setup that waits, while the person decides whether to carry on with it or to start the other one.
  const [asked, setAsked] = useState<{ repo?: BackupRepository }>();
  const [setup, setSetupState] = useState<GoogleSetup | undefined>(() => {
    const kept = saved.get();
    return kept && resumeSetup(kept);
  });
  const latest = useRef(setup);
  // The app file stays in memory, and only until Core has it.
  const app = useRef<GoogleApp | undefined>(undefined);
  const google = useRef<Window | null>(null);
  const [view, setView] = useState<BackupSignIn>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [blocked, setBlocked] = useState(false);
  const [reconnecting, setReconnecting] = useState(false);
  // The registration that was sent, and why it was refused.
  const [sent, setSent] = useState<{ id: string; error?: string; unknown?: boolean; invalid?: boolean }>();
  // The registration's task, as the wizard read it.
  const [task, setTask] = useState<Operation>();
  // The repository as Core tested it with the registration, or only the ID once that took too long to learn.
  const [added, setAdded] = useState<{ id: string; repo?: BackupRepository }>();
  // Core refused to reuse the finished sign-in, so only a new one helps.
  const [spent, setSpent] = useState(false);
  // Counts what was sent to the sign-in, so a slower reading from before it is dropped.
  const turn = useRef(0);

  const base = `clusters/${encodeURIComponent(clusterID)}`;
  const signInPath = (id: string) => `${base}/backup-sign-ins/${encodeURIComponent(id)}`;

  function update(next: GoogleSetup | undefined) {
    latest.current = next;
    saved.set(next);
    setSetupState(next);
  }
  const choose = (change: Partial<GoogleSetup>) => {
    setError("");
    const kept = latest.current;
    if (!kept) return;
    // A start whose reply was lost may have reached Core, which refuses the same ID with another folder.
    update({ ...(change.folder === undefined ? kept : startAgain(kept, kept.step)), ...change });
  };
  function clear() {
    turn.current++;
    app.current = undefined;
    setView(undefined);
    setError("");
    setBlocked(false);
    setReconnecting(false);
    setSent(undefined);
    setSpent(false);
  }

  const reports = [task, ...operations].filter((o) => o && o.id === setup?.registration_request_id);
  // Either copy can be the older one. A task that needed attention can still succeed.
  const operation = reports.find((o) => o!.status === "succeeded") ?? reports.find((o) => !unfinished.has(o!.status)) ?? reports[0];
  const refusal = sent && sent.id === setup?.registration_request_id ? sent.error : undefined;
  const registered = operation?.status === "succeeded" ? operation.id : undefined;
  const registration: Registration = operation
    ? registered ? { status: added?.id === registered ? "succeeded" : "running" }
      : unfinished.has(operation.status) ? { status: "running" }
      : { status: "failed", error: operation.error }
    : refusal ? { status: "failed", error: refusal } : { status: "none" };
  const screen: Screen = setup ? screenOf(setup, view, registration) : "account";
  const state = screen === "waiting" ? expectedState(view?.sign_in_url) : "";

  function open(repo?: BackupRepository) {
    if (!allowed) return;
    const kept = latest.current;
    if (kept && (repo ? kept.repository_id === repo.id : !kept.replacing)) {
      update({ ...kept, open: true });
      return;
    }
    if (kept && kept.step !== "account") setAsked({ repo });
    else begin(repo);
  }
  function begin(repo?: BackupRepository) {
    const kept = latest.current;
    setAsked(undefined);
    if (kept) void endSignIn(kept);
    clear();
    update(repo ? reconnectSetup(repo) : newSetup(freeName(repos)));
  }
  function close() {
    if (asked) setAsked(undefined);
    else if (screen === "connected") {
      clear();
      update(undefined);
    } else if (latest.current) update({ ...latest.current, open: false });
  }

  async function endSignIn(kept: GoogleSetup) {
    google.current?.close();
    google.current = null;
    if (!kept.started) return;
    // A sign-in Core cannot be told about ends by itself after 30 minutes.
    await apiRef.current(`${signInPath(kept.request_id)}/cancel`, "POST").catch(() => {});
  }
  async function cancel() {
    const kept = latest.current;
    focusRepositoryAction(kept?.replacing ? kept.repository_id : undefined);
    clear();
    update(undefined);
    if (kept) await endSignIn(kept);
  }

  function useApp(file: GoogleApp) {
    app.current = file;
    setError("");
    if (latest.current) update(startAgain(latest.current, "sign-in"));
  }

  // Ends what is left of a sign-in and goes to the step that starts the next one.
  function restart(step: GoogleSetup["step"]) {
    const kept = latest.current;
    if (!kept) return;
    if (!signInEnded(view)) void endSignIn(kept);
    clear();
    update(startAgain(kept, step));
  }

  const start = (s: GoogleSetup) => ({
    request_id: s.request_id, registration_request_id: s.registration_request_id, repository_id: s.repository_id,
    ...(s.replacing ? {} : { folder_name: s.folder.trim() || defaultFolder }),
  });

  async function signIn() {
    const current = latest.current;
    if (!current || busy || nameProblem(current.name)) return;
    const opened = openGoogleWindow();
    try {
      if (opened) {
        opened.document.title = "Google";
        opened.document.body.textContent = "Opening Google…";
      }
    } catch { // This window is still at Google from an earlier sign-in. It goes to the new one below.
      opened?.focus();
    }
    setBusy(true);
    setError("");
    const file = app.current;
    try {
      const reply = await apiRef.current<BackupSignIn>(`${base}/backup-sign-ins`, "POST",
        { ...start(current), ...(file ? { client_id: file.client_id, client_secret: file.client_secret } : {}) });
      if (latest.current?.request_id !== current.request_id) {
        opened?.close();
        void endSignIn({ ...current, started: true });
        return;
      }
      app.current = undefined;
      turn.current++;
      setView(reply);
      update({ ...latest.current, started: true });
      google.current = opened;
      setBlocked(!opened);
      if (opened && reply.sign_in_url) opened.location.href = reply.sign_in_url;
    } catch (e) {
      opened?.close();
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  function openGoogle() {
    google.current = openGoogleWindow(view?.sign_in_url);
    setBlocked(!google.current);
  }

  async function answer(body: SignInAnswer) {
    const current = latest.current;
    if (!current) return;
    const before = view;
    const mine = ++turn.current;
    setError("");
    setView((v) => v && { ...v, status: "pending", sign_in_url: undefined });
    for (let attempt = 1; ; attempt++) {
      try {
        // A repeated answer changes nothing in Core, so a lost reply is sent again.
        const reply = await apiRef.current<BackupSignIn>(`${signInPath(current.request_id)}/complete`, "POST", body);
        if (turn.current !== mine) return;
        turn.current++;
        setView(reply);
        return;
      } catch (e) {
        if (turn.current !== mine) return;
        const refused = isDefinitive(e) || (e as { status?: number }).status === 409;
        if (!refused && attempt < 3) {
          await new Promise((resolve) => setTimeout(resolve, 1000 * attempt));
          if (turn.current !== mine) return;
          continue;
        }
        turn.current++;
        setView(before);
        setError(errorMessage(e));
        return;
      }
    }
  }

  async function register(signedIn: BackupSignIn) {
    const current = latest.current;
    if (!current) return;
    const id = current.registration_request_id;
    setSent({ id });
    try {
      const reply = await apiRef.current<BackupOpReply>(`${base}/backup-repositories`, "POST", {
        request_id: id, id: current.repository_id, name: current.name.trim() || "Google Drive", kind: "gdrive",
        gdrive_source: signedIn.source, credential_ref: signedIn.receipt, credential_request_id: current.request_id,
        ...(current.replacing ? { replace_confirmation: current.repository_id } : {}),
      });
      if (!backupOpID(reply)) throw new Error("Nex did not start the registration.");
    } catch (e) {
      const status = (e as { status?: number }).status;
      setSent({ id, error: errorMessage(e), unknown: !(isDefinitive(e) || status === 409), invalid: status === 400 && !current.replacing });
    }
  }

  // Needs no file and no Google window: Core moves the finished sign-in to a new registration.
  async function tryAgain() {
    const current = latest.current;
    if (!current || busy || nameProblem(current.name)) return;
    if (sent?.unknown && view?.status === "done") {
      // It may have arrived, so the same registration is sent again.
      await register(view);
      return;
    }
    setBusy(true);
    setError("");
    const next = registerAgain(current);
    try {
      const reply = await apiRef.current<BackupSignIn>(`${base}/backup-sign-ins`, "POST", start(next));
      if (latest.current?.request_id !== current.request_id) return;
      turn.current++;
      setSent(undefined);
      setView(reply);
      update(next);
    } catch (e) {
      if (latest.current?.request_id !== current.request_id) return;
      setError(errorMessage(e));
      setSpent(isDefinitive(e) || (e as { status?: number }).status === 409);
    } finally {
      setBusy(false);
    }
  }

  // Follow the sign-in while it is not finished.
  const following = Boolean(setup?.started && !signInEnded(view) && registration.status === "none");
  useEffect(() => {
    const current = latest.current;
    if (!following || !current) return;
    return pollWhile(async () => {
      const asked = turn.current;
      try {
        const reply = await apiRef.current<BackupSignIn>(signInPath(current.request_id));
        setReconnecting(false);
        if (turn.current !== asked) return true;
        setView(reply);
        return !signInEnded(reply);
      } catch (e) {
        if (turn.current !== asked) return true;
        if ((e as { status?: number }).status === 404) {
          setView({ request_id: current.request_id, repository_id: current.repository_id, status: "failed", error: errorMessage(e) });
          return false;
        }
        setReconnecting(true);
        return true;
      }
    }, () => document.visibilityState !== "hidden");
  }, [following, setup?.request_id]);

  useEffect(() => {
    if (!state) return;
    const receive = (event: MessageEvent) => {
      const received = readReturn(event, google.current, state);
      if (!received) return;
      answerReturn(event.source as Window);
      google.current = null;
      void answer(received);
    };
    window.addEventListener("message", receive);
    return () => window.removeEventListener("message", receive);
  }, [state]);

  useEffect(() => {
    if (screen === "connecting" && view && !operation && sent?.id !== setup?.registration_request_id) void register(view);
  }, [screen, view, operation, sent, setup?.registration_request_id]);

  // The page holds only the newest tasks and can be a minute behind, so the wizard reads its own.
  const reading = screen === "checking" || (screen === "connecting" && !registered) ? setup?.registration_request_id : undefined;
  useEffect(() => {
    if (!reading) return;
    return pollWhile(async () => {
      const found = (await apiRef.current<Operation[] | null>(`operations?id=${encodeURIComponent(reading)}`).catch(() => null))?.[0];
      if (found) setTask(found);
      return true;
    }, () => document.visibilityState !== "hidden", 5000);
  }, [reading]);

  // Core reports the task and the repository's new health together, so a list asked for now has that health.
  // The page's own row can be older. Without an answer the setup still finishes, and says nothing about the health.
  useEffect(() => {
    const id = latest.current?.repository_id;
    if (!registered || !id) return;
    const limit = setTimeout(() => setAdded((known) => known?.id === registered ? known : { id: registered }), 10_000);
    const stop = pollWhile(async () => {
      const list = await apiRef.current<BackupRepository[] | null>(`${base}/backup-repositories`).catch(() => null);
      const found = list?.find((r) => r.id === id);
      if (!found || repositoryHealth(found) === "unknown") return true;
      clearTimeout(limit);
      setAdded({ id: registered, repo: found });
      return false;
    }, () => document.visibilityState !== "hidden", 1000);
    return () => {
      clearTimeout(limit);
      stop();
    };
  }, [registered]);

  useEffect(() => {
    if (screen !== "connected" || !setup) return;
    saved.set(undefined);
    if (!setup.open) {
      onNotify(`${setup.name} is connected`, { tone: "success" });
      clear();
      update(undefined);
      if (asked) begin(asked.repo);
    }
    void onConnected();
  }, [screen]);

  const asking = Boolean(asked);
  const opened = Boolean((setup?.open || asking) && allowed);
  const registering = setup?.open && allowed ? setup?.registration_request_id : undefined;
  useEffect(() => {
    if (!registering) return;
    shownInSetup.add(registering);
    return () => { shownInSetup.delete(registering); };
  }, [registering]);

  const repo = added && added.id === registered ? added.repo : undefined;
  return {
    setup, screen, busy, blocked, reconnecting, spent, signInView: view, state,
    error: error || registration.error || "",
    opened, asking,
    // The server refused what was sent, and the name is the part the person wrote.
    rename: Boolean(sent?.invalid && sent.id === setup?.registration_request_id),
    // Once Nex adds the repository there is nothing left to cancel.
    canCancel: screen !== "connecting",
    hasFile: Boolean(app.current),
    // What the Repositories tab says about a setup that is not finished and not open.
    waiting: !setup || setup.open || !allowed || setup.step === "account" ? ""
      : !setup.started ? "Google Drive setup is not finished"
      : screen === "checking" || screen === "connecting" ? "Connecting Google Drive"
      : screen === "failed" || screen === "not-connected" ? "Google Drive is not connected"
      : "Google sign-in waiting",
    freeBytes: repo?.access?.available_bytes,
    // Why a connected Drive takes no backups now. Core tests it with the registration.
    full: repo?.health?.code === "storage_full",
    limit: repo?.health?.code === "upload_limit" ? repo.health.error : "",
    open, close, startOver: () => begin(asked?.repo),
    show: () => { setAsked(undefined); choose({ open: true }); }, cancel, choose, useApp, signIn, openGoogle, answer, restart, tryAgain,
  };
}

export type GoogleDrive = ReturnType<typeof useGoogleDriveConnect>;

const outside = { target: "_blank", rel: "noopener noreferrer" };

// The first of the three steps a screen belongs to.
const stepOf: Record<Screen, number> = {
  account: 0, app: 0, file: 1, "sign-in": 2, waiting: 2, checking: 2, "drive-off": 2, folder: 2, connecting: 2, connected: 3, failed: 2, "not-connected": 2,
};
const stepNames = ["Make your Google app", "Give Nex the file", "Sign in"];

export function GoogleDriveWizard({ drive, onCreatePolicy }: { drive: GoogleDrive; onCreatePolicy: () => void }) {
  const narrow = useMediaQuery("(max-width: 900px)");
  const heading = useRef<HTMLHeadingElement>(null);
  // A part of a screen that opens in its place: pasting a code, Google's errors, another account, typing the app in.
  const [aside, setAside] = useState<"" | "paste" | "errors" | "other-account" | "type">("");
  const [picture, setPicture] = useState(0);
  const [wentToGoogle, setWentToGoogle] = useState(false);
  const [file, setFile] = useState<AppFile & { name: string }>();
  const [dragging, setDragging] = useState(false);
  const { setup, screen, opened } = drive;

  useEffect(() => {
    setAside("");
    if (screen !== "file") setFile(undefined);
  }, [screen, opened]);
  useEffect(() => {
    if (!opened) return;
    const timer = setTimeout(() => heading.current?.focus(), 60);
    return () => clearTimeout(timer);
  }, [screen, aside, opened, drive.asking]);

  // Back to what opened it, once the closing window has let go of the keyboard.
  const goesOn = useRef(false);
  const from = useRef<string | undefined>(undefined);
  if (opened) from.current = setup?.replacing ? setup.repository_id : undefined;
  const returning = useRef<ReturnType<typeof setTimeout>>(undefined);
  useEffect(() => {
    if (!opened) return;
    clearTimeout(returning.current);
    goesOn.current = false;
    return () => {
      if (goesOn.current) return;
      returning.current = setTimeout(() => {
        const resume = document.getElementById("gd-continue");
        if (resume) resume.focus();
        else focusRepositoryAction(from.current);
      }, 320);
    };
  }, [opened]);

  // A good file needs no further click. The ticks are seen first.
  const goodFile = file && !file.problem ? file.app : undefined;
  useEffect(() => {
    if (!goodFile) return;
    const timer = setTimeout(() => drive.useApp(goodFile), 1500);
    return () => clearTimeout(timer);
  }, [goodFile]);

  if (!setup) return null;
  const type: AccountType = setup.account ?? "personal";
  const wrongName = setup.replacing ? "" : nameProblem(setup.name);
  const beforeSignIn = !setup.started;

  async function read(chosen: File | undefined) {
    if (!chosen) return;
    drive.choose({ step: "file" });
    setAside("");
    const text = chosen.size > maxAppFile ? "" : await chosen.text().catch(() => "");
    setFile({ ...readAppFile(text), name: chosen.name });
  }
  function drop(e: DragEvent) {
    e.preventDefault();
    setDragging(false);
    if (beforeSignIn) void read(e.dataTransfer.files[0]);
  }
  function makeAnother() {
    setFile(undefined);
    setPicture(0);
    setWentToGoogle(false);
    // Which app to make depends on the account, so ask when it is not known.
    const step = setup!.account ? "app" : "account";
    if (setup!.started) drive.restart(step);
    else drive.choose({ step });
  }

  const link = (text: string, onClick: () => void) => <button type="button" className="gw-link" onClick={onClick}>{text}</button>;
  const big = (text: ReactNode, onClick: () => void, disabled = false) =>
    <button type="button" className="gw-next gd-big" disabled={disabled} onClick={onClick}>{text}</button>;
  const issue = (wrongName || drive.error) && <p className="gw-issue" role="alert">{wrongName || drive.error}</p>;
  const reconnecting = drive.reconnecting && <p className="gw-note" role="status">Nex is not answering. Trying again…</p>;

  type Shown = { title: string; lede?: ReactNode; body?: ReactNode; side?: ReactNode; back?: () => void };
  function show(): Shown {
    if (drive.asking && screen === "connecting") return {
      title: "One moment.",
      lede: <>Nex is still connecting <b>{setup!.name}</b>. The next one opens by itself.</>,
      body: <p className="gd-status" role="status"><Loader size={20} color="var(--gw-accent)" aria-hidden />Testing the folder</p>,
      side: <LinkDrawing state="working" />,
    };
    if (drive.asking) return {
      title: "Finish the other one first?",
      lede: setup!.replacing ? <>You were signing in to <b>{setup!.name}</b> again. Starting over ends that.</> : <>You were setting up <b>{setup!.name}</b>. Starting over ends that.</>,
      body: <>{big("Continue it", drive.show)}{link("Start over", drive.startOver)}</>,
      side: <LinkDrawing state="waiting" />,
    };
    switch (screen) {
      case "account": return {
        title: "Whose Google account?",
        lede: setup!.replacing ? <>Nex needs an app made with <b>{setup!.replacing}</b>.</> : "Use the account that will hold your backups.",
        body: (
          <>
            <div className="gw-choices" role="group" aria-label="Google account">
              <AccountChoice icon={<IconAccount size={24} />} title="My own" sub="It ends in @gmail.com" onClick={() => drive.choose({ account: "personal", step: "app" })} />
              <AccountChoice icon={<IconSite size={24} />} title="Work or school" sub="Your organization runs it" onClick={() => drive.choose({ account: "work", step: "app" })} />
            </div>
            {link("I already have the file", () => drive.choose({ step: "file" }))}
          </>
        ),
        side: <LinkDrawing state="idle" />,
        back: setup!.replacing ? () => drive.choose({ step: "sign-in" }) : undefined,
      };
      case "app": return {
        title: "Make your Google app.",
        lede: setup!.replacing ? <>Use <b>{setup!.replacing}</b> at Google. Check the picture at the top right of Google's page.</>
          : type === "personal"
          ? "Use the Google account that will hold your backups. Check the picture at the top right of Google's page."
          : "Sign in to Google with your work or school account.",
        body: (
          <MakeApp went={wentToGoogle} page={makeAppPage[type]} onWent={() => setWentToGoogle(true)} onHaveFile={() => drive.choose({ step: "file" })} />
        ),
        side: <Pictures key={type} list={pictures(type)} at={picture} onAt={setPicture} />,
        back: () => {
          setWentToGoogle(false);
          setPicture(0);
          drive.choose({ step: "account" });
        },
      };
      case "file": return aside === "type" ? {
        title: "Type in the ID and secret.",
        lede: "Both are on your app's page at Google.",
        body: <TypedApp onApp={drive.useApp} />,
        back: () => setAside(""),
      } : {
        title: "Give Nex the file.",
        lede: "It is in your Downloads. Its name starts with client_secret.",
        body: (
          <>
            <DropFile file={file} dragging={dragging} onFile={(f) => void read(f)} />
            {file?.problem && <FileFix file={file} onNewApp={makeAnother} onContinue={() => file.app && drive.useApp(file.app)} />}
            {!file && link("Type in the ID and secret instead", () => setAside("type"))}
            {!file && setup!.replacing && link("Make a new app", makeAnother)}
          </>
        ),
        side: <FileChecks file={file} />,
        back: setup!.replacing ? () => drive.choose({ step: "sign-in" }) : () => drive.choose({ step: setup!.account ? "app" : "account" }),
      };
      case "sign-in": return {
        title: setup!.replacing ? "Sign in again." : "Sign in with Google.",
        lede: setup!.replacing ? <>Choose <b>{setup!.replacing}</b>.</>
          : setup!.account === "personal" ? "Choose the account that made the app." : "Choose the account that will hold your backups.",
        body: (
          <>
            <GoogleButton busy={drive.busy} disabled={Boolean(wrongName)} onClick={() => void drive.signIn()} />
            {issue}
            {setup!.replacing
              ? drive.hasFile ? <p className="gw-note">Nex will use the new file.</p> : link("Use a new file", () => drive.choose({ step: "file" }))
              : <Options setup={setup!} onChange={drive.choose} />}
          </>
        ),
        side: <LinkDrawing state="idle" />,
        back: setup!.replacing ? undefined : () => drive.choose({ step: "file" }),
      };
      case "waiting": return aside === "paste" ? {
        title: "Paste the code.",
        lede: "In the Google window, select Copy. Then paste here.",
        body: <PasteCode state={drive.state} onAnswer={(a) => void drive.answer(a)} />,
        side: <LinkDrawing state="waiting" />,
        back: () => setAside(""),
      } : aside === "errors" ? {
        title: "What does Google say?",
        body: (
          <GoogleErrors list={googleErrors(setup!.account)} page={clientPage(new URL(drive.signInView!.sign_in_url!).searchParams.get("client_id") ?? "")}
            onOpenAgain={() => { setAside(""); drive.openGoogle(); }} onNewApp={makeAnother} />
        ),
        back: () => setAside(""),
      } : {
        title: "Approve Nex at Google.",
        lede: drive.blocked ? "Your browser blocked the Google window." : "The Google window closes by itself when you are done.",
        body: (
          <>
            <p className="gd-status" role="status">
              {!drive.blocked && <Loader size={20} color="var(--gw-accent)" aria-hidden />}
              {drive.blocked ? "Select the button to open it." : "Waiting for you to approve in Google"}
            </p>
            {big(drive.blocked ? "Open Google" : "Open again", drive.openGoogle)}
            {issue}
            {reconnecting}
            <div className="gd-links">
              {link("Google shows an error?", () => setAside("errors"))}
              {link("Paste a code instead", () => setAside("paste"))}
            </div>
          </>
        ),
        side: <LinkDrawing state="waiting" />,
        back: () => drive.restart("file"),
      };
      case "drive-off": return {
        title: "Turn on Google Drive.",
        lede: "Select Enable at Google. Nex notices and carries on.",
        body: (
          <>
            <a className="gw-next gd-big" href={drive.signInView?.enable_drive_url} {...outside}>Open Google</a>
            <p className="gd-status" role="status"><Loader size={20} color="var(--gw-accent)" aria-hidden />Waiting for Google Drive to turn on</p>
            {reconnecting}
          </>
        ),
        side: <EnablePicture />,
      };
      case "folder": {
        const folders = drive.signInView?.folders ?? [];
        if (aside === "other-account") return {
          title: "Try the other account.",
          lede: "Choose the Google account that holds your backups.",
          body: big("Start again", () => drive.restart(setup!.account === "work" ? "file" : "account")),
          side: <LinkDrawing state="problem" />,
          back: () => setAside(""),
        };
        return {
          title: folders.length ? "Which folder?" : "No backups found in this account yet.",
          lede: folders.length ? "Nex found these folders in your Google Drive." : <>Nex can make the folder <b>{setup!.folder}</b> for you.</>,
          body: (
            <>
              {folders.length > 0 && (
                <div className="gw-choices" role="group" aria-label="Folders">
                  {folders.map((f) => <AccountChoice key={f.folder_id} icon={<IconFolder size={24} />} title={f.folder_name} sub="Use this folder" onClick={() => void drive.answer({ folder_id: f.folder_id })} />)}
                  <AccountChoice icon={<IconFolderNew size={24} />} title="New folder" sub={setup!.folder} onClick={() => void drive.answer({ create_folder: true })} />
                </div>
              )}
              {!folders.length && big("Create folder", () => void drive.answer({ create_folder: true }))}
              {issue}
              {reconnecting}
              <div className="gd-links">{link(folders.length ? "My backups are not here" : "I expected backups", () => setAside("other-account"))}</div>
            </>
          ),
          side: <LinkDrawing state="working" />,
        };
      }
      case "checking":
      case "connecting": return {
        title: screen === "checking" ? "Checking your Drive." : "Almost there.",
        body: (
          <>
            <p className="gd-status" role="status">
              <Loader size={20} color="var(--gw-accent)" aria-hidden />{screen === "checking" ? "Looking for your backups" : "Testing the folder"}
            </p>
            {reconnecting}
          </>
        ),
        side: <LinkDrawing state="working" />,
      };
      case "connected": {
        const policy = () => { goesOn.current = true; onCreatePolicy(); };
        return {
          title: setup!.replacing ? (drive.full ? "Signed in again, but it is full." : "Signed in again.")
            : drive.full ? "Google Drive is connected, but full." : "Google Drive is connected.",
          lede: drive.full ? "Restores work. Backups do not, until you free up space or buy more."
            : [drive.signInView?.source?.account_email ?? setup!.replacing, drive.freeBytes !== undefined ? `${formatBytes(drive.freeBytes)} free` : ""].filter(Boolean).join(" · "),
          body: (
            <>
              {drive.limit && <p className="gw-issue" role="status">{drive.limit}</p>}
              {setup!.replacing || drive.full ? big("Done", drive.close) : big("Create a backup policy", policy)}
              {!setup!.replacing && <p className="gw-note">You can delete the file from your Downloads.</p>}
              {!setup!.replacing && (drive.full ? link("Create a backup policy", policy) : link("Not now", drive.close))}
            </>
          ),
          side: <LinkDrawing state="connected" />,
        };
      }
      case "not-connected": return {
        title: "Not connected yet.",
        lede: drive.rename ? "Nex did not accept this. Change the name, then try again." : sentence(drive.error || "Nex could not use the folder"),
        body: (
          <>
            {drive.rename && <div className="gd-options"><NameField setup={setup!} onChange={drive.choose} /></div>}
            {wrongName && issue}
            {drive.spent ? big(setup!.replacing ? "Sign in again" : "Choose the file again", () => drive.restart(setup!.replacing ? "sign-in" : "file"))
              : big("Try again", () => void drive.tryAgain(), drive.busy || Boolean(wrongName))}
            {drive.spent ? link("Try again", () => void drive.tryAgain()) : <p className="gw-note">You stay signed in at Google.</p>}
          </>
        ),
        side: <LinkDrawing state="problem" />,
      };
      case "failed": {
        const help = failureHelp(drive.signInView!, Boolean(setup!.replacing));
        return {
          title: help.title,
          lede: help.text,
          body: (
            <>
              {drive.signInView?.error_code === "app_refused" && <p className="gd-status">Made the app just now? Wait a few minutes first.</p>}
              {big(help.next === "sign-in" ? "Sign in again" : "Choose the file again", () => drive.restart(help.next))}
              {help.next === "file" && !setup!.replacing && <p className="gw-note">Nex does not keep your app file.</p>}
            </>
          ),
          side: <LinkDrawing state="problem" />,
        };
      }
    }
  }

  const shown = show();
  const step = stepOf[screen];
  return (
    <Modal opened={opened} onClose={drive.close} fullScreen={narrow} size="min(1240px, 88vw)" centered radius={28}
      withCloseButton={false} padding={0} title={setup.replacing ? "Sign in to Google again" : "Connect Google Drive"}
      overlayProps={{ backgroundOpacity: 0.35, blur: 14 }} closeOnClickOutside={false}
      transitionProps={{ transition: "pop", duration: 260 }}
      classNames={{ content: "gw-root", header: "gw-hidden", body: "gw-body" }}>
      <div className="gw-shell gd-shell" data-dragging={(dragging && beforeSignIn) || undefined}
        onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
        onDragLeave={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setDragging(false); }}
        onDrop={drop}>
        <header className="gw-top">
          {!setup.replacing && !drive.asking && (
            <ol className="gd-steps" aria-label="Steps">
              {stepNames.map((name, i) => (
                <li key={name} data-state={i < step ? "done" : i === step ? "current" : undefined} aria-current={i === step ? "step" : undefined}>
                  <span className="gd-step-n" aria-hidden>{i < step ? <IconCheck size={16} /> : i + 1}</span>
                  <span className="gd-step-name">{name}</span>
                  {i < step && <span className="gw-hidden">, done</span>}
                </li>
              ))}
            </ol>
          )}
          <button type="button" className="gw-icon" aria-label="Close" onClick={drive.close}><IconClose size={20} /></button>
        </header>
        <main className="gw-main gd-main" data-wide={!shown.side || undefined}>
          <section className="gw-q" key={drive.asking ? "asking" : `${screen}/${aside}`} aria-labelledby="gd-title">
            <h2 id="gd-title" className="gw-title gd-title" ref={heading} tabIndex={-1}>{shown.title}</h2>
            {shown.lede && <p className="gw-lede">{shown.lede}</p>}
            <div className="gw-answer gd-answer">{shown.body}</div>
          </section>
          {shown.side && <div className="gw-ticket-area gd-side">{shown.side}</div>}
          <footer className="gw-foot">
            {shown.back && <button type="button" className="gw-back" onClick={shown.back}><IconArrowLeft size={18} aria-hidden /> Back</button>}
            {screen !== "connected" && !drive.asking && <span className="gd-keep">Closing this keeps your place.</span>}
          </footer>
        </main>
      </div>
    </Modal>
  );
}

function AccountChoice({ icon, title, sub, onClick }: { icon: ReactNode; title: string; sub?: string; onClick: () => void }) {
  return (
    <button type="button" className="gw-pill gd-choice" onClick={onClick}>
      <span className="gw-pill-icon" aria-hidden>{icon}</span>
      <span className="gw-pill-text"><span className="gw-pill-title">{title}</span>{sub && <span className="gw-pill-sub">{sub}</span>}</span>
    </button>
  );
}

// useCopyAddress copies from the field itself in the same moment as the click: a new tab takes the focus
// away, and copying later would be refused.
function useCopyAddress(): { field: RefObject<HTMLInputElement | null>; copied: "" | "yes" | "no"; copy: () => void } {
  const field = useRef<HTMLInputElement>(null);
  const [copied, setCopied] = useState<"" | "yes" | "no">("");
  return {
    field, copied,
    copy: () => {
      const before = document.activeElement as HTMLElement | null;
      field.current?.select();
      const done = document.execCommand("copy");
      if (done) before?.focus();
      setCopied(done ? "yes" : "no");
    },
  };
}

function AddressField({ address }: { address: ReturnType<typeof useCopyAddress> }) {
  return (
    <div className="gd-address">
      <label htmlFor="gd-address">Paste this at Google when it asks</label>
      <div>
        <input id="gd-address" ref={address.field} readOnly value={googleReturnURL} onFocus={(e) => e.currentTarget.select()} />
        <button type="button" onClick={address.copy}>
          {address.copied === "yes" ? <IconCheck size={18} aria-hidden /> : <IconCopy size={18} aria-hidden />}{address.copied === "yes" ? "Copied" : "Copy"}
        </button>
      </div>
      <p role="status">{address.copied === "no" ? "Your browser did not copy it. Copy the address above yourself." : ""}</p>
    </div>
  );
}

function MakeApp({ went, page, onWent, onHaveFile }: { went: boolean; page: string; onWent: () => void; onHaveFile: () => void }) {
  const address = useCopyAddress();
  const go = () => {
    address.copy();
    onWent();
  };
  return (
    <>
      <AddressField address={address} />
      {went ? (
        <>
          <button type="button" className="gw-next gd-big" onClick={onHaveFile}>I have the file</button>
          <p className="gw-note" role="status">Follow the pictures at Google. Then come back here.</p>
          <a className="gw-link" href={page} {...outside} onClick={go}>Copy and open Google again</a>
        </>
      ) : (
        <>
          <a className="gw-next gd-big" href={page} {...outside} onClick={go}>Copy and open Google</a>
          <p className="gw-note">It is free, and you do it once.</p>
          <button type="button" className="gw-link" onClick={onHaveFile}>I already have the file</button>
        </>
      )}
    </>
  );
}

function DropFile({ file, dragging, onFile }: { file?: AppFile & { name: string }; dragging: boolean; onFile: (file: File | undefined) => void }) {
  const input = useRef<HTMLInputElement>(null);
  const good = file && !file.problem;
  return (
    <div className="gd-drop" data-state={dragging ? "over" : good ? "good" : file ? "bad" : undefined}>
      <span className="gd-drop-icon" aria-hidden>{good ? <IconCheck size={34} /> : file ? <IconWarning size={34} /> : <IconUpload size={34} />}</span>
      <p role="status">{good ? "That is the right file." : file ? file.name : "Drop the file here"}</p>
      <input ref={input} type="file" accept=".json,application/json" hidden onChange={(e) => { onFile(e.currentTarget.files?.[0]); e.currentTarget.value = ""; }} />
      {!good && <button type="button" className={file ? "gw-back" : "gw-next gd-big"} onClick={() => input.current?.click()}>{file ? "Choose another file" : "Choose file"}</button>}
    </div>
  );
}

const fileChecks = ["It is a Google app file", "Right type of app", "It has the secret", "Address is correct"];

function FileChecks({ file }: { file?: AppFile }) {
  const firstWrong = file?.passed.indexOf(false) ?? -1;
  return (
    <ul className="gd-checks" aria-label="Checks">
      {fileChecks.map((text, i) => {
        const state = !file ? undefined : file.passed[i] ? "yes" : i === firstWrong ? "no" : undefined;
        return (
          <li key={text} data-state={state}>
            <span className="gd-check" aria-hidden>{state === "yes" ? <IconCheck size={20} /> : state === "no" ? <IconClose size={20} /> : null}</span>
            {text}
            <span className="gw-hidden">{state === "yes" ? ": yes" : state === "no" ? ": no" : ": not checked yet"}</span>
          </li>
        );
      })}
    </ul>
  );
}

function FileFix({ file, onNewApp, onContinue }: { file: AppFile; onNewApp: () => void; onContinue: () => void }) {
  const address = useCopyAddress();
  return (
    <div className="gd-fix">
      <p className="gw-issue" role="alert">{fileProblems[file.problem!]}</p>
      {file.problem === "wrong-type" && <button type="button" className="gw-next gd-big" onClick={onNewApp}>Make a new app</button>}
      {file.problem === "no-secret" && <a className="gw-next gd-big" href={clientPage()} {...outside}>Open Google</a>}
      {file.problem === "no-address" && (
        <>
          <AddressField address={address} />
          <div className="gd-row">
            <a className="gw-next gd-big" href={clientPage(file.app?.client_id, file.app?.project)} {...outside} onClick={address.copy}>Copy address and open Google</a>
            <button type="button" className="gw-back" onClick={onContinue}>I added it, continue</button>
          </div>
        </>
      )}
    </div>
  );
}

function TypedApp({ onApp }: { onApp: (app: GoogleApp) => void }) {
  const [id, setID] = useState("");
  const [secret, setSecret] = useState("");
  const [tried, setTried] = useState(false);
  const app = typedApp(id, secret);
  return (
    <form className="gd-form" onSubmit={(e) => { e.preventDefault(); if (app) onApp(app); else setTried(true); }}>
      <TextInput size="lg" label="Client ID" placeholder="123-abc.apps.googleusercontent.com" autoComplete="off" spellCheck={false} value={id} onChange={(e) => setID(e.currentTarget.value)} />
      <PasswordInput size="lg" label="Client secret" autoComplete="off" value={secret} onChange={(e) => setSecret(e.currentTarget.value)} />
      {tried && !app && <p className="gw-issue" role="alert">{!typedApp(id, "x") ? "Check the client ID. It ends in .apps.googleusercontent.com." : "Enter the client secret, without spaces."}</p>}
      <button type="submit" className="gw-next gd-big">Continue</button>
    </form>
  );
}

type SetupFields = { setup: GoogleSetup; onChange: (change: Partial<GoogleSetup>) => void };

const NameField = ({ setup, onChange }: SetupFields) =>
  <TextInput label="Name in Nex" maxLength={100} value={setup.name} error={Boolean(nameProblem(setup.name))} onChange={(e) => onChange({ name: e.currentTarget.value })} />;

function Options({ setup, onChange }: SetupFields) {
  return (
    <details className="gd-options">
      <summary>Options</summary>
      <NameField setup={setup} onChange={onChange} />
      <TextInput label="Folder in Google Drive" maxLength={255} value={setup.folder} onChange={(e) => onChange({ folder: e.currentTarget.value })} />
    </details>
  );
}

function PasteCode({ state, onAnswer }: { state: string; onAnswer: (answer: SignInAnswer) => void }) {
  const [text, setText] = useState("");
  const [problem, setProblem] = useState("");
  function take(value: string) {
    setText(value);
    const pasted = readPasted(value, state);
    setProblem(value.trim() ? pasted.problem ?? "" : "");
    if (pasted.answer) onAnswer(pasted.answer);
  }
  return (
    <div className="gd-form">
      <TextInput size="lg" label="Code from the Google window" autoComplete="off" spellCheck={false} value={text} onChange={(e) => take(e.currentTarget.value)} />
      {problem && <p className="gw-issue" role="alert">{problem}</p>}
    </div>
  );
}

function GoogleErrors({ list, page, onOpenAgain, onNewApp }: { list: GoogleError[]; page: string; onOpenAgain: () => void; onNewApp: () => void }) {
  const [at, setAt] = useState(-1);
  const address = useCopyAddress();
  return (
    <ul className="gd-errors">
      {list.map((e, i) => (
        <li key={e.says} data-open={at === i || undefined}>
          <button type="button" aria-expanded={at === i} onClick={() => setAt(at === i ? -1 : i)}><span>{e.says}</span><IconChevronRight size={18} aria-hidden /></button>
          {at === i && (
            <div>
              <p>{e.fix}</p>
              {e.next === "app-page" && <AddressField address={address} />}
              <div className="gd-row">
                {e.next === "new-app" && <button type="button" className="gw-next" onClick={onNewApp}>Make a new app</button>}
                {e.next === "app-page" && <a className="gw-next" href={page} {...outside} onClick={address.copy}>Copy address and open Google</a>}
                {e.next === "audience-page" && <a className="gw-next" href={audiencePage} {...outside}>Open Google</a>}
                {e.next !== "new-app" && <button type="button" className={e.next === "open-again" ? "gw-next" : "gw-back"} onClick={onOpenAgain}>Open again</button>}
                {e.newApp && <button type="button" className="gw-back" onClick={onNewApp}>Make a new app</button>}
              </div>
            </div>
          )}
        </li>
      ))}
    </ul>
  );
}

// Google's own icon. Its rules allow another size and nothing else, and the name always stands beside it.
export function GoogleDriveIcon({ size }: { size: number }) {
  return <img className="gd-icon" src="/google/google-drive.png" width={size} height={size} alt="" />;
}

/** A repository in a Select's list: Google Drive carries its icon at the end of the line. */
export const repositoryOption = (repos: BackupRepository[]): SelectProps["renderOption"] => ({ option, checked }) => (
  <Group gap="xs" wrap="nowrap" w="100%">
    {checked && <IconCheck size={12} aria-hidden="true" />}
    <span style={{ flex: 1 }}>{option.label}</span>
    {repos.find((r) => r.id === option.value)?.kind === "gdrive" && <GoogleDriveIcon size={18} />}
  </Group>
);

// Google's own button, drawn to its branding rules: https://developers.google.com/identity/branding-guidelines
function GoogleButton({ busy, disabled, onClick }: { busy: boolean; disabled: boolean; onClick: () => void }) {
  return (
    <button type="button" className="gd-google" disabled={busy || disabled} aria-busy={busy} onClick={onClick}>
      <img src="/google/google-g.png" width={28} height={28} alt="" />
      Sign in with Google
    </button>
  );
}

// Nex illustrations

function Pictures({ list, at, onAt }: { list: Picture[]; at: number; onAt: (at: number) => void }) {
  const picture = list[at];
  return (
    <figure className="gd-pictures">
      <PageDrawing id={picture.id} />
      <figcaption aria-live="polite">
        <strong><span className="gw-hidden">Picture {at + 1}: </span>{picture.line}</strong>
        {picture.note && <span>{picture.note}</span>}
        {picture.page && <a className="gw-link" href={picture.page} {...outside}>Open this page</a>}
      </figcaption>
      {/* aria-disabled, not disabled: the last press would otherwise lose the keyboard's place. */}
      <div className="gd-pager">
        <button type="button" className="gw-icon" aria-label="Previous picture" aria-disabled={at === 0} onClick={() => onAt(Math.max(at - 1, 0))}><IconChevronLeft size={22} /></button>
        <span>{at + 1} of {list.length}</span>
        <button type="button" className="gw-icon" aria-label="Next picture" aria-disabled={at === list.length - 1} onClick={() => onAt(Math.min(at + 1, list.length - 1))}><IconChevronRight size={22} /></button>
      </div>
    </figure>
  );
}

const line = (width: string) => <i className="gd-line" style={{ width }} />;
const Ring = ({ children, wide }: { children: ReactNode; wide?: boolean }) => <span className="gd-ring" data-wide={wide || undefined}>{children}</span>;

// A plain drawing of the page at Google, with the thing to press ringed.
function PageDrawing({ id }: { id: string }) {
  const drawings: Record<string, ReactNode> = {
    type: <><b>Personal mode</b>{line("70%")}<span className="gd-label">Application type</span><Ring wide><span className="gd-radio" data-on />Web application</Ring><span className="gd-faint"><span className="gd-radio" />Desktop app</span></>,
    address: <><b>Authorized redirect URIs</b><span className="gd-warning"><IconWarning size={16} />{line("78%")}</span><Ring wide><span className="gd-field">{googleReturnURL}</span></Ring>{line("40%")}</>,
    create: <><b>Personal mode</b>{line("86%")}{line("64%")}<span className="gd-faint gd-dark"><span className="gd-box"><IconCheck size={13} /></span>I agree</span><Ring><span className="gd-button">Create</span></Ring></>,
    download: <><b>Client created</b>{line("58%")}{line("74%")}<Ring><span className="gd-button">Download JSON</span></Ring></>,
    project: <><b>New Project</b><span className="gd-label">Project name</span><span className="gd-field">nex-backups</span><Ring><span className="gd-button">Create</span></Ring></>,
    internal: <><b>Audience</b>{line("62%")}<Ring wide><span className="gd-radio" data-on />Internal</Ring><span className="gd-faint"><span className="gd-radio" />External</span></>,
    select: <><span className="gd-faint">Select a project</span>{line("52%")}<Ring wide><span className="gd-field">nex-backups</span></Ring>{line("44%")}</>,
    scopes: <><b>Data Access</b>{line("70%")}<Ring><span className="gd-button">Add or remove scopes</span></Ring>{line("48%")}</>,
    save: <><b>Data Access</b><span className="gd-faint">.../auth/drive</span>{line("58%")}<Ring><span className="gd-button">Save</span></Ring></>,
    access: <><b>Update selected scopes</b><span className="gd-faint">{line("70%")}</span><Ring wide><span className="gd-box"><IconCheck size={13} /></span>.../auth/drive</Ring><span className="gd-button">Update</span></>,
    client: <><b>Create client</b><span className="gd-field">Web application</span><Ring wide><span className="gd-field">{googleReturnURL}</span></Ring><span className="gd-button">Create</span></>,
    enable: <><b>Google Drive API</b>{line("80%")}{line("56%")}<Ring><span className="gd-button">Enable</span></Ring></>,
  };
  return (
    <div className="gd-page" aria-hidden>
      <div className="gd-page-top"><i /><i /><i /><span>console.cloud.google.com</span><em data-ring={id === "type" || undefined} /></div>
      <div className="gd-page-body" key={id}>{drawings[id]}</div>
    </div>
  );
}

const EnablePicture = () => <figure className="gd-pictures"><PageDrawing id="enable" /></figure>;

// Nex on one side, the Drive folder on the other, and how far they have come.
function LinkDrawing({ state }: { state: "idle" | "waiting" | "working" | "connected" | "problem" }) {
  return (
    <div className="gd-link" data-state={state} aria-hidden>
      <span className="gd-link-nex"><NexBrandMark size={92} /></span>
      <span className="gd-link-line"><i /><i /><i />{(state === "connected" || state === "problem") && <b>{state === "connected" ? <IconCheck size={30} /> : <IconClose size={28} />}</b>}</span>
      <GoogleDriveIcon size={88} />
    </div>
  );
}
