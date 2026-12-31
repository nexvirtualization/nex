// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useId, useMemo, useRef, useState, type FormEvent } from "react";
import { createRoot } from "react-dom/client";
import { Console } from "./console";
import { ApiError, createApi, useKeepAlive, usePolling, useUpdateRunning, type Host, type Operation, type Session, type VM } from "./local-api";
import { DeployView } from "./local-deploy";
import { feedback, initPreferences, setThemePreference, themeChoices, useThemePreference, type ThemeChoice } from "./local-feedback";
import { isAwaitingRestart, LocalUpdates, type LocalUpdateStatus } from "./local-updates";
import { Overview } from "./local-overview";
import { Avatar, Banner, Button, Clock, ConnectionGlyph, formatAge, HintBar, HostLabel, LockClock, PageHead, ProgressTrack, Segmented, Sheet, SoundButton, SoundSwitch, StatusBadge, TopBar, ToastHost, toast, tileColour, useHintKeys, usePending, useNow, type Hint } from "./local-ui";
import "./local.css";

// The Nex Core host page shell: sign-in, the top bar and navigation, the one stale banner, and routing
// between the Overview, Deploy, Console and Updates screens. Screens receive what they need as props; the
// session, the polled host data and the connection state live here.
type ViewName = "overview" | "deploy" | "console" | "updates";

// The Updates screen sets this marker before a reboot or roll back; after the reload and a new sign-in the
// shell opens Updates again, where the screen reads and clears it.
function awaitingUpdate() {
  try { return sessionStorage.getItem("nex.awaitUpdate") !== null; } catch { return false; }
}
const themeLabels: Record<ThemeChoice, string> = { system: "System", light: "Light", dark: "Dark" };
const themeIcons = { system: "monitor", light: "sun", dark: "moon" } as const;


function Brand() { return <span className="brand" role="img" aria-label="Nex Core" />; }
function Links() { return <footer className="footer"><span>Nex Core · Independent host access</span><nav aria-label="Resources"><a href="/api/docs/">API reference</a><a href="https://github.com/nexvirtualization/nex" target="_blank" rel="noopener noreferrer">Source code</a></nav></footer>; }

// Plain words for a failed sign-in; the server's own message goes in a details line.
type SignInProblem = { text: string; detail: string; network: boolean };
function signInProblem(e: unknown): SignInProblem {
  if (!(e instanceof ApiError)) return { text: "Sign-in did not complete.", detail: String((e as Error)?.message ?? e), network: false };
  if (e.network) return { text: "Nex Core could not be reached. Check the host's network connection, then try again.", detail: e.message, network: true };
  if (e.status === 401) return { text: "That password was not accepted. Use the root password set during installation.", detail: e.message, network: false };
  if (e.status === 429) return { text: e.retryAfter ? `Too many sign-in attempts. Try again in ${e.retryAfter} ${e.retryAfter === 1 ? "second" : "seconds"}.` : "Too many sign-in attempts right now. Wait a moment, then try again.", detail: e.message, network: false };
  return { text: "Sign-in did not complete.", detail: e.message, network: false };
}

function SignInForm({ onSignIn, reconnect, unreachable, autoFocus }: { onSignIn: (password: string) => Promise<Session>; reconnect: () => Promise<void>; unreachable: string; autoFocus?: boolean }) {
  const [password, setPassword] = useState("");
  const [problem, setProblem] = useState<SignInProblem | null>(null);
  const [shaking, setShaking] = useState(false);
  const [signingIn, runSignIn] = usePending();
  const [retrying, runRetry] = usePending();
  const describedBy = useId();
  async function submit(e: FormEvent) {
    e.preventDefault();
    setProblem(null);
    try { await runSignIn(() => onSignIn(password)); }
    catch (error) {
      setProblem(signInProblem(error)); setShaking(true); window.setTimeout(() => setShaking(false), 400);
      feedback("error");
    } finally { setPassword(""); }
  }
  const unreached = unreachable || (problem?.network ? problem.text : "");
  return <>
    {unreached && <Banner tone="error" title="Nex Core could not be reached" actions={<Button pending={retrying} onClick={() => void runRetry(async () => {
      setProblem(current => current?.network ? null : current);
      await reconnect();
    })}>Retry connection</Button>}>{unreachable || "Check the host's network connection, then try again."}</Banner>}
    <form onSubmit={e => void submit(e)}>
      <label className="field">Username<input value="root" readOnly autoComplete="username" /></label>
      <div className={`field${problem && !problem.network ? " invalid" : ""}${shaking ? " is-shaking" : ""}`}>
        <label htmlFor={`${describedBy}-pw`}>Password</label>
        <input id={`${describedBy}-pw`} type="password" required value={password} onChange={e => setPassword(e.target.value)} autoComplete="current-password" autoFocus={autoFocus} aria-invalid={problem && !problem.network ? true : undefined} aria-describedby={describedBy} />
        <span id={describedBy}>{problem && !problem.network
          ? <><span className="field-error" role="alert">{problem.text}</span><span className="hint"> Details: {problem.detail}</span></>
          : <span className="hint">Use the root password set during installation.</span>}</span>
      </div>
      <Button type="submit" variant="primary" pending={signingIn} sound={false}>Sign in</Button>
    </form>
  </>;
}

// A opens what the page has the cursor on: the focused control, else the last control focused in <main> (a click
// on the hint bar moves focus out of it), else the shelf tile the hero is showing. False when there is nothing to open.
const openable = "button, a[href], summary, [role='button'], [role='radio'], [role='switch']";
function activateFocused(last: HTMLElement | null): boolean {
  const active = document.activeElement as HTMLElement | null;
  const from = active?.closest("main") ? active : last?.isConnected ? last : null;
  const target = from?.closest<HTMLElement>(openable) ?? document.querySelector<HTMLElement>("main .shelf-tile.selected");
  target?.click();
  return !!target;
}

function App() {
  const csrf = useRef("");
  const [session, setSession] = useState<Session | null>(null);
  const [expired, setExpired] = useState(false);
  const [connecting, setConnecting] = useState(true);
  const [unreachable, setUnreachable] = useState("");
  const [host, setHost] = useState<Host | null>(null);
  const [vms, setVMs] = useState<VM[]>([]);
  const [operations, setOperations] = useState<Operation[]>([]);
  const [observedAt, setObservedAt] = useState<number | null>(null);
  const [staleReason, setStaleReason] = useState("");
  const [view, setView] = useState<ViewName>(() => awaitingUpdate() ? "updates" : "overview");
  const [consoleVM, setConsoleVM] = useState<VM | null>(null);
  const [problem, setProblem] = useState("");
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [detail, setDetail] = useState<string | null>(null);
  const [deployPending, setDeployPending] = useState(false);
  const [discardDeployOpen, setDiscardDeployOpen] = useState(false);
  const lastFocus = useRef<HTMLElement | null>(null);
  const [signingOut, runSignOut] = usePending();
  const [reconnecting, runReconnect] = usePending();
  const now = useNow();
  // While the Updates screen is restarting the host, the 401 is expected: its probe reloads the page.
  const api = useMemo(() => createApi(() => csrf.current, () => { if (isAwaitingRestart()) return; csrf.current = ""; setExpired(true); }), []);
  const stale = staleReason !== "";

  const adopt = (s: Session) => { csrf.current = s.csrf_token; setSession(s); setExpired(false); };
  async function probe() {
    setUnreachable("");
    try { adopt(await api<Session>("session")); }
    catch (e) { if (!(e instanceof ApiError) || e.status !== 401) setUnreachable((e as Error).message); }
    finally { setConnecting(false); }
  }
  useEffect(() => { void probe(); }, []);

  async function signIn(password: string) {
    const s = await api<Session>("session", "POST", { username: "root", password });
    feedback("success"); adopt(s);
    return s;
  }
  async function refresh() {
    try {
      const [h, vs, ops] = await Promise.all([api<Host>("host"), api<VM[]>("vms"), api<Operation[]>("deployments")]);
      setHost(h); setVMs(vs || []); setOperations(ops || []); setObservedAt(Date.now()); setStaleReason("");
    } catch (e) {
      // A 401 is the session ending, which has its own sign-in; it is not a stale host.
      if (!(e instanceof ApiError && e.status === 401)) setStaleReason(e instanceof ApiError && e.network ? "Nex Core did not answer." : (e as Error).message);
      throw e;
    }
  }
  usePolling(refresh, 5000, !!session && !expired);
  // A newer release is only what this host reported; the round button's dot never guesses.
  const [updateAvailable, setUpdateAvailable] = useState(false);
  usePolling(async () => {
    const st = await api<LocalUpdateStatus>("updates");
    const booted = st.slots?.find(s => s.role === "booted");
    setUpdateAvailable(!!st.available && (!booted || st.available.sequence > booted.sequence));
  }, 30000, !!session && !expired);
  const updating = useUpdateRunning();
  const watching = updating || operations.some(op => op.status === "running");
  const keepAlive = useKeepAlive(api, session, !!session && !expired, watching);
  const [staying, runStay] = usePending();
  async function stay() {
    try {
      if (await runStay(keepAlive.stay)) toast({ title: "Session renewed", subtitle: "You can keep working.", icon: "success" });
      else setProblem("This host did not renew the session. It still ends after 30 minutes without activity.");
    } catch (e) { if (!(e instanceof ApiError && e.status === 401)) setProblem((e as Error).message); }
  }

  // Observations turning stale or recovering are announced once each, never on the first load.
  const wasStale = useRef(false);
  useEffect(() => {
    if (stale && !wasStale.current && observedAt !== null) { feedback("notify"); }
    if (!stale && wasStale.current) { feedback("success"); toast({ title: "Connection restored", subtitle: "Showing fresh observations.", icon: "success" }); }
    wasStale.current = stale;
  }, [stale, observedAt]);

  // A deployment the host reported running that the host now reports finished is announced once. An
  // operation first seen already finished (a page load) is never announced.
  const seenStatus = useRef<Record<string, string>>({});
  useEffect(() => {
    for (const op of operations) {
      const before = seenStatus.current[op.id];
      if (before === "running" && op.status !== "running") {
        if (op.status === "ready") toast({ title: "Deployment finished", subtitle: "Nex Controller is running.", icon: "success" });
        else toast({ title: "Deployment needs attention", subtitle: "Open Overview for details.", icon: "warning" });
      }
      seenStatus.current[op.id] = op.status;
    }
  }, [operations]);

  const theme = useThemePreference();
  const toggleTheme = () => setThemePreference((theme === "system" ? matchMedia("(prefers-color-scheme: dark)").matches : theme === "dark") ? "light" : "dark");

  async function signOut() {
    try { await runSignOut(() => api("session", "DELETE")); }
    catch (e) { if (!(e instanceof ApiError && e.status === 401)) { setProblem((e as Error).message); return; } }
    feedback("back");
    csrf.current = ""; setSession(null); setExpired(false); setHost(null); setVMs([]); setOperations([]); setObservedAt(null); setStaleReason("");
    setView("overview"); setConsoleVM(null); setDetail(null); setProblem(""); setDiscardDeployOpen(false);
  }

  // Hint-bar keys (A open, B back, X theme, + options). The hook owns the guards (typing, console focus,
  // open sheets) and plays the feedback; the shell owns what B leaves, including the overview's open detail page.
  const openOverview = () => { setView("overview"); setConsoleVM(null); setDetail(null); setDiscardDeployOpen(false); };
  const homeUnavailable = isAwaitingRestart() ? "Wait for the host to finish restarting." : deployPending ? "Waiting for the host to accept the deployment." : undefined;
  function goHome() {
    if (expired || isAwaitingRestart() || deployPending) return;
    if (view === "deploy") setDiscardDeployOpen(true);
    else openOverview();
  }
  // The deploy draft is not left by a stray key; Updates cannot be left while the host restarts.
  const backAllowed = view === "console" || (view === "updates" && !isAwaitingRestart());
  const live = !!session && !expired;
  const back = view === "overview" ? (detail !== null ? () => setDetail(null) : undefined) : backAllowed ? openOverview : undefined;
  useHintKeys({
    A: live ? () => activateFocused(lastFocus.current) : undefined,
    B: live ? back : undefined,
    X: live ? toggleTheme : undefined,
    "+": live ? () => setSettingsOpen(o => !o) : undefined,
  });

  if (connecting) return <main className="signin-wrap"><div className="signin-tools"><SoundButton /></div><div className="lock"><LockClock /><Brand /><div className="signin"><h1>Connecting to Nex Core…</h1><ProgressTrack label="Connecting" /></div></div></main>;
  if (!session) return <main className="signin-wrap"><div className="signin-tools"><SoundButton /></div><div className="lock">
    <LockClock />
    <Brand />
    <div className="signin">
      <div className="page-head"><h1>Local host access</h1><p>Deploy Nex Controller and recover local virtual machines, even when central management is unavailable.</p></div>
      <SignInForm autoFocus onSignIn={signIn} reconnect={probe} unreachable={unreachable} />
    </div>
    <Links />
  </div></main>;


  const age = observedAt ? formatAge(observedAt, now) : "";
  let screen;
  if (!host) screen = <><PageHead title="Loading host observations…" /><ProgressTrack label="Loading host" /></>;
  else if (view === "deploy") screen = <DeployView api={api} host={host} stale={stale} onPendingChange={setDeployPending} onCancel={openOverview} onSubmitted={op => { setOperations(ops => [op, ...ops.filter(o => o.id !== op.id)]); openOverview(); void refresh().catch(() => {}); }} />;
  else if (view === "console" && consoleVM) screen = <>
    <PageHead title={consoleVM.name}>Graphical console served directly by this host, independent of Nex Controller.</PageHead>
    <div className="console-frame"><Console key={consoleVM.id} name={consoleVM.name} open={async () => `wss://${location.host}/api/local/v1/vms/${encodeURIComponent(consoleVM.id)}/console`} /></div>
    <div className="actions"><Button icon="chevron-left" sound="back" onClick={openOverview}>Back to overview</Button></div>
  </>;
  else if (view === "updates") screen = <LocalUpdates api={api} busy={stale} />;
  else screen = <Overview api={api} host={host} vms={vms} operations={operations} stale={stale} refresh={refresh} open={detail} setOpen={setDetail} onDeploy={() => setView("deploy")} onOpenConsole={vm => { setConsoleVM(vm); setView("console"); }}
    onOpenUpdates={() => setView("updates")} onOpenSettings={() => setSettingsOpen(true)} onSignOut={() => void signOut()} signingOut={signingOut} updateAvailable={updateAvailable} />;

  const hostname = host?.hostname || "Local host";
  const hints: Hint[] = [
    { key: "A", label: "Open", onPress: () => activateFocused(lastFocus.current) },
    ...(view === "overview" || backAllowed ? [{ key: "B" as const, label: "Back", onPress: back }] : []),
    { key: "X", label: "Theme", onPress: toggleTheme },
    { key: "+", label: "Options", onPress: () => setSettingsOpen(o => !o) },
  ];

  return <>
    <TopBar
      left={<>
        <button type="button" className="brand-home" aria-label="Nex Core home" title={homeUnavailable ?? "Home"} disabled={!!homeUnavailable} onClick={goHome}><Brand /></button>
        <Avatar label="Signed in as root" initial="R" colour={tileColour("root")} />
      </>}
      right={<>
        <HostLabel>{hostname}</HostLabel>
        {host?.controller && <StatusBadge tone="info" icon="controller">Managed by Nex Controller</StatusBadge>}
        <Clock />
        <ConnectionGlyph ok={!stale && observedAt !== null} label={stale ? "Waiting for this host" : observedAt === null ? "Connecting to host" : "Host connected"} />
        <SoundButton />
      </>} />
    <main className="workspace" onFocus={e => { lastFocus.current = e.target as HTMLElement; }}>
      <div className="bands">
        {problem && <Banner tone="error" actions={<Button variant="quiet" size="sm" onClick={() => setProblem("")}>Dismiss</Button>}>{problem}</Banner>}
        {keepAlive.warn && !expired && <Banner tone="warning" title="Your session is about to end" actions={<Button pending={staying} onClick={() => void stay()}>Stay signed in</Button>}>
          Nex Core ends a session after 30 minutes without activity. Stay signed in to keep working here.
        </Banner>}
        {stale && !isAwaitingRestart() && <Banner tone="warning" title="Waiting for this host to answer" actions={<Button pending={reconnecting} onClick={() => void runReconnect(() => refresh().catch(() => {}))}>Retry connection</Button>}>
          {observedAt ? `Showing what this host last reported ${age}.` : "Nothing has been reported yet."} {staleReason} Trying again every 5 seconds. A lost connection never means a VM has stopped.
        </Banner>}
      </div>
      <div className={view === "console" ? "view still" : "view"} key={view}>{screen}</div>
      <Links />
    </main>
    <HintBar context={`${hostname} · ${vms.length} ${vms.length === 1 ? "VM" : "VMs"}`} hints={hints} />
    <ToastHost />
    {discardDeployOpen && !expired && <Sheet title="Leave deployment?" onClose={() => setDiscardDeployOpen(false)}>
      <p>Returning home discards the deployment settings entered here. If a deployment request already reached the host, leaving does not cancel it; check Overview for its progress.</p>
      <div className="actions">
        <Button onClick={() => setDiscardDeployOpen(false)} sound="back">Keep editing</Button>
        <Button variant="danger" onClick={openOverview}>Discard settings and go home</Button>
      </div>
    </Sheet>}
    {settingsOpen && !expired && <Sheet title="Settings" onClose={() => setSettingsOpen(false)}>
      <SoundSwitch />
      <div className="stack-sm">
        <h2>Theme</h2>
        <Segmented label="Theme" value={theme} onChange={setThemePreference} items={themeChoices.map(id => ({ id, label: themeLabels[id], icon: themeIcons[id] }))} />
      </div>
      <Button variant="danger" icon="sign-out" pending={signingOut} sound={false} onClick={() => { setSettingsOpen(false); void signOut(); }}>Sign out</Button>
    </Sheet>}
    {expired && <Sheet title="Sign in again" label="Session ended">
      <p>Your session ended. Sign in again to carry on where you were; nothing on this page was cleared.</p>
      <SignInForm autoFocus onSignIn={signIn} reconnect={probe} unreachable={unreachable} />
    </Sheet>}
  </>;
}

initPreferences();
createRoot(document.getElementById("root")!).render(<App />);
