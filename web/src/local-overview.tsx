// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useRef, useState, type FormEvent } from "react";
import type { API } from "./types";
import type { ApiError, Host, Operation, VM } from "./local-api";
import { feedback } from "./local-feedback";
import { Icon, type IconName } from "./local-icons";
import { announce, Banner, Button, CopyButton, EmptyState, formatAge, humanize, ProgressTrack, RoundRow, Shelf, Sheet, STALE_REASON, tileColour, useNow, usePending, useRovingFocus, type StatusTone } from "./local-ui";

// The Overview screen: a hero that follows the host lifecycle, the virtual machines with their local power
// controls, and the saved deployment operations. Everything shown is what this host last reported.
export type OverviewProps = {
  api: API;
  host: Host;
  vms: VM[];
  operations: Operation[];
  stale: boolean;
  // The key of the open detail page, null while the shelf shows. The shell owns it so its B key can close the page.
  open: string | null;
  setOpen: (key: string | null) => void;
  // Re-reads host, VMs and deployments; rejects when the host does not answer.
  refresh: () => Promise<void>;
  onDeploy: () => void;
  onOpenConsole: (vm: VM) => void;
  // The status bar carries no navigation, so the round buttons offer these shell destinations.
  onOpenUpdates: () => void;
  onOpenSettings: () => void;
  onSignOut: () => void;
  signingOut: boolean;
  updateAvailable?: boolean;
};

// Overview rules

export type PowerKind = "start" | "shutdown" | "force-stop";
export const powerLabel: Record<PowerKind, string> = { start: "Start", shutdown: "Shut down", "force-stop": "Force stop" };
const powerSound = { start: "power-start", shutdown: "power-stop", "force-stop": "power-force" } as const;
const powerIcon = { start: "play", shutdown: "power", "force-stop": "stop" } as const;

// The stops of a deployment, in the order Core reports them. Two Core stages share "Waiting for the network".
export const deployStops = ["Waiting to start", "Copying the Controller disk", "Preparing first boot", "Creating the virtual machine", "Starting", "Waiting for the network", "Installing Controller", "Finishing up", "Ready"];
const stageStop: Record<string, number> = { queued: 0, copying_disk: 1, creating_seed: 2, defining_vm: 3, starting_vm: 4, vm_running: 5, waiting_for_network: 5, initializing: 6, cleanup: 7, ready: 8 };
const recoveryStages = ["recovery_preparation", "awaiting_manual_restore"];
export const isRecoveryStage = (stage: string) => recoveryStages.includes(stage);
// Index into deployStops, or -1 for a stage this page does not know (it then shows the raw value).
export const stageIndex = (stage: string) => stageStop[stage] ?? -1;
export function stageLabel(stage: string): string {
  if (isRecoveryStage(stage)) return "Recovery in progress";
  const i = stageIndex(stage);
  return i >= 0 ? deployStops[i] : stage;
}

const failedStatus = (status: string) => status === "needs_attention" || status === "failed";

export type Lifecycle = { kind: "deployment"; op: Operation } | { kind: "enrolled" } | { kind: "blocked" } | { kind: "ready" };
// The first matching row wins: a deployment (in progress, then stopped, then finished), an enrolled host, blocked
// preflight, a ready host. Preflight is only consulted with no deployment: a host running its own Controller
// appliance usually reports too little memory or disk for a second one.
export function lifecycle(host: Pick<Host, "controller" | "preflight">, operations: Operation[]): Lifecycle {
  const own = operations.filter(o => o.kind === "deploy" || isRecoveryStage(o.stage));
  const rank = (o: Operation) => isRecoveryStage(o.stage) ? 0 : failedStatus(o.status) ? 1 : o.status === "ready" ? 3 : 0;
  const op = [...own].sort((a, b) => rank(a) - rank(b))[0];
  if (op) return { kind: "deployment", op };
  if (host.controller !== "") return { kind: "enrolled" };
  return host.preflight.ready ? { kind: "ready" } : { kind: "blocked" };
}

export type VMActions = { power: PowerKind[]; console: boolean; note: string };
// Only what Core accepts for the state: power actions on a running or shut-off VM it lets this page
// control, and Force stop alone on a paused or crashed one.
export function vmActions(vm: Pick<VM, "state" | "power_allowed" | "blocked_reason">): VMActions {
  const running = vm.state === "running";
  const off = vm.state === "shut off";
  const stuck = vm.state === "paused" || vm.state === "crashed";
  if (!running && !off && !stuck) return { power: [], console: false, note: vm.blocked_reason || `Power actions are available only while a VM is running or shut off. This one is ${humanize(vm.state)}.` };
  if (!vm.power_allowed) return { power: [], console: running, note: vm.blocked_reason || "Local power control is unavailable for this VM." };
  if (stuck) return { power: ["force-stop"], console: false, note: `This VM is ${vm.state}. Force stop it, then start it again.` };
  return running ? { power: ["shutdown", "force-stop"], console: true, note: "" } : { power: ["start"], console: false, note: "Open console is available while the VM is running." };
}

export const vmKind = (vm: Pick<VM, "managed">) => vm.managed ? "Controller appliance" : "Other VM on this host";
export const expectedState = (kind: PowerKind) => kind === "start" ? "running" : "shut off";

// What Core accepted. Success is declared only for an observed outcome: Core's own command_completed, or
// (waiting) the next observation showing the expected state. shutdown_requested waits for "shut off".
export type PowerOutcome = { state: "done" | "waiting" | "failed"; message: string };
export function powerOutcome(kind: PowerKind, op: Pick<Operation, "status" | "stage" | "error">, name: string): PowerOutcome {
  if (op.status === "needs_attention" || op.status === "failed" || op.error) return { state: "failed", message: `The host could not confirm the ${powerLabel[kind].toLowerCase()} of ${name}. Refresh to see its current state before trying again.` };
  if (op.stage === "command_completed") return { state: "done", message: observedMessage(kind, name) };
  if (op.stage === "shutdown_requested") return { state: "waiting", message: `Shut down requested for ${name}. Waiting for it to report shut off.` };
  return { state: "waiting", message: `${powerLabel[kind]} requested for ${name}. Waiting for this host to report the new state.` };
}
export const observedMessage = (kind: PowerKind, name: string) => `${name} is ${expectedState(kind)}.`;

export function consequence(kind: PowerKind, managed: boolean): string[] {
  const lines = kind === "force-stop" ? ["Cuts power now. Unsaved guest data may be lost.", "Disks and settings are kept.", "Try Shut down first."]
    : kind === "shutdown" ? ["Asks the guest to shut down in an orderly way.", "Disks and settings are kept.", "If it does not stop, use Force stop."]
      : ["Starts this virtual machine on this host."];
  return managed && kind !== "start" ? [...lines, "Central management stops until it is running again."] : lines;
}

// Why a reported blocker matters. Core's words are shown as they are; this adds one plain sentence.
export function blockerWhy(blocker: string): string {
  const b = blocker.toLowerCase();
  if (/\bram\b|memory/.test(b)) return "The appliance and this host each need their own memory.";
  if (/storage|disk|filesystem|ext4/.test(b)) return "The appliance disk is created in full on local storage.";
  if (/\bcpus?\b/.test(b)) return "The appliance needs virtual CPUs of its own.";
  if (/virsh|qemu|genisoimage|libvirt|kvm/.test(b)) return "Deployment uses the virtualization tools on this host.";
  if (/image|manifest|bundle|digest/.test(b)) return "Deployment needs a trusted Controller image on this host.";
  if (/bridge|network/.test(b)) return "The appliance joins your network through a LAN bridge.";
  return "Deployment cannot start until this is resolved.";
}

export const fingerprint = (hex: string) => hex.match(/.{1,2}/g)?.join(":").toUpperCase() ?? hex;

const stateTone = (state: string): StatusTone => state === "running" ? "ok" : state === "shut off" ? "neutral" : "warn";

// The home screen shelf depends only on the host, deployments and VMs.

export type ShelfItem =
  | { key: string; kind: "vm"; vm: VM }
  | { key: string; kind: "deploy"; op: Operation }
  | { key: string; kind: "add"; blocked: boolean };

// The deployment gets a tile while it is not finished (or while Core lists no VM for it yet); the "+" tile offers
// Deploy Controller only when nothing is deployed and this host is not managed by a Controller.
export function shelfItems(host: Pick<Host, "controller" | "preflight">, vms: VM[], operations: Operation[]): ShelfItem[] {
  const life = lifecycle(host, operations);
  const items: ShelfItem[] = [];
  if (life.kind === "deployment" && !(life.op.status === "ready" && vms.length > 0 && vms.some(v => v.id === life.op.vm_id || v.managed))) items.push({ key: `op:${life.op.id}`, kind: "deploy", op: life.op });
  for (const vm of [...vms].sort((a, b) => Number(b.managed) - Number(a.managed))) items.push({ key: `vm:${vm.id}`, kind: "vm", vm });
  if (life.kind === "ready" || life.kind === "blocked") items.push({ key: "add", kind: "add", blocked: life.kind === "blocked" });
  return items;
}

// The finished deployment whose hand-off belongs on this VM's detail page.
export function handoffFor(vm: Pick<VM, "id" | "managed">, operations: Operation[]): Operation | undefined {
  const ready = operations.filter(o => o.kind === "deploy" && o.status === "ready");
  return ready.find(o => o.vm_id === vm.id) ?? (vm.managed ? ready[0] : undefined);
}

export type Pill = { tone: StatusTone; label: string; icon: IconName };
export function pillFor(item: ShelfItem): Pill {
  if (item.kind === "vm") return { tone: stateTone(item.vm.state), label: humanize(item.vm.state).replace(/^./, c => c.toUpperCase()), icon: item.vm.state === "paused" ? "pause" : item.vm.state === "running" || item.vm.state === "shut off" ? "dot" : "warning" };
  if (item.kind === "add") return item.blocked ? { tone: "warn", label: "Needs attention", icon: "warning" } : { tone: "neutral", label: "Not deployed", icon: "dot" };
  if (item.op.status === "ready") return { tone: "ok", label: "Ready", icon: "success" };
  return failedStatus(item.op.status) ? { tone: "bad", label: "Needs attention", icon: "error" } : { tone: "info", label: isRecoveryStage(item.op.stage) ? "Recovery" : "Deploying", icon: "clock" };
}

// The large title and one muted line above the shelf: the item under the cursor, else the host lifecycle.
export function headerLine(host: Pick<Host, "hostname" | "controller" | "preflight">, life: Lifecycle, item?: ShelfItem): { title: string; sub: string } {
  if (item?.kind === "vm") return { title: item.vm.name, sub: `${vmKind(item.vm)} · ${humanize(item.vm.state)} · ${host.hostname}` };
  if (item?.kind === "deploy") return { title: "Nex Controller", sub: `${item.op.status === "ready" ? "Ready" : stageLabel(item.op.stage || item.op.kind)} · ${host.hostname}` };
  if (item?.kind === "add") return { title: "Deploy Controller", sub: item.blocked ? "Deployment needs attention first" : `Not deployed yet · ${host.hostname}` };
  if (life.kind === "enrolled") return { title: host.hostname, sub: `This host is managed by Nex Controller at ${host.controller}` };
  return { title: host.hostname, sub: "Local VM controls, host updates, and recovery on this node." };
}


type PowerPick = (vm: VM, kind: PowerKind, trigger: HTMLElement) => void;

function PillBadge({ pill }: { pill: Pill }) {
  return <span className={`state-pill ${pill.tone}`}><Icon name={pill.icon} size={12} />{pill.label}</span>;
}

// The big square art: the item's glyph, drawn straight on the tile. The Controller appliance carries the Nex symbol.
function TileArt({ item }: { item: ShelfItem }) {
  const glyph: IconName = item.kind === "add" ? "plus" : item.kind === "deploy" || item.vm.managed ? "controller" : "vm";
  return <span className="tile-art" aria-hidden="true"><span className="tile-glyph"><Icon name={glyph} size={44} /></span></span>;
}
const itemHue = (item: ShelfItem): string => item.kind === "vm" ? tileColour(item.vm.name) : item.kind === "deploy" ? "orange" : "add";
const itemName = (item: ShelfItem) => item.kind === "vm" ? item.vm.name : item.kind === "deploy" ? "Nex Controller" : "Deploy Controller";

function Fingerprint({ op }: { op: Operation }) {
  const text = fingerprint(op.controller_cert_sha256 ?? "");
  return <div className="card stack-sm">
    <div className="row"><code className="mono">{text}</code><CopyButton text={text} what="certificate fingerprint" /></div>
    <p className="small muted">Before you accept the Controller certificate in your browser, compare its SHA-256 fingerprint with this one.</p>
  </div>;
}

function Facts({ items }: { items: { icon: IconName; hue: string; value: string; caption: string; bar?: number }[] }) {
  return <div className="stat-cards">{items.map(f => <div className="stat-card" key={f.caption}>
    <span className="stat-icon" aria-hidden="true"><Icon name={f.icon} size={30} /></span>
    <div className="stat-text"><strong>{f.value}</strong><span className="muted small">{f.caption}</span>
      {f.bar !== undefined && <span className={`stat-bar hue-${f.hue}`} aria-hidden="true"><span style={{ inlineSize: `${Math.round(f.bar * 100)}%` }} /></span>}</div>
  </div>)}</div>;
}

const defaultsFacts = (host: Host) => [
  { icon: "cpu" as const, hue: "blue", value: String(host.defaults.cpus), caption: "Virtual CPUs" },
  { icon: "memory" as const, hue: "blue", value: `${host.defaults.memory_mib / 1024} GiB`, caption: "Memory" },
  { icon: "disk" as const, hue: "grey", value: `${host.defaults.disk_gib} GiB`, caption: "System disk" },
  ...(host.bridge ? [{ icon: "network" as const, hue: "green", value: host.bridge, caption: "LAN bridge" }] : []),
];

export function Overview({ api, host, vms, operations, stale, refresh, open, setOpen, onDeploy, onOpenConsole, onOpenUpdates, onOpenSettings, onSignOut, signingOut, updateAvailable }: OverviewProps) {
  const [cursor, setCursor] = useState<string | null>(null);
  const [action, setAction] = useState<{ vm: VM; kind: PowerKind } | null>(null);
  const [sheetError, setSheetError] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [retryError, setRetryError] = useState("");
  const [waiting, setWaiting] = useState<{ vmID: string; kind: PowerKind; name: string } | null>(null);
  const [spin, setSpin] = useState(false);
  const [refreshing, runRefresh] = usePending();
  const [powering, runPower] = usePending();
  const [retrying, runRetry] = usePending();
  const requestID = useRef("");
  const result = useRef<HTMLDivElement>(null);
  const page = useRef<HTMLDivElement>(null);
  const title = useRef<HTMLHeadingElement>(null);
  const confirmed = useRef(false);
  const left = useRef<string | null>(null);
  const seen = useRef<Map<string, { status: string; stage: string }> | null>(null);
  const lastFresh = useRef(Date.now());
  const now = useNow();
  const group = useRovingFocus<HTMLDivElement>("both");
  const staleReason = stale ? STALE_REASON : undefined;
  const life = lifecycle(host, operations);
  const items = shelfItems(host, vms, operations);
  const current = items.find(i => i.key === open);
  const shownKey = current?.key ?? cursor ?? items[0]?.key;
  const shown = items.find(i => i.key === shownKey);
  const line = headerLine(host, life, shown);
  const running = vms.filter(v => v.state === "running").length;

  useEffect(() => { if (!stale) lastFresh.current = Date.now(); });

  // The title takes focus on arrival and when a detail page opens; closing one returns to its tile.
  useEffect(() => {
    if (current) { left.current = current.key; title.current?.focus(); }
    else if (left.current) { page.current?.querySelector<HTMLElement>(`[data-key="${left.current}"]`)?.focus(); left.current = null; }
    else title.current?.focus();
  }, [current?.key]);

  // Sounds and motion follow transitions this tab observes, never the first load of an already-finished state.
  useEffect(() => {
    const before = seen.current;
    seen.current = new Map(operations.map(o => [o.id, { status: o.status, stage: o.stage }]));
    if (!before) return;
    let event: "celebrate" | "error" | "stage" | "" = "";
    let index = -1;
    for (const op of operations) {
      const prev = before.get(op.id);
      if (!prev) continue;
      if (op.status === "ready" && prev.status !== "ready") event = "celebrate";
      else if (failedStatus(op.status) && !failedStatus(prev.status) && event !== "celebrate") event = "error";
      else if (op.stage !== prev.stage && !event) { event = "stage"; index = stageIndex(op.stage); }
    }
    if (event === "celebrate") feedback("celebrate", { target: page.current?.querySelector(".tile-art, .shelf-tile") ?? page.current });
    else if (event === "stage") feedback("stage", { stage: Math.max(index, 0) });
    else if (event === "error") feedback("error");
  }, [operations]);

  // A power action that Core accepted is a success only once the host reports the expected state.
  useEffect(() => {
    if (!waiting) return;
    const vm = vms.find(v => v.id === waiting.vmID);
    if (!vm || vm.state !== expectedState(waiting.kind)) return;
    const message = observedMessage(waiting.kind, waiting.name);
    setWaiting(null); setNotice(message); announce(message); feedback("success");
  }, [vms, waiting]);

  const failure = (e: unknown, next: string) => { feedback("error"); setError(`${(e as Error).message} ${next}`.trim()); };
  async function power(e: FormEvent) {
    e.preventDefault();
    if (!action) return;
    const { vm, kind } = action;
    setSheetError(""); setError(""); setNotice("");
    try {
      const op = await runPower(() => api<Operation>(`vms/${encodeURIComponent(vm.id)}/actions`, "POST", { request_id: requestID.current, action: kind }));
      const outcome = powerOutcome(kind, op, vm.name);
      confirmed.current = true; setAction(null);
      if (outcome.state === "failed") { feedback("error"); setError(outcome.message); announce(outcome.message); }
      else {
        setNotice(outcome.message); announce(outcome.message);
        if (outcome.state === "done") feedback("success"); else setWaiting({ vmID: vm.id, kind, name: vm.name });
      }
      await refresh().catch(() => {});
    } catch (e) {
      feedback("error");
      setSheetError(`${(e as Error).message} ${(e as ApiError).network ? "Check the connection, then try again." : "Refresh to see the current state, then try again."}`);
    }
  }
  async function retryDeployment(id: string) {
    setRetryError("");
    try { await runRetry(async () => { await api<Operation>(`deployments/${encodeURIComponent(id)}/retry`, "POST", {}); await refresh(); }); }
    catch (e) { feedback("error"); setRetryError(`${(e as Error).message} Try again once this host answers.`); }
  }
  async function manualRefresh() {
    setError(""); setNotice(""); setSpin(true);
    window.setTimeout(() => setSpin(false), 700);
    try { await runRefresh(refresh); } catch (e) { failure(e, "Try Refresh again."); }
  }
  const pick: PowerPick = (vm, kind) => {
    requestID.current = crypto.randomUUID(); confirmed.current = false;
    setAction({ vm, kind }); setSheetError(""); setError(""); setNotice("");
  };
  const openConsole = (vm: VM) => { setError(""); setNotice(""); onOpenConsole(vm); };
  const openItem = (key: string) => { setError(""); setNotice(""); setRetryError(""); setOpen(key); };
  const consoleVM = shown?.kind === "vm" && shown.vm.state === "running" ? shown.vm : vms.find(v => v.state === "running");
  const deployUnavailable = staleReason ?? (life.kind === "blocked" ? "Resolve the checks on this host first." : undefined);
  const hasDeploy = life.kind === "ready" || life.kind === "blocked";

  // Detail pages
  const vmDetail = (vm: VM) => {
    const { power, console: canConsole, note } = vmActions(vm);
    const handoff = handoffFor(vm, operations);
    const link = handoff?.controller_url?.startsWith("https://") ? handoff.controller_url : "";
    return <>
      {link && handoff
        ? <a className="btn primary bar" href={link}><Icon name="external" size={22} /><span className="btn-label">Open Nex Controller</span></a>
        : canConsole && <Button variant="primary" className="bar" icon="console" unavailable={staleReason} aria-label={`Open console for ${vm.name}`} onClick={() => openConsole(vm)}>Open console</Button>}
      {handoff && !link && <p className="muted">This host has not reported a Controller address yet.</p>}
      {handoff?.controller_cert_sha256 && link && <Fingerprint op={handoff} />}
      {(power.length > 0 || (link && canConsole)) && <div {...group} className="action-grid" role="group" aria-label={`Actions for ${vm.name}`}>
        {power.map(kind => <Button key={kind} variant={kind === "force-stop" ? "danger" : "secondary"} className="action" icon={powerIcon[kind]} sound={false} unavailable={staleReason} aria-label={`${powerLabel[kind]} ${vm.name}`}
          onClick={e => { feedback(kind === "force-stop" ? "armed" : "step"); pick(vm, kind, e.currentTarget); }}>{powerLabel[kind]}</Button>)}
        {link && canConsole && <Button className="action" icon="console" unavailable={staleReason} aria-label={`Open console for ${vm.name}`} onClick={() => openConsole(vm)}>Open console</Button>}
      </div>}
      {note && <p className="muted">{note}</p>}
    </>;
  }
  const deployDetail = (op: Operation) => {
    const index = stageIndex(op.stage);
    const value = typeof op.progress === "number" ? op.progress : undefined;
    const link = op.controller_url?.startsWith("https://") ? op.controller_url : "";
    if (isRecoveryStage(op.stage)) return <div className="card stack">
      <h2>Recovery in progress</h2><p>{op.error || humanize(op.stage)}</p>
      <ProgressTrack label="Recovery progress" value={value} />
    </div>;
    if (op.status === "ready") return <>
      {link ? <a className="btn primary bar" href={link}><Icon name="external" size={22} /><span className="btn-label">Open Nex Controller</span></a> : <p className="muted">This host has not reported a Controller address yet.</p>}
      {link && op.controller_cert_sha256 && <Fingerprint op={op} />}
    </>;
    if (failedStatus(op.status)) return <div className="card stack">
      <h2>Deployment stopped: {stageLabel(op.stage)}</h2>
      <ProgressTrack label="Deployment progress" value={value} stops={deployStops} current={index >= 0 ? index : undefined} />
      <Banner tone="error" role="none">{(op.error || "The host reported a problem with this deployment").replace(/[.!?]?$/, ".")} Check this operation before creating or starting another appliance.</Banner>
      <Button variant="primary" className="bar" icon="refresh" pending={retrying} unavailable={staleReason} onClick={() => void retryDeployment(op.id)}>Retry deployment</Button>
      {retryError && <p className="field-error" role="alert">{retryError}</p>}
    </div>;
    return <div className="card stack">
      <h2>{stageLabel(op.stage || op.kind)}</h2>
      <ProgressTrack label="Deployment progress" value={value} stops={deployStops} current={index >= 0 ? index : undefined} />
      <p className="muted">Saved on the host; closing this page does not cancel the operation.</p>
    </div>;
  }
  const addDetail = (blocked: boolean) => {
    return <>
      {blocked
        ? <div className="card stack">
          <h2>Get this host ready</h2>
          <section className="stack-sm" aria-labelledby="blockers-heading">
            <h3 id="blockers-heading">Deployment needs attention</h3>
            <ul className="checklist">{host.preflight.blockers.map(b => <li key={b}><Icon name="warning" size={20} /><div className="stack-sm"><strong>{b}</strong><span className="muted small">{blockerWhy(b)}</span></div></li>)}</ul>
          </section>
          <p className="muted">Resolve the listed checks on this host, then refresh. This page does not change host networking.</p>
        </div>
        : <p>Deploy Controller as a virtual machine on this host. Its own Debian system starts automatically with the host.</p>}
      <Button variant="primary" className="bar" icon="deploy" sound="step" unavailable={deployUnavailable} onClick={onDeploy}>Deploy Controller</Button>
      <Facts items={defaultsFacts(host)} />
    </>;
  }

  const body = current && <div className="detail">
    <div className={`detail-art hue-${itemHue(current)}`}><TileArt item={current} /><PillBadge pill={pillFor(current)} /></div>
    <div className="detail-body stack">
      <div className="stack-sm">
        <h1 ref={title} tabIndex={-1} className="detail-title">{itemName(current)}</h1>
        <p className="detail-status"><span className={`state-text ${pillFor(current).tone}`}><Icon name={pillFor(current).icon} size={14} />{pillFor(current).label}</span><span className="detail-meta">{current.kind === "vm" ? `${vmKind(current.vm)} · ${host.hostname}` : headerLine(host, life, current).sub}</span></p>
      </div>
      <div ref={result} tabIndex={-1} className="stack-sm">
        {error && <Banner tone="error" role="alert">{error}</Banner>}
        {notice && <Banner tone="info" role="none">{notice}</Banner>}
      </div>
      {current.kind === "vm" && vmDetail(current.vm)}
      {current.kind === "deploy" && deployDetail(current.op)}
      {current.kind === "add" && addDetail(current.blocked)}
      <div className="actions"><Button variant="quiet" icon="chevron-left" sound="back" onClick={() => setOpen(null)}>Back to overview</Button></div>
    </div>
  </div>;

  return <div ref={page} className="overview">
    {current ? body : <>
      <header className="hero-line">
        <h1 ref={title} tabIndex={-1} className={`hero-title hue-${shown ? itemHue(shown) : "blue"}`}>{line.title}</h1>
        <p className="hero-sub">{line.sub}</p>
      </header>
      <section className="stack" aria-labelledby="vms-heading">
        <div className={items.length > 0 ? "section-head sr-only" : "section-head"}>
          <div>
            <h2 id="vms-heading">Virtual machines</h2>
            <p>Observed on this host{stale ? `, last reported ${formatAge(lastFresh.current, now)}` : ""}. A lost connection never means a VM has stopped.</p>
          </div>
        </div>
        <div ref={result} tabIndex={-1} className="stack-sm">
          {error && <Banner tone="error" role="alert">{error}</Banner>}
          {notice && <Banner tone="info" role="none">{notice}</Banner>}
        </div>
        {items.length > 0 && <Shelf label="Virtual machines and deployment">
          {items.map(item => <button key={item.key} type="button" data-key={item.key} className={`shelf-tile hue-${itemHue(item)}${item.key === shownKey ? " selected" : ""}`} onFocus={() => setCursor(item.key)} onClick={() => { feedback("step"); openItem(item.key); }}>
            <TileArt item={item} /><PillBadge pill={pillFor(item)} />
            <span className="tile-name">{itemName(item)}</span>
            <span className="tile-kind">{item.kind === "vm" ? vmKind(item.vm) : item.kind === "deploy" ? "Deployment" : item.blocked ? "Needs attention first" : "Not deployed yet"}</span>
          </button>)}
        </Shelf>}
        {vms.length === 0 && (items.length === 0
          ? <EmptyState title="No virtual machines observed">Your Controller appliance will appear here after deployment creates it.</EmptyState>
          : <div className="empty-note"><h3>No virtual machines observed</h3><p className="muted">Your Controller appliance will appear here after deployment creates it.</p></div>)}
      </section>
      <RoundRow label="Actions">
        {hasDeploy && <Button className="round" icon="deploy" title="Deploy Nex Controller on this host" sound="step" unavailable={deployUnavailable} onClick={onDeploy}>Deploy Controller</Button>}
        {consoleVM && <Button className="round" icon="console" title={`Open console for ${consoleVM.name}`} aria-label={`Open console for ${consoleVM.name}`} unavailable={staleReason} onClick={() => openConsole(consoleVM)}>Open console</Button>}
        <Button className={updateAvailable ? "round dot" : "round"} icon="updates" title={updateAvailable ? "Software updates: an update is available" : "Manage this host's software updates"} sound="step" onClick={onOpenUpdates}>Software updates</Button>
        <Button className={spin ? "round spin" : "round"} icon="refresh" title="Refresh this host's reported state" pending={refreshing} onClick={() => void manualRefresh()}>Refresh</Button>
        <Button className="round" icon="settings" title="Open settings" sound="step" onClick={onOpenSettings}>Settings</Button>
        <Button className="round" icon="sign-out" title="Sign out of this host" pending={signingOut} onClick={onSignOut}>Sign out</Button>
      </RoundRow>
      {(vms.length > 0 || hasDeploy) && <Facts items={vms.length > 0
        ? [{ icon: "vm", hue: "green", value: `${running} of ${vms.length} running`, caption: "Virtual machines", bar: running / vms.length }, ...(hasDeploy ? defaultsFacts(host).slice(0, 3) : [])]
        : defaultsFacts(host).slice(0, 3)} />}
    </>}

    {action && <Sheet title={`${powerLabel[action.kind]} ${action.vm.name}?`} label="Confirm VM power action" tone={action.kind === "force-stop" ? "danger" : undefined} onClose={() => setAction(null)} returnFocus={() => confirmed.current ? result.current : null}>
      <div className="consequence">{consequence(action.kind, action.vm.managed).map(line => <p key={line}>{line}</p>)}</div>
      <form onSubmit={power} className="stack-sm">
        <div className="actions end">
          <Button onClick={() => setAction(null)} sound="back">Cancel</Button>
          <Button type="submit" variant={action.kind === "force-stop" ? "danger" : "primary"} className={action.kind === "force-stop" ? "solid" : undefined} sound={powerSound[action.kind]} pending={powering} unavailable={staleReason}>{powerLabel[action.kind]}</Button>
        </div>
        {sheetError && <p className="field-error" role="alert">{sheetError}</p>}
      </form>
    </Sheet>}
  </div>;
}
