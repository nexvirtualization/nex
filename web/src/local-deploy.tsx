// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import type { API } from "./types";
import { ApiError, type Host, type Operation } from "./local-api";
import { feedback } from "./local-feedback";
import { Banner, Button, PageHead, STALE_REASON, Tile, usePending } from "./local-ui";
import { Icon } from "./local-icons";

// The Deploy Controller wizard: configure, review, then the deployment is created on this host and the
// Overview follows its progress (the third step). Core is the only validator of the request: a refusal is
// shown as Core words it, on the step the operator was on, and nothing they entered is discarded.
export type DeployProps = {
  api: API;
  host: Host;
  stale: boolean;
  // Leave the wizard without deploying.
  onCancel: () => void;
  // The host accepted the deployment (or replayed the identical request); the shell shows the operation.
  onSubmitted: (operation: Operation) => void;
  onPendingChange?: (pending: boolean) => void;
};

// Numbers are kept as typed so a half-entered value is never rewritten under the cursor. Memory is entered
// in GiB, as the Overview shows it, and converted for the API.
export type Draft = {
  name: string; hostname: string; cpus: string; memory_gib: string; disk_gib: string;
  network_mode: "dhcp" | "static"; address_cidr: string; gateway: string; dns: string;
  admin_password: string; site_name: string; bridge: string; storage_dir: string;
};

const MIB_PER_GIB = 1024;
export const gibToMib = (gib: string | number) => Math.round(Number(gib) * MIB_PER_GIB);
export const mibToGib = (mib: number) => String(Number((mib / MIB_PER_GIB).toFixed(3)));

export function initialDraft(host: Host): Draft {
  const { cpus, memory_mib, disk_gib } = host.defaults;
  // Core reports the one configured bridge; with exactly one choice there is nothing to select.
  return { name: "nex-controller", hostname: "nex-controller", cpus: String(cpus), memory_gib: mibToGib(memory_mib), disk_gib: String(disk_gib), network_mode: "dhcp", address_cidr: "", gateway: "", dns: "", admin_password: "", site_name: "Main site", bridge: host.bridge, storage_dir: host.storage_dir };
}

// The request body, without its request_id. Static-only fields are sent empty for DHCP, which Core requires.
export function buildDeployBody(draft: Draft) {
  const fixed = draft.network_mode === "static";
  return {
    name: draft.name, hostname: draft.hostname, cpus: Number(draft.cpus), memory_mib: gibToMib(draft.memory_gib), disk_gib: Number(draft.disk_gib),
    network_mode: draft.network_mode, address_cidr: fixed ? draft.address_cidr : "", gateway: fixed ? draft.gateway : "", dns: fixed ? draft.dns.split(/[\s,]+/).filter(Boolean) : [],
    admin_password: draft.admin_password, site_name: draft.site_name, bridge: draft.bridge, storage_dir: draft.storage_dir,
  };
}

// A request_id belongs to exactly one body. Resending the same body (after a lost response, a refusal or a
// sign-in) keeps the id so Core replays instead of repeating; a changed body gets a fresh id, because Core
// would answer the same id with different input as a conflict.
export type Attempt = { id: string; key: string };
export function nextAttempt(previous: Attempt | null, body: object, mint: () => string): Attempt {
  const key = JSON.stringify(body);
  return previous && previous.key === key ? previous : { id: mint(), key };
}

const steps = ["Configure", "Review and deploy", "Follow progress"];
const REVIEW = 1;

// Whether the host may have received the request: no HTTP answer at all (unreachable, or the response was lost).
const noAnswer = (e: unknown) => !(e instanceof ApiError) || e.network;
function errorTitle(e: unknown) {
  if (noAnswer(e)) return "No answer from this host";
  return (e as ApiError).status === 400 ? "This host did not accept these settings" : "Deployment was not started";
}
function errorText(e: unknown) {
  const message = e instanceof ApiError ? e.message || "The request failed." : "This host did not answer.";
  return noAnswer(e) ? `${message} The host may have started it. Deploying again is safe and does not create a second Controller.` : message;
}

export function DeployView({ api, host, stale, onCancel, onSubmitted, onPendingChange }: DeployProps) {
  const [draft, setDraft] = useState<Draft>(() => initialDraft(host));
  const [step, setStep] = useState(0);
  const [error, setError] = useState<unknown>(null);
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, runSubmit] = usePending();
  const attempt = useRef<Attempt | null>(null);
  const errorBox = useRef<HTMLDivElement>(null);
  const invalidSeen = useRef(false);
  const errorID = useId();
  const body = buildDeployBody(draft);
  // The first request may already have consumed capacity. An identical replay asks Core for that
  // operation, not another allocation; changed settings still need preflight and stale always blocks.
  const replay = attempt.current?.key === JSON.stringify(body);
  const unavailable = stale ? STALE_REASON : !host.preflight.ready && !replay ? "Deployment needs attention first." : undefined;
  const described = error ? errorID : undefined;

  useEffect(() => { if (error) errorBox.current?.focus(); }, [error]);
  useEffect(() => {
    onPendingChange?.(submitting);
    return () => onPendingChange?.(false);
  }, [submitting, onPendingChange]);

  const set = <K extends keyof Draft>(key: K, value: Draft[K]) => setDraft(d => ({ ...d, [key]: value }));
  function go(to: number) { setStep(to); feedback(to > step ? "step" : "back", { step: to }); }

  async function deploy() {
    setError(null);
    attempt.current = nextAttempt(attempt.current, body, () => crypto.randomUUID());
    try {
      const operation = await runSubmit(() => api<Operation>("deployments", "POST", { ...body, request_id: attempt.current!.id }));
      setDraft(d => ({ ...d, admin_password: "" }));
      onSubmitted(operation);
    } catch (e) {
      // A 401 is handled by the shell's sign-in sheet over this view; the draft and step stay as they are.
      if (e instanceof ApiError && e.status === 401) return;
      if (e instanceof ApiError && !e.network) feedback("error");
      setError(e);
    }
  }

  function review(e: FormEvent) { e.preventDefault(); setError(null); go(REVIEW); }
  // `invalid` fires once per field; one blocked cue per attempt.
  function invalid() { if (invalidSeen.current) return; invalidSeen.current = true; feedback("blocked"); setTimeout(() => { invalidSeen.current = false; }, 0); }

  const text = (key: "name" | "hostname" | "site_name", label: string) => <label className="field">{label}<input required value={draft[key]} aria-describedby={described} onChange={e => set(key, e.target.value)} /></label>;
  const rows: [string, string][] = [
    ["VM name", draft.name], ["Controller hostname", draft.hostname], ["Virtual CPUs", draft.cpus], ["Memory", `${draft.memory_gib} GiB`], ["System disk", `${draft.disk_gib} GiB`],
    ["Local storage", draft.storage_dir], ["LAN bridge", draft.bridge], ["IP configuration", draft.network_mode === "dhcp" ? "Automatic (DHCP)" : "Static IPv4"],
    ...(draft.network_mode === "static" ? [["IPv4 address / prefix", draft.address_cidr], ["IPv4 gateway", draft.gateway], ["DNS servers", draft.dns]] as [string, string][] : []),
    ["Site name", draft.site_name],
  ];

  const hero = step === REVIEW ? { title: "Ready to create your Controller", text: <>Creates a new VM and disk on <strong>{host.hostname}</strong>. {draft.network_mode === "dhcp" ? "Your network will assign its IP address automatically." : "The chosen address must be unused and reachable from this host and your browser."}</> }
    : { title: "Choose how the Controller runs", text: "Size the appliance, connect it to your network and set the administrator password. This host checks everything when you deploy." };

  return <div className="section-page dest-deploy">
    <div className="band">
      <span className="band-icon"><Icon name="deploy" size={36} /></span>
      <PageHead title={step === REVIEW ? "Review your appliance" : "Deploy Nex Controller"}>Set up your Controller on this host.</PageHead>
    </div>
    <div className="section-body">
      <ol className="step-menu" aria-label="Deployment steps">{steps.map((name, i) => <li key={name} className={i < step ? "done" : i === step ? "now" : ""} aria-current={i === step ? "step" : undefined}>
        <span className="step-dot">{i < step ? <Icon name="check" size={16} /> : i + 1}</span><span className="step-name">{name}</span>
      </li>)}</ol>
      <div className="section-main stack">
        {error ? <div id={errorID} ref={errorBox} tabIndex={-1}><Banner tone="error" title={errorTitle(error)}>{errorText(error)}</Banner></div> : null}
        <div className="hero-card"><span className="band-icon"><Icon name={step === REVIEW ? "success" : "deploy"} size={36} /></span><div><h2>{hero.title}</h2><p>{hero.text}</p></div></div>
        {step === REVIEW ? <>
          <Tile className="card">
            <dl className="kv" aria-label="Deployment settings" aria-describedby={described}>{rows.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>
          </Tile>
          <Banner tone="warning">Stopping this host or the Controller VM interrupts central management. Keep independent recovery access to this host.</Banner>
          <div className="actions">
            <Button onClick={() => go(0)}>Back</Button>
            <Button variant="primary" pending={submitting} unavailable={unavailable} onClick={() => void deploy()}>Create VM &amp; install Controller</Button>
          </div>
        </> : <form className="stack" onSubmit={review} onInvalidCapture={invalid}>
          <Tile as="div" className="card"><fieldset>
            <legend>Appliance resources</legend>
            <div className="form-grid">
              {text("name", "VM name")}
              {text("hostname", "Controller hostname")}
              <NumberField label="Virtual CPUs" value={draft.cpus} min={2} step={1} describedBy={described} onChange={v => set("cpus", v)} />
              <NumberField label="Memory (GiB)" value={draft.memory_gib} min={4} step={0.5} jump={1} describedBy={described} onChange={v => set("memory_gib", v)} />
              <NumberField label="System disk (GiB)" value={draft.disk_gib} min={32} step={1} describedBy={described} onChange={v => set("disk_gib", v)} />
              <label className="field">Local storage<input readOnly aria-readonly="true" value={draft.storage_dir} aria-describedby={described} /></label>
            </div>
            <p className="hint">Local storage stays on this host. It is not shared storage or a backup.</p>
          </fieldset></Tile>
          <Tile as="div" className="card"><fieldset>
            <legend>Network settings</legend>
            <div className="form-grid">
              <div className="field"><label htmlFor={`${errorID}-bridge`}>LAN bridge</label><select id={`${errorID}-bridge`} required value={draft.bridge} aria-describedby={described} onChange={e => set("bridge", e.target.value)}><option value="">Select an existing bridge</option>{host.bridge && <option value={host.bridge}>{host.bridge}</option>}</select></div>
              <div className="field"><label htmlFor={`${errorID}-ip`}>IP configuration</label><select id={`${errorID}-ip`} value={draft.network_mode} aria-describedby={described} onChange={e => set("network_mode", e.target.value as Draft["network_mode"])}><option value="dhcp">Automatic (DHCP)</option><option value="static">Static IPv4</option></select></div>
              {draft.network_mode === "static" && ([["address_cidr", "IPv4 address / prefix", "192.0.2.20/24"], ["gateway", "IPv4 gateway", "192.0.2.1"], ["dns", "DNS servers", "192.0.2.1"]] as const).map(([key, title, placeholder]) =>
                <label className="field" key={key}>{title}<input required value={draft[key]} placeholder={placeholder} aria-describedby={described} onChange={e => set(key, e.target.value)} /></label>)}
            </div>
            <p className="hint">{draft.network_mode === "dhcp" ? "Get an IP address automatically from your network." : "Use an unused IPv4 address. Separate DNS servers with commas."}</p>
          </fieldset></Tile>
          <Tile as="div" className="card"><fieldset>
            <legend>Controller workspace &amp; access</legend>
            <div className="form-grid">
              {text("site_name", "Site name")}
              <PasswordField label="Controller administrator password" value={draft.admin_password} shown={showPassword} describedBy={described} onShown={setShowPassword} onChange={v => set("admin_password", v)} />
            </div>
            <p className="hint">The Controller account is <strong>root</strong>. Same password for the web UI, appliance console and root SSH.</p>
          </fieldset></Tile>
          <div className="actions">
            <Button onClick={onCancel} sound="back">Cancel</Button>
            <Button type="submit" variant="primary" sound={false} unavailable={unavailable}>Review deployment</Button>
          </div>
        </form>}
      </div>
    </div>
  </div>;
}

// A number entered by typing or with the minus and plus buttons. Bounds are the host's defaults, enforced by
// the browser's own validation; Core still decides what it accepts.
function NumberField({ label, value, min, step, jump = step, describedBy, onChange }: { label: string; value: string; min: number; step: number; jump?: number; describedBy?: string; onChange: (value: string) => void }) {
  const id = useId();
  const nudge = (by: number) => onChange(String(Math.max(min, Number((((Number(value) || min) + by)).toFixed(3)))));
  return <div className="field">
    <label htmlFor={id}>{label}</label>
    <div className="number-stepper">
      <Button className="icon-btn" icon="minus" aria-label={`Decrease ${label}`} title={`Decrease ${label}`} sound="tick" disabled={!(Number(value) > min)} onClick={() => nudge(-jump)} />
      <input id={id} required type="number" inputMode="decimal" min={min} step={step} value={value} aria-describedby={describedBy} onChange={e => onChange(e.target.value)} />
      <Button className="icon-btn" icon="plus" aria-label={`Increase ${label}`} title={`Increase ${label}`} sound="tick" onClick={() => nudge(jump)} />
    </div>
  </div>;
}

function PasswordField({ label, value, shown, describedBy, onShown, onChange }: { label: string; value: string; shown: boolean; describedBy?: string; onShown: (shown: boolean) => void; onChange: (value: string) => void }) {
  const id = useId();
  return <div className="field">
    <label htmlFor={id}>{label}</label>
    <div className="input-group">
      <input id={id} required type={shown ? "text" : "password"} autoComplete="new-password" spellCheck={false} value={value} aria-describedby={describedBy}
        onChange={e => { const next = e.target.value; e.target.setCustomValidity(new TextEncoder().encode(next).length > 1024 ? "Password is too long." : ""); onChange(next); }} />
      <Button className="icon-btn" icon={shown ? "eye-off" : "eye"} aria-label={shown ? "Hide password" : "Show password"} title={shown ? "Hide password" : "Show password"} aria-pressed={shown} sound="toggle" onClick={() => onShown(!shown)} />
    </div>
  </div>;
}
