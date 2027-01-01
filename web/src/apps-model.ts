// SPDX-License-Identifier: AGPL-3.0-only
// Applications: the shapes the cluster master reports (internal/protocol/apps.go) and the few
// helpers the console needs to show them. Core keeps every application, switch and catalogue
// source and decides what is possible; nothing here is stored or decided, only shown and sent.
import { useEffect, useRef, useState } from "react";
import type { API, Cluster, Host, StatsHistory, StatsSeries } from "./types";
import type { VMDevice } from "./managed";
import type { VMUSBDevice } from "./vm-usb";
import { heldRequestID } from "./labels";

export type CatalogueStatus = { id: string; name: string; official?: boolean; verified_at?: string; commit?: string; error?: string; issues_url?: string };
export type AppStorage = { variable: string; target: string; path?: string };
export type AppMount = { service: string; path: string; storage: AppStorage; read_only?: boolean };
export type AppPort = { service: string; published: number; target: number; protocol?: string; variable?: string };
export type AppEnv = { service: string; name: string; value: string };
// A service's name servers and extra host names, in place of its package's.
export type AppDNSServer = { service: string; address: string };
export type AppExtraHost = { service: string; name: string; address: string };
// The application's own address on a cluster network: automatic (DHCP) or fixed.
export type AppNetwork = { network_id: string; service: string; mode: "static" | "dhcp"; address?: string; gateway?: string; no_gateway?: boolean };
// An operator-created encrypted Docker Swarm overlay network managed by Core.
export type AppSwarmNetwork = {
  id: string;
  name: string;
  internal?: boolean;
  attachable?: boolean;
  mtu?: number;
  subnet?: string;
  gateway?: string;
  ip_range?: string;
  labels?: Record<string, string>;
  created_at?: string;
};
export type AppSwarmNetworkStatus = AppSwarmNetwork & {
  state: "ready" | "pending" | "removing" | "error";
  error?: string;
};
export type AppSwarmAttachment = {
  network_id: string;
  service?: string;
  aliases?: string[];
};
// A service's passthrough devices on the host that has them; while that host is up the service runs there.
export type AppHardware = { service: string; host_id: string; devices?: VMDevice[]; usb_devices?: VMUSBDevice[] };
// How copies spread, update, restart, check their health and share a host; every field optional,
// absent or 0 meaning Core's default.
export type AppHealthCheck = {
  service: string; command?: string; http_path?: string; port?: number; disable?: boolean;
  interval_seconds?: number; timeout_seconds?: number; retries?: number; start_period_seconds?: number;
};
export type AppResources = {
  service: string; cpu_millis?: number; memory_mib?: number; reserve_cpu_millis?: number; reserve_memory_mib?: number;
  shared_memory_mib?: number; open_files?: number; stop_seconds?: number; init?: boolean;
};
export type AppRedundancy = {
  max_per_host?: number;
  update?: { order?: "" | "start-first" | "stop-first"; parallelism?: number; delay_seconds?: number; monitor_seconds?: number; failure_action?: "" | "rollback" | "pause" | "continue" };
  restart?: { condition?: "" | "on-failure" | "any" | "none"; delay_seconds?: number; max_attempts?: number; window_seconds?: number };
  health?: AppHealthCheck[]; resources?: AppResources[];
};
export type AppSettings = {
  name: string; answers?: Record<string, string>; storage?: AppStorage[]; host_ids?: string[]; copies: number;
  group?: string; tags?: string[]; advanced?: { mounts?: AppMount[]; ports?: AppPort[]; env?: AppEnv[]; dns_servers?: AppDNSServer[]; extra_hosts?: AppExtraHost[] }; overrides?: string; networks?: AppNetwork[]; swarm_networks?: AppSwarmAttachment[]; primary_network?: string; publish_ports?: boolean;
  hardware?: AppHardware[]; redundancy?: AppRedundancy;
  // The catalogue package digest the operator skipped; Core does not offer it.
  ignored_update?: string;
  // The newer images the operator skipped, as update_digest offered them.
  ignored_images?: string;
};
export type AppSource = { kind: "catalogue" | "custom"; catalogue_id?: string; app_id?: string; digest?: string; version?: string };
// A move to another host, carried out by the cluster master: in progress, or ended as failed or done.
export type AppMove = { from?: string; to: string; host_ids?: string[]; phase: "precopy" | "stop" | "copy" | "start" | "clean" | "undo" | "failed" | "done"; seeded?: boolean; since: string; error?: string };
export type Application = {
  id: string; source: AppSource; compose: string; settings: AppSettings; logo?: string; logo_type?: string;
  desired: string; revision: number; deployed_revision?: number; previous_dns_name?: string; move?: AppMove; last_host_ids?: string[]; created_at: string; updated_at: string;
  leases?: { network_id: string; address: string; gateway?: string }[];
  // The backup or restore run that holds it stopped; edits, moves and the Files API wait while it is set.
  backup_hold?: { operation_id: string; since: string };
};
// Where the web interface answers, as Core resolves it: on a host's published port, or on the
// application's own address (no host_id).
export type AppWebAddress = { host_id?: string; url: string };
export type AppEvent = { at: string; kind: "started" | "exited" | "out-of-memory" | "unhealthy" | "healthy" | "rejected"; service?: string; host_id?: string; task?: string; detail?: string };
// Bytes the master has copied so far in this move's pre-copy or catch-up; absent when no copy runs.
export type AppMoveProgress = { pass: "precopy" | "catchup"; done_bytes: number; total_bytes?: number };
export type AppStatus = {
  application: Application; state: string; running: number; wanted: number; hosts?: string[]; copies?: AppCopy[]; error?: string;
  // The update Core offers: a newer catalogue package, or newer images under the same tags when
  // update_images is set, when update_digest is a key over them.
  update_digest?: string; update_version?: string; update_images?: boolean; failover?: string; move_progress?: AppMoveProgress;
  // Observed by Core: web addresses, uneven copies, newest events last.
  web?: AppWebAddress[]; rebalance?: boolean; events?: AppEvent[];
  primary_service?: string; published_ports_known?: boolean; published_ports_error?: string;
  published_ports?: { service: string; host_id: string; address: string; published: number; target: number; protocol: string; mode: string }[];
  networks?: { network_id: string; address?: string; mac: string; detail?: string; hosts?: string[] }[];
};
// One running copy: a container the Console tab can open a terminal in.
export type AppCopy = {
  task: string; service: string; host_id: string;
  health?: "starting" | "healthy"; started_at?: string; restarts?: number;
  network?: { container_id?: string; primary_address?: string; default_gateway?: string; gateway_error?: string; addresses: { network: string; address: string }[] | null; error?: string };
};
export type AppsHostStatus = { host_id: string; enabled: boolean; node: string; address?: string; manager?: boolean; error?: string };
// GET clusters/{id}/apps: the master's last report, and whether it is current.
export type AppsReport = {
  cluster_id: string; connection: string; stale: boolean; observed_at?: string;
  // Core has not looked at the applications since it started, so where they run is not known yet.
  unobserved?: boolean;
  generation: number; hosts: AppsHostStatus[]; managers: number; orchestration: boolean; detail?: string;
  applications: AppStatus[]; fetches?: CatalogueStatus[];
  // Each recent operation's application, and removed applications whose data was kept.
  operation_apps?: Record<string, string>; kept?: { application: Application; removed_at: string }[];
  // When the master last asked the registry for newer images, and why some could not be checked.
  images_checked_at?: string; images_error?: string;
  // The cluster's image registry sign-ins, never their passwords.
  registries?: AppRegistry[];
  // Whether the master verified the built-in encrypted nex-apps overlay in Docker.
  shared_network_ready?: boolean;
  // The cluster's custom encrypted Docker Swarm overlay networks.
  swarm_networks?: AppSwarmNetworkStatus[];
};
export type AppRegistry = { server: string; username: string };
// The web interface a package declares: a container port of one service.
export type AppWebInterface = { service: string; port: number; scheme: "http" | "https"; path?: string };
export type CatalogueEntry = {
  catalogue_id: string; app_id: string; name: string; summary: string; description?: string; category: string; version?: string;
  website?: string; source_url?: string; license?: string; scalable?: boolean; tags?: string[];
  logo?: string; logo_type?: string; logo_url?: string; screenshots?: string[]; digest: string;
  publisher?: string; docs_url?: string; release_notes_url?: string; web?: AppWebInterface; scale?: string[];
  ports?: { port: number; protocol: "tcp" | "udp"; label?: string }[]; architectures?: string[]; memory_mib?: number;
  works_with?: string[]; post_install?: string; first_sign_in?: string; added_at?: string; updated_at?: string;
  // Why this cluster's application hosts cannot run it; absent when they can or Core cannot tell.
  incompatible?: string;
};
// A group of apps installed together, each by its own install, with the listed folders shared:
// apps maps each app ID to its storage variable.
export type CatalogueSet = { catalogue_id: string; id: string; name: string; summary?: string; app_ids: string[]; folders?: { id: string; label: string; apps: Record<string, string> }[] };
export type AppsCatalogue = {
  sources: CatalogueStatus[]; entries: CatalogueEntry[]; total?: number;
  shelf?: { catalogue_id: string; title: string; app_ids: string[] }; sets?: CatalogueSet[];
};
// POST .../apps/{app_id}/logs/follow; the answer names the WebSocket that streams console frames.
export type AppLogFollow = { service?: string; since?: string; lines?: number };
// When the master last checked the official catalogue's copy in use; "" before the first.
export const catalogueCheckedAt = (catalogue?: AppsCatalogue) => {
  const at = catalogue?.sources.find(s => s.official)?.verified_at;
  return at && !at.startsWith("0001-") ? at : "";
};
// A folder in a share's listing (POST storage/{id}/files); a Core that reports its owner gives uid and gid.
export type ShareFolderEntry = { name: string; type: string; uid?: number; gid?: number };
// AppSecretFormat is the form a password field's value must take (protocol.AppSecretFormat); Core fills in every default.
export type AppSecretFormat = { format: "alnum" | "hex" | "password" | "base64" | "base64url" | "uuid"; length?: number; min_length?: number; max_length?: number; bytes?: number; prefix?: string };
export type AppField = { variable: string; label: string; kind: "storage" | "port" | "text" | "password" | "bool"; default?: string; help?: string; required?: boolean; service?: string; path?: string; generate?: AppSecretFormat };
// A network the application can have its own address on, and the hosts it reaches.
export type AppFormNetwork = { id: string; name: string; kind: "vlan" | "shared" | "private" | "lan"; hosts: string[]; prefix?: string };
// One service of a package as it would run ("What it runs").
export type AppServiceInfo = { service: string; image: string; version?: string; scales?: boolean; ports?: AppPort[]; folders?: { path: string; variable?: string }[] };
export type AppForm = {
  name: string; summary?: string; scalable?: boolean; primary_service?: string; services: string[]; fields: AppField[];
  storage_targets: { id: string; name: string; kind: string }[]; hosts: { id: string; name: string; enabled: boolean }[];
  blockers?: string[]; problems?: string[]; failover?: string; rendered?: string; current?: AppSettings; networks?: AppFormNetwork[]; swarm_networks?: AppSwarmNetwork[];
  version?: string; web?: AppWebInterface; addresses?: AppWebAddress[]; post_install?: string; first_sign_in?: string;
  // The services that run `copies` copies, and why several copies are not possible for these settings.
  scale_services?: string[]; copies_blockers?: { code: "not-scalable" | "host-storage" | "networks" | "hardware" | "hosts"; detail: string }[];
  runs?: AppServiceInfo[]; warnings?: string[];
  // Published ports another application already publishes on hosts this one may run on.
  port_conflicts?: { published: number; protocol: string; app_id: string; app_name: string; host_ids?: string[] }[];
};
// An attachment's address in words: automatic, or the fixed address and its gateway.
export const attachmentText = (n: AppNetwork) =>
  `${n.mode === "dhcp" ? "Automatic" : n.address || "—"}${n.no_gateway ? ", no gateway" : n.mode === "static" && n.gateway ? ` via ${n.gateway}` : ""}`;
// "host" routes shared application traffic through the host running the app.
// Core keeps "lan" (the host's management network) only for existing attachments.
export const networkName = (
  form: AppForm | null | undefined,
  id: string,
  swarmNetworks?: readonly AppSwarmNetwork[]
) =>
  id === "host"
    ? "Default app network"
    : id === "lan"
      ? "Host management network"
      : (swarmNetworks ?? form?.swarm_networks)?.find((n) => n.id === id)?.name ??
        form?.networks?.find((n) => n.id === id)?.name ??
        id;
export const swarmNetworkSummary = (n: AppSwarmNetwork): string => {
  const parts = ["Encrypted overlay"];
  if (n.internal) parts.push("Internal");
  if (n.attachable) parts.push("Attachable");
  if (n.subnet) parts.push(n.subnet);
  if (n.mtu) parts.push(`MTU ${n.mtu}`);
  return parts.join(" · ");
};
// The networks a dropdown offers: never the host management network, unless it is the current choice.
export const networkChoices = (form: AppForm | null | undefined, current?: string) => [
  ...(current === "lan" ? [{ id: "lan", name: networkName(form, "lan") }] : []),
  ...(form?.networks ?? []).filter(n => n.id !== "lan"),
];
// Core uses the same ASCII label on its encrypted inter-application overlay.
export const appDNSName = (name: string) => {
  const value = [...name].map(c => c >= "A" && c <= "Z" ? c.toLowerCase() : c).join("").replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 63).replace(/-+$/g, "");
  return value || "app";
};

export function scopedApp(reports: Apps["reports"], clusterID: string, id: string) {
  const report = reports[clusterID];
  const app = report?.applications.find(a => a.application.id === id);
  return report && app ? { app, report } : undefined;
}

// Labels for Core status reports

// A cluster shows Applications only while at least one host has the switch on.
export const appsVisible = (report?: AppsReport) => Boolean(report?.hosts.some(h => h.enabled));
const stateWords: Record<string, [label: string, tone: "ok" | "info" | "warn" | "bad" | "neutral"]> = {
  running: ["Running", "ok"], starting: ["Starting", "info"], degraded: ["Partly running", "warn"], stopped: ["Stopped", "neutral"], failed: ["Failed", "bad"], unknown: ["Unknown", "warn"],
  moving: ["Migrating", "info"],
};
// A report that is not current proves nothing about what runs now: every application is Unknown.
export function appState(app: AppStatus, stale: boolean) {
  // Degraded with every copy running: Core reports a problem with them, such as an update Swarm rolled back.
  const [label, tone] = stale ? stateWords.unknown : app.state === "degraded" && app.wanted > 0 && app.running >= app.wanted ? ["Needs attention", "warn"] as const
    : stateWords[app.state] ?? stateWords.unknown;
  return { label, tone, dot: stale || app.state === "unknown" ? "unknown" : tone === "neutral" ? "off" : tone === "info" ? "warn" : tone };
}
export function nodeState(h: AppsHostStatus) {
  if (!h.enabled && (h.node === "none" || h.node === "stopped")) return { label: "Not used for applications", tone: "neutral" as const };
  const words: Record<string, [string, "ok" | "info" | "warn" | "bad" | "neutral"]> = {
    none: ["Not started yet", "neutral"], creating: ["Starting", "info"], ready: ["Ready", "ok"], stopped: ["Stopped", "neutral"], failed: ["Failed", "bad"],
  };
  const [label, tone] = words[h.node] ?? ["Unknown", "warn"];
  return { label, tone };
}
// Logos are drawn as images, where an SVG cannot run script; only the two types Core accepts pass.
export const logoSrc = (logo?: string, type?: string) => logo && (type === "image/svg+xml" || type === "image/png") ? `data:${type};base64,${logo}` : "";
export const catalogueLogoURL = (clusterID: string, catalogueID?: string, appID?: string, digest?: string) =>
  clusterID && catalogueID && appID
    ? `/api/v1/${appsBase(clusterID)}/catalogue/logos/${encodeURIComponent(catalogueID)}/${encodeURIComponent(appID)}${digest ? `?v=${encodeURIComponent(digest)}` : ""}`
    : "";
export const entryLogo = (entry?: Pick<CatalogueEntry, "logo" | "logo_type" | "logo_url">) =>
  entry?.logo_url || logoSrc(entry?.logo, entry?.logo_type);
export const findEntry = (catalogue: AppsCatalogue | undefined, source: AppSource) =>
  source.kind === "catalogue" ? catalogue?.entries.find(e => e.catalogue_id === source.catalogue_id && e.app_id === source.app_id) : undefined;
// A custom application's own logo, or its catalogue entry's (or its cacheable logo URL); empty means the generic icon.
export const appLogo = (app: Application, catalogue?: AppsCatalogue, clusterID?: string) => {
  if (app.logo) return logoSrc(app.logo, app.logo_type);
  const entry = findEntry(catalogue, app.source);
  if (entry) return entryLogo(entry);
  if (clusterID && app.source.kind === "catalogue") {
    return catalogueLogoURL(clusterID, app.source.catalogue_id, app.source.app_id, app.source.digest);
  }
  return "";
};
export const usesHostStorage = (s: AppSettings) => Boolean(s.storage?.some(st => st.target === "host") || s.advanced?.mounts?.some(m => m.storage.target === "host"));
// Why Core refuses the application's File Browser, as Core decides it: a folder on a host's own
// disk needs one copy pinned to one host; share folders need only one copy, wherever it runs.
export function fileAccessBlock(app: AppStatus) {
  const s = app.application.settings, local = usesHostStorage(s);
  if (app.application.backup_hold) return backupHeldReason;
  if (local && (s.copies !== 1 || s.host_ids?.length !== 1)) return "Files open only when the app runs one copy on one chosen host. Choose ACTIONS → Edit…, keep one copy and, under Which hosts may it run on?, choose Only these hosts with a single host.";
  if (s.copies !== 1) return "Files open only when the app runs one copy. Choose ACTIONS → Edit… and keep one copy.";
}
// What a host's switch going off stops for good: applications running there that keep a folder on
// that host. The others start on another host. Shown in the confirmation only; Core does the work.
export const stopsWhenOff = (report: AppsReport, hostID: string) =>
  report.applications.filter(a => a.hosts?.includes(hostID) && usesHostStorage(a.application.settings)).map(a => a.application.settings.name);
// Moving: the host it runs on now (its only allowed host, else the one host it runs on), and the hosts
// it can move to: on, ready, answering the master and reached by each of its networks. Core checks
// the choice again.
export const moving = (app: AppStatus) => Boolean(app.application.move && !["failed", "done"].includes(app.application.move.phase));
export const currentHost = (app: AppStatus) => {
  const pinned = app.application.settings.host_ids;
  return pinned?.length === 1 ? pinned[0] : app.hosts?.length === 1 ? app.hosts[0] : "";
};
export const moveTargets = (report: AppsReport, app: AppStatus) =>
  report.hosts.filter(h => h.enabled && h.node === "ready" && !h.error && h.host_id !== currentHost(app) &&
    (app.networks ?? []).every(n => n.hosts?.includes(h.host_id))).map(h => h.host_id);
// The move's step in words, and whether it ended badly. host names a host ID. Steps in progress
// are short, for the migration bar; the outcome is a sentence. progress adds how much has copied.
export function moveWords(move: AppMove, host: (id: string) => string, progress?: AppMoveProgress): { text: string; bad: boolean } {
  const to = host(move.to), from = move.from ? host(move.from) : "";
  const steps: Partial<Record<AppMove["phase"], string>> = {
    precopy: `Migrating to ${to}: copying data while it runs on ${from}`,
    stop: `Migrating to ${to}: stopping${from ? ` on ${from}` : ""}`,
    copy: `Migrating to ${to}: copying ${move.seeded ? "the changes" : "data"} from ${from}`,
    start: `Migrating to ${to}: starting`,
    clean: `Migrated to ${to}: removing the old copy from ${from}`,
    undo: `Migration to ${to} failed: stopping it there before it starts again${from ? ` on ${from}` : ""}`,
    failed: `The migration to ${to} failed. It runs where it ran before, with its data there untouched.`,
    done: `Migrated to ${to}.`,
  };
  const outcome = move.phase === "failed" || move.phase === "done";
  const gb = (bytes: number) => (bytes / 1e9).toFixed(1);
  const copied = progress && (progress.total_bytes ? ` (${gb(progress.done_bytes)} of ${gb(progress.total_bytes)} GB)` : ` (${gb(progress.done_bytes)} GB copied)`);
  return { text: [(steps[move.phase] ?? `Migrating to ${to}`) + (copied ?? ""), move.error].filter(Boolean).join(outcome ? " " : " — "), bad: ["undo", "failed"].includes(move.phase) };
}
// Requests

// Every change carries a request ID. A retry of the same change reuses it, so a lost answer never
// installs twice; a different change gets a new one.
const held: Record<string, { id: string; signature: string }> = {};
export async function sendApps(api: API, path: string, method: string, body: object): Promise<string> {
  const hold = held[path] ??= { id: "", signature: "" };
  const reply = await api<{ id?: string; operation?: { id?: string } } | undefined>(path, method, { ...body, request_id: heldRequestID(hold, `${method} ${JSON.stringify(body)}`) });
  delete held[path];
  return reply?.operation?.id || reply?.id || "";
}
// Wait for a journaled applications operation to settle, tolerating transient poll errors until
// timeoutMs and cancelling cleanly if signal aborts (e.g. modal close or unmount).
export async function waitForAppsOperation(
  api: API,
  operationID: string,
  options: { signal?: AbortSignal; timeoutMs?: number; failMessage: string; timeoutMessage: string }
): Promise<boolean> {
  if (!operationID) return true;
  const deadline = Date.now() + (options.timeoutMs ?? 25_000);
  while (Date.now() < deadline) {
    if (options.signal?.aborted) return false;
    let ops: Array<{ id: string; status?: string; error?: string }> | null = null;
    try {
      ops = await api<Array<{ id: string; status?: string; error?: string }>>("operations");
    } catch (err) {
      if (err instanceof Error && err.message !== "Failed to fetch" && !/network|timeout|502|503|504/i.test(err.message)) {
        throw err;
      }
    }
    if (options.signal?.aborted) return false;
    if (ops) {
      const op = ops.find((o) => o.id === operationID);
      if (op?.status === "succeeded") return true;
      if (
        op?.status === "failed" ||
        op?.status === "cancelled" ||
        op?.status === "needs_attention"
      ) {
        throw new Error(op.error || options.failMessage);
      }
    }
    await new Promise<void>((resolve) => {
      if (options.signal?.aborted) {
        resolve();
        return;
      }
      const timer = setTimeout(() => {
        options.signal?.removeEventListener("abort", onAbort);
        resolve();
      }, 400);
      const onAbort = () => {
        clearTimeout(timer);
        resolve();
      };
      options.signal?.addEventListener("abort", onAbort, { once: true });
    });
  }
  if (options.signal?.aborted) return false;
  throw new Error(options.timeoutMessage);
}
export const appsBase = (clusterID: string) => `clusters/${encodeURIComponent(clusterID)}/apps`;
export const appBase = (clusterID: string, appID: string) => `${appsBase(clusterID)}/${encodeURIComponent(appID)}`;
export const errorText = (e: unknown) => e instanceof Error ? e.message : String(e);
// Why a copy stopped, as Core passes it on from the container engine, in plain words. Exit status
// 137 is a kill: on a Nex Core host, nearly always its memory limit.
export function stopWords(text: string) {
  const exit = /^(?:task: )?non-zero exit \((\d+)\)$/.exec(text.trim());
  if (exit) return exit[1] === "137" ? "Stopped by the system (out of memory, or killed)." : `Stopped with error code ${exit[1]}.`;
  return /unhealthy container/.test(text) ? "Stopped because its health check kept failing." : text;
}

// The Console tab's terminal frames (protocol.ConsoleFrame*): a type byte, a big-endian uint16
// payload length, then the payload. The relay does not keep WebSocket message boundaries.
export const frameData = 0, frameResize = 1, frameExit = 2, frameError = 3;
export function consoleFrame(kind: number, payload: Uint8Array) {
  const frame = new Uint8Array(3 + payload.length);
  frame[0] = kind; frame[1] = payload.length >> 8; frame[2] = payload.length & 0xff;
  frame.set(payload, 3);
  return frame;
}
// Typed or pasted text, in frames small enough for the length field.
export function dataFrames(bytes: Uint8Array) {
  const frames: Uint8Array[] = [];
  for (let at = 0; at < bytes.length; at += 32768) frames.push(consoleFrame(frameData, bytes.subarray(at, at + 32768)));
  return frames;
}
export function resizeFrame(cols: number, rows: number) {
  const size = new Uint8Array(4);
  new DataView(size.buffer).setUint16(0, cols);
  new DataView(size.buffer).setUint16(2, rows);
  return consoleFrame(frameResize, size);
}
// consoleReader returns a function that takes each WebSocket message and returns the whole
// frames received so far, keeping a frame split across messages until the rest arrives.
export function consoleReader() {
  let rest = new Uint8Array(0);
  return (message: Uint8Array) => {
    const buf = new Uint8Array(rest.length + message.length);
    buf.set(rest); buf.set(message, rest.length);
    const frames: { kind: number; payload: Uint8Array }[] = [];
    let at = 0;
    while (buf.length - at >= 3) {
      const end = at + 3 + ((buf[at + 1] << 8) | buf[at + 2]);
      if (end > buf.length) break;
      frames.push({ kind: buf[at], payload: buf.slice(at + 3, end) });
      at = end;
    }
    rest = buf.slice(at);
    return frames;
  };
}
// Each copy is its service on its host, numbered when one host runs the same service twice.
export function copyLabels(copies: AppCopy[], hostName: (id: string) => string) {
  return copies.map((c, i) => {
    const same = copies.filter(o => o.service === c.service && o.host_id === c.host_id);
    const label = `${c.service} on ${hostName(c.host_id)}`;
    return same.length > 1 ? `${label} (copy ${same.indexOf(c) + 1})` : label;
  });
}
// Why a console cannot open on the host a copy runs on, as far as the Controller can see; the
// host checks again when asked.
export function consoleRefusal(host?: Host) {
  if (!host || host.connection !== "fresh") return "The host running this container is offline or not reporting, so its console cannot open now.";
  return "";
}

export type Apps = {
  reports: Record<string, AppsReport | undefined>;
  errors: Record<string, string>;
  catalogues: Record<string, AppsCatalogue | undefined>;
  catalogueErrors: Record<string, string>;
  refresh(clusterID?: string): Promise<Record<string, AppsReport>>;
  // download has the cluster master fetch the catalogue again first (Refresh).
  loadCatalogue(clusterID: string, download?: boolean): Promise<void>;
  // Polls quickly for a while after a change, so its outcome shows without waiting.
  soon(): void;
};

// useApps reads each cluster's applications report while signed in. Catalogues are fetched on demand
// when the Catalogue panel opens and revalidated on each visit.
export function useApps(api: API, clusters: Cluster[], active: boolean, sseVersion = 0, sseConnected = false): Apps {
  const [reports, setReports] = useState<Apps["reports"]>({});
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [catalogues, setCatalogues] = useState<Apps["catalogues"]>({});
  const [catalogueErrors, setCatalogueErrors] = useState<Record<string, string>>({});
  const [fastUntil, setFastUntil] = useState(0);
  const apiRef = useRef(api);
  apiRef.current = api;
  const latestReport = useRef(new Map<string, symbol>());
  const inFlightCatalogue = useRef(new Map<string, symbol>());
  const ids = clusters.map(c => c.id).join(",");
  // Reports are kept only for the clusters the signed-in account may read applications in: a sign-out
  // or a narrower account drops the rest, and an answer for a cluster no longer listed is ignored.
  useEffect(() => {
    const keep = <T,>(m: Record<string, T>) => Object.fromEntries(Object.entries(m).filter(([id]) => ids.split(",").includes(id)));
    setReports(keep); setErrors(keep); setCatalogues(keep); setCatalogueErrors(keep);
    for (const requests of [latestReport.current, inFlightCatalogue.current]) {
      for (const id of requests.keys()) if (!ids.split(",").includes(id)) requests.delete(id);
    }
  }, [ids]);
  async function refresh(only?: string): Promise<Record<string, AppsReport>> {
    const fetched: Record<string, AppsReport> = {};
    await Promise.all(ids.split(",").filter(id => id && (!only || id === only)).map(async id => {
      const request = Symbol();
      latestReport.current.set(id, request);
      try {
        const report = await apiRef.current<AppsReport>(`${appsBase(id)}`);
        if (latestReport.current.get(id) !== request) return;
        fetched[id] = report;
        setReports(r => r[id] === report ? r : { ...r, [id]: report });
        setErrors(e => e[id] ? { ...e, [id]: "" } : e);
      } catch (e) {
        if (latestReport.current.get(id) !== request) return;
        setReports(r => r[id] && !r[id]!.stale ? { ...r, [id]: { ...r[id]!, stale: true } } : r);
        const msg = errorText(e);
        setErrors(x => x[id] === msg ? x : { ...x, [id]: msg });
      }
    }));
    return fetched;
  }
  async function loadCatalogue(id: string, download = false) {
    if (!download && inFlightCatalogue.current.has(id)) return;
    const request = Symbol();
    inFlightCatalogue.current.set(id, request);
    try {
      const catalogue = await apiRef.current<AppsCatalogue>(`${appsBase(id)}/catalogue${download ? "/refresh" : ""}?include_logos=0`, download ? "POST" : "GET");
      if (inFlightCatalogue.current.get(id) !== request) return;
      setCatalogues(c => ({ ...c, [id]: { ...catalogue, sources: catalogue?.sources ?? [], entries: catalogue?.entries ?? [] } }));
      setCatalogueErrors(e => ({ ...e, [id]: "" }));
    } catch (e) {
      if (inFlightCatalogue.current.get(id) === request) setCatalogueErrors(x => ({ ...x, [id]: errorText(e) }));
    } finally {
      if (inFlightCatalogue.current.get(id) === request) inFlightCatalogue.current.delete(id);
    }
  }
  useEffect(() => {
    if (!active || !ids) return;
    void refresh();
    const fast = fastUntil > Date.now();
    const intervalMs = fast ? 3000 : sseConnected ? 60000 : 15000;
    const timer = window.setInterval(() => { if (document.visibilityState === "visible") void refresh(); }, intervalMs);
    const slow = fast ? window.setTimeout(() => setFastUntil(0), fastUntil - Date.now()) : 0;
    return () => { window.clearInterval(timer); window.clearTimeout(slow); };
  }, [active, ids, fastUntil, sseConnected]);
  useEffect(() => {
    if (!active || !ids || sseVersion === 0) return;
    if (document.visibilityState === "visible") void refresh();
  }, [sseVersion]);
  return { reports, errors, catalogues, catalogueErrors, refresh, loadCatalogue, soon: () => setFastUntil(Date.now() + 60000) };
}

// Start, Stop and Restart go straight to the cluster master; the record says which make sense now.
export async function powerApp(api: API, apps: Apps, clusterID: string, app: AppStatus, action: "start" | "stop" | "restart", onNotice: (text: string, operationID?: string) => void) {
  const operation = await sendApps(api, `${appBase(clusterID, app.application.id)}/power`, "POST", { action });
  apps.soon();
  onNotice(`${action === "start" ? "Start" : action === "stop" ? "Stop" : "Restart"} requested for ${app.application.settings.name}.`, operation);
}
export const backupHeldReason = "A backup or restore of the application is in progress; try again when it has finished.";
// Why the report does not say what runs now, which also pauses every change; empty when it does.
export const appsReportBlock = (report: Pick<AppsReport, "stale" | "unobserved"> | undefined, unavailable: boolean) =>
  unavailable || report?.stale ? "The cluster master is not reporting now."
    : report?.unobserved ? "Nex Core has just started and has not looked at its applications yet." : "";
// Why the application cannot be started, stopped or restarted now; empty when it can.
const appPowerBlock = (app: AppStatus, report: AppsReport, unavailable: boolean) =>
  appsReportBlock(report, unavailable) || (!report.orchestration ? report.detail || "Applications cannot be changed now."
    : moving(app) ? "It is migrating to another host." : "");
// Why it cannot be edited, updated or moved now: Core also refuses an application a backup or restore holds stopped.
export const appChangeBlock = (app: AppStatus, report: AppsReport, unavailable: boolean) =>
  appPowerBlock(app, report, unavailable) || (app.application.backup_hold ? backupHeldReason : "");
// A catalogue version may be the tag "latest", which is not a version to announce.
export const updateLabel = (version?: string) => version && version.trim().toLowerCase() !== "latest" ? `Update to ${version.trim()}` : "Update";
// Update sends the version the master offered, which Core refuses if the catalogue has moved on
// since; a newer image is fetched afresh under its tags.
export const updateBody = (app: AppStatus) => ({ expected_revision: app.application.revision,
  ...(app.update_images ? { refresh_images: true } : { catalogue_digest: app.update_digest }) });
export async function updateApp(api: API, apps: Apps, clusterID: string, app: AppStatus, onNotice: (text: string, operationID?: string) => void) {
  const operation = await sendApps(api, appBase(clusterID, app.application.id), "PATCH", updateBody(app));
  apps.soon();
  onNotice(`Update requested for ${app.application.settings.name}.`, operation);
}

// Each host measures its own copies (GET hosts/{id}/apps/usage). The console sums the readings.

export type AppContainerUsage = {
  stack: string; service: string; slot?: number; cpu_percent?: number | null; memory_used_bytes?: number | null; memory_limit_bytes?: number | null;
  net_rx_bytes_per_second?: number | null; net_tx_bytes_per_second?: number | null; disk_read_bytes_per_second?: number | null; disk_write_bytes_per_second?: number | null;
};
export type AppVolumeUsage = { stack: string; name: string; used_bytes: number; measured_at: string };
// A copy's last health check, reported by its host while that check had failed.
export type AppCheckOutput = { stack: string; task: string; at: string; exit_code: number; output: string };
export type AppsUsage = { host_id?: string; observed_at: string; containers: AppContainerUsage[]; omitted?: number; volumes: AppVolumeUsage[]; error?: string; checks?: AppCheckOutput[] };
// The processes of one copy, from its host (GET hosts/{id}/apps/processes?task=).
export type AppProcess = { pid: number; uid: number; cpu_percent?: number | null; memory_bytes?: number | null; elapsed_seconds?: number | null; command: string };
export type AppProcesses = { host_id?: string; task: string; observed_at: string; processes: AppProcess[]; omitted?: number };
// What the console knows of one host's figures: its latest sample, or why there is none.
export type HostUsage = { usage: AppsUsage } | { problem: "stale" | "error"; message?: string };

// The stack an application runs as on the hosts (protocol Application.StackName).
export const appStack = (id: string) => `nex-${id.replace(/-/g, "").slice(0, 12)}`;

// Hosts that run, or may run, applications are asked; one that is not reporting is not asked and is named instead, so a missing host is never read as an idle one.
export function usageHosts(ids: string[], hosts: Host[]): { ask: string[]; problems: Record<string, HostUsage> } {
  const ask: string[] = [], problems: Record<string, HostUsage> = {};
  for (const id of new Set(ids)) {
    const host = hosts.find(h => h.id === id);
    if (!host || host.revoked || host.connection !== "fresh") problems[id] = { problem: "stale" };
    else ask.push(id);
  }
  return { ask, problems };
}

// A sum is unknown only when no copy reported the value; known values are never padded with zeros.
const total = (values: (number | null | undefined)[]) => {
  const known = values.filter((v): v is number => v != null);
  return known.length ? known.reduce((a, b) => a + b, 0) : null;
};
export type AppUsageRow = AppContainerUsage & { host_id: string };
export function appUsage(stack: string, hosts: Record<string, HostUsage>) {
  const reported = Object.entries(hosts).flatMap(([id, h]) => "usage" in h ? [[id, h.usage] as const] : []);
  const rows: AppUsageRow[] = reported.flatMap(([host_id, u]) => u.containers.filter(c => c.stack === stack).map(c => ({ ...c, host_id })))
    .sort((a, b) => a.service.localeCompare(b.service) || (a.slot ?? 0) - (b.slot ?? 0) || a.host_id.localeCompare(b.host_id));
  const volumes = reported.flatMap(([host_id, u]) => u.volumes.filter(v => v.stack === stack).map(v => ({ ...v, host_id })));
  return {
    rows, volumes,
    totals: {
      cpu: total(rows.map(r => r.cpu_percent)), memory: total(rows.map(r => r.memory_used_bytes)), limit: total(rows.map(r => r.memory_limit_bytes)),
      rx: total(rows.map(r => r.net_rx_bytes_per_second)), tx: total(rows.map(r => r.net_tx_bytes_per_second)),
      read: total(rows.map(r => r.disk_read_bytes_per_second)), write: total(rows.map(r => r.disk_write_bytes_per_second)),
      storage: total(volumes.map(v => v.used_bytes)),
    },
  };
}

// Each host keeps the history of the copies that ran on it; an application's is their sum, step by
// step. Hosts answer for slightly different moments, so each is aligned to the newest start.
export function mergeHistories(list: StatsHistory[]): StatsHistory | null {
  if (!list.length) return null;
  const base = list.reduce((a, h) => Date.parse(h.start) > Date.parse(a.start) ? h : a);
  const step = base.step_seconds * 1000, start = Date.parse(base.start);
  const length = Math.max(0, ...list.flatMap(h => h.series.map(s => s.values.length)));
  const series = new Map<string, StatsSeries>();
  for (const h of list) {
    const offset = Math.round((start - Date.parse(h.start)) / step);
    for (const s of h.series) {
      if (!series.has(s.key)) series.set(s.key, { ...s, values: Array(length).fill(null) });
      const into = series.get(s.key)!.values;
      for (let i = 0; i < length; i++) {
        const v = s.values[i + offset];
        if (v != null) into[i] = (into[i] ?? 0) + v;
      }
    }
  }
  return { ...base, host_id: undefined, series: [...series.values()] };
}

// useAppsUsage reads each host's latest figures every `every` ms while the page is visible. A host
// that fails is named, and its last figures are dropped rather than shown as current.
export function useAppsUsage(api: API, ids: string[], every: number): Record<string, HostUsage> {
  const [usage, setUsage] = useState<Record<string, HostUsage>>({});
  const apiRef = useRef(api);
  apiRef.current = api;
  const key = ids.join(",");
  useEffect(() => {
    let stopped = false, loading = false;
    const abort = new AbortController();
    async function load() {
      if (stopped || loading || document.visibilityState !== "visible") return;
      loading = true;
      const next: Record<string, HostUsage> = {};
      try {
        await Promise.all(ids.map(id => apiRef.current<AppsUsage>(`hosts/${encodeURIComponent(id)}/apps/usage`, "GET", undefined, undefined, undefined, abort.signal).then(
          u => { next[id] = u.error ? { problem: "error", message: u.error } : { usage: { ...u, containers: u?.containers ?? [], volumes: u?.volumes ?? [] } }; },
          e => { next[id] = { problem: (e as { status?: number })?.status === 409 && /offline|not reporting/i.test(errorText(e)) ? "stale" : "error", message: errorText(e) }; })));
        if (!stopped) setUsage(next);
      } finally {
        loading = false;
      }
    }
    setUsage({});
    void load();
    const timer = window.setInterval(() => void load(), every);
    return () => { stopped = true; abort.abort(); window.clearInterval(timer); };
  }, [key, every]);
  return usage;
}
