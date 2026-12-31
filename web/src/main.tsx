// SPDX-License-Identifier: AGPL-3.0-only
import "@mantine/core/styles.css";
import "@mantine/charts/styles.css";
import "./controller-ui/shell.css";

import {
  startTransition,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { createRoot } from "react-dom/client";
import { MantineProvider } from "@mantine/core";
import { setNonce } from "get-nonce";
import type { VM } from "./managed";
import { attachPaginationMeta, emptyInventory, loadFullHosts, mergeSummaryHosts, readInventory } from "./inventory-data";
import { dropSucceededDrafts } from "./vm-draft";
import { capitalize, taskTitle, statusLabel, sentence } from "./labels";
import { convergenceRunningCount } from "./cluster-convergence";
import { dismissTasks, readDismissedTasks, taskCounts, newFailures, readPreference, writePreference, unfinished } from "./dock";
import { scopedAttention, attentionTasks } from "./overview-model";
import type { Upload } from "./shell-types";
import { LazyControllerConsole, LazyScreen } from "./lazy-screens";
import { useApps } from "./apps-model";
import { watchHashRoute } from "./app-files-model";
import { canonicalControllerPath, parseControllerRoute } from "./controller-ui/routes";
import { vmOperationBlocker } from "./vm-operations";
import type { ShellContext } from "./shell-types";
import type { ToastTone } from "./controller-ui/page-types";
import { rememberSignedIn, signedInBefore } from "./session";
import { forgetHeld, shownInSetup } from "./backup-held";
import { PermissionsContext, allows, canDeleteSite, clusterPlace, sessionAccess, refusal, vmAllows } from "./access";
import { applyTheme, resolvedTheme, themeKey, watchSystemTheme } from "./theme";
import type { API, Data, Operation, Permission, Session } from "./types";
import { nexCssVariablesResolver, nexTheme } from "./controller-ui/theme";
import { ConnectingView, LoginView, type ManagementDialogKind } from "./controller-ui/pages/AuthViews";

declare const __NEX_DEMO__: boolean;

const styleNonce = document.querySelector<HTMLScriptElement>('script[src="/app.js"]')?.nonce ?? "";
const getStyleNonce = () => styleNonce;
// Drawers and dialogs use the scroll-lock library's shared style nonce.
if (styleNonce) setNonce(styleNonce);

// The read-only demo can be served over plain HTTP on a local network.
if (__NEX_DEMO__ && typeof crypto.randomUUID !== "function") {
  crypto.randomUUID = () => {
    const bytes = crypto.getRandomValues(new Uint8Array(16));
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  };
}

export type { API, Audit, Check, Data, Host, Operation, Cluster, Site } from "./types";

// A VM has two CD drives: the install drive and the driver disc drive beside it. Media requests
// name the drive; "install" is also what every request sent before the second drive existed, so
// it is left out of the body and stays byte-identical to those requests.
type Drive = "install" | "drivers";
const driveLabels: Record<Drive, string> = { install: "Install media", drivers: "Driver disc" };
type GuestDrives = { media?: string; drivers_media?: string };
const recordedMedia = (vm: VM | undefined, drive: Drive) => (drive === "drivers" ? vm?.spec?.drivers_media_id : vm?.spec?.media_id) || "";
const observedMedia = (vm: VM | undefined, drive: Drive) => (vm?.guest as GuestDrives | null | undefined)?.[drive === "drivers" ? "drivers_media" : "media"];
const vmMediaApplied = (vm: VM | undefined, drive: Drive, mediaID: string) =>
  Boolean(vm?.spec) && recordedMedia(vm, drive) === mediaID && !(mediaID && observedMedia(vm, drive) === "empty");

applyTheme(readPreference(themeKey));

export function App() {
  const [session, setSession] = useState<Session | null>();
  const access = sessionAccess(session);
  useEffect(() => { if (!session) forgetHeld(); }, [session]);
  const [permissions, setPermissions] = useState<Permission[]>([]);
  const [data, setData] = useState<Data>(emptyInventory);
  const [route, setRoute] = useState(location.hash.slice(1) || "/");
  const [error, setError] = useState("");
  const [actionError, setActionErrorText] = useState("");
  const [actionErrorOp, setActionErrorOp] = useState("");
  const setActionError = (text: string, operationID = "") => { setActionErrorText(text); setActionErrorOp(operationID); };
  const [notice, setNoticeText] = useState("");
  const [noticeOp, setNoticeOp] = useState("");
  const [noticeTone, setNoticeTone] = useState<ToastTone>("info");
  const noticeRoute = useRef("");
  // done replaces the notice when its task succeeds; without it the notice just goes.
  const noticeDone = useRef("");
  const setNotice = (text: string, operationID = "", done = "", tone: ToastTone = "info") => { noticeRoute.current = text ? (location.hash.slice(1) || "/") : ""; noticeDone.current = done; setNoticeText(text); setNoticeOp(operationID); setNoticeTone(tone); };
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const snapshotRequests = useRef<Record<string, string>>({});
  const recheckRequests = useRef<Record<string, string>>({});
  const [colorScheme, setColorScheme] = useState(() => resolvedTheme(readPreference(themeKey)));
  useEffect(() => watchSystemTheme(() => {
    applyTheme("");
    setColorScheme(resolvedTheme(""));
  }), []);
  const [dismissedTasks, setDismissedTasks] = useState(readDismissedTasks);
  const [clearedOperations, setClearedOperations] = useState<{ operations: Data["operations"]; clusters: string[] }>();
  const [form, setForm] = useState<ManagementDialogKind | null>(null);
  const [targetID, setTargetID] = useState("");
  const wasDown = useRef(false);
  const refreshRequests = useRef<Record<string, string>>({});
  const generation = useRef(0);
  const reloadOrdinal = useRef(0);
  const minimumOrdinal = useRef(0);
  const [writeAt, setWriteAt] = useState<number>();
  const previousRoute = useRef(route);
  const dataRef = useRef<Data>(emptyInventory);
  dataRef.current = data;
  const etagCache = useRef(new Map<string, { etag: string; data: unknown }>());
  const [sseConnected, setSSEConnected] = useState(false);
  const [sseVersion, setSSEVersion] = useState(0);
  const [appsSSEVersion, setAppsSSEVersion] = useState(0);
  const startupBootstrapped = useRef(false);
  const fullHostsInFlight = useRef(new Map<string, { version: number; promise: Promise<void> }>());
  const apiRef = useRef<API>(null as unknown as API);
  const inventoryPainted = useRef(false);
  const previousOperations = useRef<Operation[]>([]);
  const [upload, setUpload] = useState<Upload | null>(null);
  const [mediaNote, setMediaNote] = useState("");
  const [mediaChange, setMediaChange] = useState<{ vmID: string; action: "insert" | "eject"; drive: Drive; mediaID: string; operation: Operation } | null>(null);
  const [mediaBusy, setMediaBusy] = useState(false);
  const uploadRequest = useRef<XMLHttpRequest | null>(null);
  const uploadCancelled = useRef(false);
  const uploadClear = useRef(0);
  const uploadSample = useRef({ at: 0, loaded: 0, rate: 0 });

  const [, search = ""] = route.split("?");
  const apps = useApps(api, data.clusters.filter(c => allows(access, "app.read", clusterPlace(data, c.id))), Boolean(session), appsSSEVersion, sseConnected);

  async function api<T>(
    path: string,
    method = "GET",
    body?: unknown,
    progress?: (loaded: number, total: number) => void,
    register?: (xhr: XMLHttpRequest) => void,
    signal?: AbortSignal,
  ): Promise<T> {
    const requestGeneration = generation.current;
    const isConditionalGet = method === "GET" && body === undefined;
    const cached = isConditionalGet ? etagCache.current.get(path) : undefined;
    const response = body instanceof Blob ? await new Promise<Response>((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open(method, `/api/v1/${path}`);
      xhr.setRequestHeader("Content-Type", "application/octet-stream");
      if (session?.csrf_token) xhr.setRequestHeader("X-CSRF-Token", session.csrf_token);
      register?.(xhr);
      xhr.upload.onprogress = e => { if (e.lengthComputable) progress?.(e.loaded, e.total); };
      xhr.onerror = () => reject(new Error("Upload connection lost. Check the ISO library and retry with the same file and destination."));
      xhr.onabort = () => reject(new Error("Upload interrupted. Check the ISO library before retrying."));
      xhr.onload = () => resolve(new Response(xhr.responseText, { status: xhr.status }));
      xhr.send(body);
    }) : await fetch(`/api/v1/${path}`, {
      method,
      credentials: "same-origin",
      headers: {
        ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
        ...(cached ? { "If-None-Match": cached.etag } : {}),
        ...(method !== "GET" && session?.csrf_token
          ? { "X-CSRF-Token": session.csrf_token }
          : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal,
    });
    if (response.status === 304 && cached) {
      if (requestGeneration !== generation.current)
        throw new Error("Session changed. Sign in and retry the action.");
      return cached.data as T;
    }
    if (response.status === 401 && requestGeneration === generation.current) {
      generation.current++;
      setUpload(null);
      rememberSignedIn(false);
      etagCache.current.clear();
      setSession(null);
      setForm(null);
      inventoryPainted.current = false;
      setData(emptyInventory);
      setLoading(true);
    }
    if (!response.ok) {
      let message = `Request failed (${response.status}).`;
      let hostID: string | undefined;
      let retryable = false;
      let hostError: string | undefined;
      let siteName: string | undefined;
      let hostname: string | undefined;
      try {
        const failure = await response.json();
        message = failure.error || message;
        hostID = failure.host_id || undefined;
        retryable = failure.retryable === true;
        hostError = failure.host_error || undefined;
        siteName = failure.site_name || undefined;
        hostname = failure.hostname || undefined;
      } catch {}
      throw Object.assign(new Error(message), { status: response.status, host_id: hostID, retryable, host_error: hostError, site_name: siteName, hostname });
    }
    const result = response.status === 204 ? (undefined as T) : await response.json();
    if (requestGeneration !== generation.current)
      throw new Error("Session changed. Sign in and retry the action.");
    if (result && typeof result === "object") {
      const hasMoreRaw = response.headers.get("X-Has-More");
      const nextCursor = response.headers.get("X-Next-Cursor") || undefined;
      const opsHasMoreRaw = response.headers.get("X-Operations-Has-More");
      const opsNextCursor = response.headers.get("X-Operations-Next-Cursor") || undefined;
      if (hasMoreRaw !== null || nextCursor || opsHasMoreRaw !== null || opsNextCursor) {
        attachPaginationMeta(result, {
          hasMore: hasMoreRaw !== null ? hasMoreRaw === "true" : undefined,
          nextCursor,
          operationsHasMore: opsHasMoreRaw !== null ? opsHasMoreRaw === "true" : undefined,
          operationsNextCursor: opsNextCursor,
        });
      }
    }
    if (isConditionalGet) {
      const etag = response.headers.get("ETag");
      if (etag) {
        if (etagCache.current.size >= 200) {
          const firstKey = etagCache.current.keys().next().value;
          if (firstKey !== undefined) etagCache.current.delete(firstKey);
        }
        etagCache.current.set(path, { etag, data: result });
      }
    }
    if (method !== "GET") {
      const reply = result as { id?: string; actor?: string; request_id?: string; operation_id?: string; operation?: { id?: string } } | undefined;
      const task = reply?.operation?.id || reply?.operation_id || (reply?.actor !== undefined && reply?.request_id !== undefined ? reply.id : undefined);
      if (task) void follow(task);
      // Some POSTs are reads, including file browsing, form previews and log streams.
      if (session && path !== "session" && (task || method !== "POST" ||
          !/(?:^|[/-])(?:preview|preflight|discover|probe|describe|backup-point|files|console|logs\/follow)(?:[?]|$)/.test(path))) {
        setWriteAt(reloadOrdinal.current);
        refreshDetails();
      }
    }
    return result;
  }

  function cancelUpload() {
    uploadCancelled.current = true;
    uploadRequest.current?.abort();
  }

  async function startIsoUpload<T>(path: string, file: File): Promise<T> {
    if (uploadRequest.current || upload?.state === "uploading") {
      throw new Error("Another ISO upload is already in progress.");
    }
    const uploadGeneration = generation.current;
    clearTimeout(uploadClear.current);
    uploadCancelled.current = false;
    uploadSample.current = { at: performance.now(), loaded: 0, rate: 0 };
    setUpload({ name: file.name, storage_id: new URLSearchParams(path.split("?")[1]).get("storage_id") || "", loaded: 0, total: file.size, percent: 0, rate: 0, state: "uploading", message: "", actor: session?.username || "", updated_at: new Date().toISOString() });
    const settle = (patch: Partial<Upload>) => {
      uploadRequest.current = null;
      if (uploadGeneration !== generation.current) return;
      setUpload(current => current && { ...current, rate: 0, updated_at: new Date().toISOString(), ...patch });
      uploadClear.current = window.setTimeout(() => setUpload(null), 8000);
    };
    try {
      const result = await api<T>(path, "POST", file, (loaded, total) => {
        if (uploadGeneration !== generation.current) return;
        const now = performance.now();
        const previous = uploadSample.current;
        const elapsed = now - previous.at;
        if (elapsed >= 400) {
          const instant = (loaded - previous.loaded) / (elapsed / 1000);
          uploadSample.current = { at: now, loaded, rate: previous.rate ? previous.rate * 0.6 + instant * 0.4 : instant };
          setUpload(current => current && { ...current, loaded, total, percent: total ? Math.round((loaded / total) * 100) : 0, rate: uploadSample.current.rate, updated_at: new Date().toISOString() });
        }
      }, xhr => { uploadRequest.current = xhr; });
      settle({ state: "succeeded", percent: 100, loaded: file.size });
      return result;
    } catch (e) {
      if (uploadCancelled.current) {
        settle({ state: "cancelled" });
        throw Object.assign(new Error("Upload cancelled."), { cancelled: true });
      }
      settle({ state: "failed", message: (e as Error).message });
      throw e;
    }
  }

  async function openConsole(id: string) {
    const ticket = await api<{ websocket: string }>(`vms/${encodeURIComponent(id)}/console`, "POST", {});
    return `wss://${location.host}${ticket.websocket}`;
  }

  async function openHostConsole(id: string) {
    const ticket = await api<{ websocket: string }>(`hosts/${encodeURIComponent(id)}/console`, "POST", {});
    return `wss://${location.host}${ticket.websocket}`;
  }

  const mediaRequest = useRef<Record<string, string>>({});
  useEffect(() => {
    if (!mediaChange) return;
    const task = data.operations.find(o => o.id === mediaChange.operation.id) || mediaChange.operation;
    const target = data.vms.find(v => v.id === mediaChange.vmID);
    if (task.status === "failed" || task.status === "needs_attention") {
      if (task !== mediaChange.operation) setMediaChange({ ...mediaChange, operation: task });
    } else if (task.status === "succeeded" || vmMediaApplied(target, mediaChange.drive, mediaChange.mediaID)) {
      setMediaChange(null);
    }
  }, [mediaChange, data.operations, data.vms]);

  async function changeVMMedia(vmID: string, action: "insert" | "eject", drive: Drive, mediaID?: string) {
    setMediaBusy(true);
    setMediaNote("");
    setMediaChange(null);
    const key = `${vmID}/${drive}/${action}`;
    mediaRequest.current[key] ??= crypto.randomUUID();
    try {
      const { operation } = await api<{ operation: Operation }>(`vms/${encodeURIComponent(vmID)}/media`, "POST", {
        request_id: mediaRequest.current[key],
        action,
        ...(drive === "drivers" ? { drive } : {}),
        ...(action === "insert" ? { media_id: mediaID } : {}),
      });
      delete mediaRequest.current[key];
      setMediaChange({ vmID, action, drive, mediaID: mediaID || "", operation });
      await reload();
    } catch (e) {
      setMediaNote((e as Error).message);
    } finally {
      setMediaBusy(false);
    }
  }

  function vmMediaNote(target: VM) {
    if (mediaNote) return mediaNote;
    if (mediaChange?.vmID !== target.id) return "";
    const task = data.operations.find(o => o.id === mediaChange.operation.id) || mediaChange.operation;
    const what = driveLabels[mediaChange.drive].toLowerCase();
    if (task.status === "failed" || task.status === "needs_attention") {
      return task.error || `The ${what} change did not complete. Check Tasks.`;
    }
    if (task.status !== "succeeded" && !vmMediaApplied(target, mediaChange.drive, mediaChange.mediaID)) {
      return mediaChange.action === "insert" ? `Inserting the ${what}…` : `Ejecting the ${what}…`;
    }
    return "";
  }

  function vmMediaControls(target: VM) {
    const options = data.media.filter(m => m.host_id === target.host_id && m.cluster_id === target.cluster_id && m.status === "succeeded").map(m => ({ id: m.id, name: m.name }));
    const drives: Drive[] = ["install", "drivers"];
    const entries = drives.map(drive => {
      const recorded = recordedMedia(target, drive);
      const recordedName = data.media.find(m => m.id === recorded)?.name;
      const ejectedInGuest = Boolean(recorded) && observedMedia(target, drive) === "empty";
      return {
        drive,
        label: driveLabels[drive],
        currentID: recorded || undefined,
        currentName: ejectedInGuest ? `${recordedName || "ISO"} (ejected in the VM)` : recordedName,
        onInsert: (id: string) => void changeVMMedia(target.id, "insert", drive, id),
        onEject: () => void changeVMMedia(target.id, "eject", drive),
      };
    });
    if (!vmAllows(access, "vm.media", clusterPlace(data, target.cluster_id), target.protected)) {
      return { drives: entries.map(entry => ({ ...entry, onInsert: () => {}, onEject: () => {} })), options: [] as { id: string; name: string }[], busy: true, note: refusal("change this VM's media") };
    }
    const ejectedInGuest = entries.some(entry => entry.currentName?.endsWith("(ejected in the VM)"));
    return {
      drives: entries,
      options,
      busy: mediaBusy,
      note: vmMediaNote(target) || (ejectedInGuest ? "The VM ejected the disc. Insert it again to reconnect it." : ""),
    };
  }

  const followed = useRef(new Map<string, number>());
  const following = useRef<number | null>(null);
  async function follow(task: string) {
    const current = generation.current;
    const until = Date.now() + 60000;
    if (following.current === current) {
      followed.current.set(task, until);
      return;
    }
    followed.current = new Map([[task, until]]);
    following.current = current;
    try {
      while (followed.current.size) {
        await new Promise(resolve => setTimeout(resolve, 1000));
        if (current !== generation.current) return;
        const now = Date.now();
        for (const [id, expiry] of followed.current) if (now > expiry) followed.current.delete(id);
        if (!followed.current.size || document.visibilityState !== "visible") continue;
        const stop = Math.max(...followed.current.values()) - Date.now();
        let timer = 0;
        const deadline = new Promise(resolve => { timer = window.setTimeout(resolve, Math.max(stop, 0)); });
        await Promise.race([reload(true), deadline]);
        clearTimeout(timer);
        for (const id of followed.current.keys()) {
          const op = previousOperations.current.find(o => o.id === id);
          if (op && !unfinished.has(op.status)) followed.current.delete(id);
        }
      }
    } finally {
      if (following.current === current) following.current = null;
    }
  }

  function refreshDetails() {
    setSSEVersion(v => v + 1);
    setAppsSSEVersion(v => v + 1);
  }

  function applyNextInventory(next: Data) {
    if (next !== dataRef.current) {
      const failures = newFailures(previousOperations.current, next.operations).filter(o => !shownInSetup.has(o.id));
      const hostnameOf = (o: Operation) => next.hosts.find((h) => h.id === o.host_id)?.hostname || o.host_id;
      if (failures.length === 1) {
        const o = failures[0];
        const verb = o.status === "failed" ? "failed" : "needs attention";
        const where = o.vm_id || o.app_name ? "" : ` on ${hostnameOf(o)}`;
        // The toast shows the first line as its title.
        setActionError(`${taskTitle(o, [...next.vms, ...dataRef.current.vms])}${where} ${verb}.\n${capitalize(o.error ?? "")}`.trim(), o.id);
      } else if (failures.length > 1) {
        setActionError(`${failures.length} tasks failed or need attention. Open Activity for details.`);
      }
      if (inventoryPainted.current && next.operations.some(op => !unfinished.has(op.status) &&
          !previousOperations.current.some(old => old.id === op.id && old.status === op.status))) {
        refreshDetails();
      }
      previousOperations.current = next.operations;
      const applyInventory = () => {
        // Full host details may have arrived since the summary request began.
        setData(prev => ({ ...next, hosts: mergeSummaryHosts(next.hosts, prev.hosts) }));
        setError("");
      };
      if (!inventoryPainted.current) {
        inventoryPainted.current = true;
        applyInventory();
      } else {
        startTransition(applyInventory);
      }
    } else if (error) {
      setError("");
    }
    if (wasDown.current) setNotice("Reconnected to the Controller.");
    wasDown.current = false;
  }

  async function reload(background = false) {
    const current = generation.current;
    const ordinal = ++reloadOrdinal.current;
    // A slow background read can still paint while the next poll is in flight.
    // An explicit refresh supersedes every read started before it.
    if (!background) minimumOrdinal.current = ordinal;
    const isCurrent = () => current === generation.current && ordinal >= minimumOrdinal.current;
    try {
      const next = await readInventory(api, dataRef.current);
      if (isCurrent()) applyNextInventory(next);
    } catch (e) {
      if (isCurrent()) {
        wasDown.current = true;
        setError(sentence((e as Error).message) + " Inventory may be out of date. Retrying automatically.");
      }
    } finally {
      if (isCurrent()) {
        minimumOrdinal.current = ordinal;
        setLoading(false);
      }
    }
  }

  apiRef.current = api;
  const ensureFullHosts = useMemo(() => async (hostID?: string) => {
    const key = hostID || "*";
    const pending = fullHostsInFlight.current.get(key);
    if (pending?.version === sseVersion) return pending.promise;
    const current = generation.current;
    const req = loadFullHosts(apiRef.current, hostID)
      .then(full => {
        if (current !== generation.current || fullHostsInFlight.current.get(key)?.promise !== req || !full.length) return;
        const byID = new Map(full.map(h => [h.id, h]));
        setData(prev => {
          let changed = false;
          const hosts = prev.hosts.map(h => {
            const full = byID.get(h.id);
            if (!full || full.cluster_id !== h.cluster_id) return h;
            // A newer summary may have landed first. Keep it, and add the details it lacks.
            const overtaken = h.inventory && full.inventory &&
              Date.parse(full.inventory.observed_at) < Date.parse(h.inventory.observed_at);
            const replacement = overtaken ? mergeSummaryHosts([h], [full])[0] : full;
            if (replacement !== h) changed = true;
            return replacement;
          });
          return changed ? { ...prev, hosts } : prev;
        });
      })
      .catch(() => {})
      .finally(() => {
        if (fullHostsInFlight.current.get(key)?.promise === req) fullHostsInFlight.current.delete(key);
      });
    fullHostsInFlight.current.set(key, { version: sseVersion, promise: req });
    return req;
  }, [sseVersion]);

  useEffect(() => {
    if (!signedInBefore()) {
      setSession(null);
      return;
    }
    const current = generation.current;
    const sessionReq = api<Session>("session");
    const permsReq = api<Permission[]>("permissions").catch(() => null);
    const ordinal = reloadOrdinal.current;
    const invReq = readInventory(api, dataRef.current).catch(() => null);
    sessionReq
      .then(sess => {
        if (current !== generation.current) return;
        startupBootstrapped.current = true;
        setSession(sess);
        void permsReq.then(p => {
          if (current === generation.current && p) setPermissions(p);
        });
        void invReq.then(next => {
          if (current !== generation.current || ordinal !== reloadOrdinal.current) return;
          if (next) {
            applyNextInventory(next);
            setLoading(false);
          } else {
            void reload();
          }
        });
      })
      .catch((e) => {
        setSession(null);
        rememberSignedIn(false);
        if ((e as Error & { status?: number }).status !== 401) setError((e as Error).message);
      });
  }, []);

  useEffect(() => {
    if (!session) return;
    if (startupBootstrapped.current && permissions.length > 0) return;
    api<Permission[]>("permissions").then(setPermissions, () => setPermissions([]));
  }, [session?.username]);

  useEffect(() => {
    if (!session || typeof EventSource === "undefined") {
      setSSEConnected(false);
      return;
    }
    const source = new EventSource("/api/v1/events");
    let debounce = 0;
    let lastReloadAt = 0;
    let pendingAudit = false;
    let pendingApps = false;
    const onReady = () => setSSEConnected(true);
    const flush = () => {
      debounce = 0;
      lastReloadAt = Date.now();
      const bumpAudit = pendingAudit;
      const bumpApps = pendingApps;
      pendingAudit = false;
      pendingApps = false;
      if (bumpAudit) setSSEVersion(v => v + 1);
      if (bumpApps) setAppsSSEVersion(v => v + 1);
      if (document.visibilityState === "visible") void reload(true);
    };
    const onChange = (ev: MessageEvent) => {
      setSSEConnected(true);
      try {
        const parsed = JSON.parse(String(ev.data || "{}")) as { topics?: string[] };
        const topics = Array.isArray(parsed.topics) ? parsed.topics : [];
        if (!topics.length || topics.includes("audit") || topics.includes("operations")) pendingAudit = true;
        if (!topics.length || topics.includes("apps") || topics.includes("operations")) pendingApps = true;
      } catch {
        pendingAudit = true;
        pendingApps = true;
      }
      if (debounce) return;
      const wait = Math.max(200, 1500 - (Date.now() - lastReloadAt));
      debounce = window.setTimeout(flush, wait);
    };
    source.addEventListener("ready", onReady);
    source.addEventListener("change", onChange as EventListener);
    source.onopen = onReady;
    source.onerror = () => setSSEConnected(false);
    return () => {
      window.clearTimeout(debounce);
      source.close();
      setSSEConnected(false);
    };
  }, [session?.username]);

  useEffect(() => {
    if (!session) return;
    if (startupBootstrapped.current) {
      startupBootstrapped.current = false;
    } else {
      void reload();
    }
    const refresh = () => {
      if (document.visibilityState !== "visible") return;
      refreshDetails();
      void reload();
    };
    const pollIntervalMs = sseConnected ? 60000 : 10000;
    const timer = setInterval(() => {
      if (document.visibilityState === "visible" && following.current === null) void reload(true);
    }, pollIntervalMs);
    document.addEventListener("visibilitychange", refresh);
    window.addEventListener("online", refresh);
    return () => {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", refresh);
      window.removeEventListener("online", refresh);
    };
  }, [session, sseConnected]);

  useEffect(() => {
    if (!session || !error) return;
    const timer = setInterval(() => { if (document.visibilityState === "visible") void reload(true); }, 5000);
    return () => clearInterval(timer);
  }, [session, error]);

  useEffect(() => {
    const navigated = route !== previousRoute.current;
    previousRoute.current = route;
    if (!session) return;
    // Many dialogs already await reload(). Only fill in a missing read after a write.
    if (navigated || writeAt === reloadOrdinal.current) void reload();
  }, [route, writeAt]);

  useEffect(() => {
    return watchHashRoute(nextRoute => {
      setRoute(nextRoute);
      refreshDetails();
      setForm(null);
      if (noticeRoute.current !== nextRoute) setNotice("");
      setMediaNote("");
      setMediaChange(null);
      setActionError("");
      refreshRequests.current = {};
    }, canonicalControllerPath);
  }, []);

  // Escape closes the newest result first. A dialog traps focus, so its close button cannot be tabbed to.
  // Registered before any dialog mounts: dialogs listen on the same target, which calls listeners in order.
  const toasts = useRef<{ dismiss: () => void }[]>([]);
  const toastError = Boolean(actionError && !form);
  // A console has one line for both results, and an error takes it.
  const toastNotice = Boolean(notice && !(actionError && parseControllerRoute(route).console));
  useEffect(() => trackToast(toastError, () => setActionError("")), [toastError, actionError]);
  useEffect(() => trackToast(toastNotice, () => setNotice("")), [toastNotice, notice]);
  function trackToast(shown: boolean, dismiss: () => void) {
    if (!shown) return;
    const toast = { dismiss };
    toasts.current.push(toast);
    return () => { toasts.current = toasts.current.filter(t => t !== toast); };
  }
  useEffect(() => {
    let closing = false;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || e.isComposing || (e.target as Element | null)?.closest?.(".terminal-screen, .console-screen")) return;
      if (!e.repeat) {
        const toast = toasts.current.at(-1);
        closing = Boolean(toast);
        toast?.dismiss();
      }
      if (closing) { e.preventDefault(); e.stopImmediatePropagation(); }
    };
    window.addEventListener("keydown", onKey, { capture: true });
    return () => window.removeEventListener("keydown", onKey, { capture: true });
  }, []);

  useEffect(() => dropSucceededDrafts(data.operations.filter(o => o.kind === "vm-create")), [data.operations]);
  useEffect(() => {
    const op = noticeOp && data.operations.find(o => o.id === noticeOp && !(noticeDone.current ? unfinished.has(o.status) : o.status === "queued" || o.status === "dispatched"));
    if (op) setNotice(op.status === "succeeded" ? noticeDone.current : "");
  }, [data.operations, noticeOp]);
  useEffect(() => {
    if (actionErrorOp && data.operations.some(o => o.id === actionErrorOp && o.status === "succeeded")) setActionError("");
  }, [data.operations, actionErrorOp]);

  async function action(run: () => Promise<void>) {
    setBusy(true);
    setActionError("");
    setNotice("");
    try {
      await run();
    } catch (e) {
      setActionError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function toggleTheme() {
    const next = colorScheme === "dark" ? "light" : "dark";
    setColorScheme(next);
    writePreference(themeKey, next);
    applyTheme(next);
  }

  function signOut() {
    return action(async () => {
      await api("session", "DELETE");
      generation.current++;
      setUpload(null);
      etagCache.current.clear();
      rememberSignedIn(false);
      setSession(null);
      setForm(null);
      inventoryPainted.current = false;
      setData(emptyInventory);
      setLoading(true);
    });
  }

  function canOpenForm(next: ManagementDialogKind, id: string): boolean {
    if (next === "site") return allows(access, "site.manage", {});
    if (next === "enroll") {
      return id
        ? data.sites.some(s => s.id === id) && allows(access, "host.enroll", { site_id: id })
        : allows(access, "host.enroll");
    }
    if (!id) return false;
    if (next === "delete-site") return data.sites.some(s => s.id === id) && canDeleteSite(access, id);
    const isCluster = next === "move" || next === "remove-cluster";
    const host = data.hosts.find(h => h.id === id);
    if (!isCluster && (!host || (next === "revoke") === !!host.revoked || (next === "remove" && data.hosts.some(h => h.id !== id && h.cluster_id === host.cluster_id)))) return false;
    const owner = data.clusters.find(c => c.id === (isCluster ? id : host?.cluster_id));
    if (!owner) return false;
    const permission = next === "move" ? "cluster.configure" : next === "remove-cluster" ? "cluster.delete" : next === "reenroll" ? "host.enroll" : "host.remove";
    return allows(access, permission, clusterPlace(data, owner.id));
  }

  function open(next: ManagementDialogKind, id = "") {
    if (busy || !canOpenForm(next, id)) return;
    setForm(next);
    setTargetID(id);
    setActionError("");
  }

  function refreshInventory(hostID: string) {
    void action(async () => {
      refreshRequests.current[hostID] ??= crypto.randomUUID();
      const op = await api<Operation>(`hosts/${hostID}/operations`, "POST", { kind: "refresh-inventory", request_id: refreshRequests.current[hostID] });
      delete refreshRequests.current[hostID];
      setNotice(`Inventory refresh ${statusLabel(op.status).toLowerCase()}.`, op.id);
      await reload();
    });
  }

  function recheckStorage(storageID: string) {
    const target = data.storage.find(s => s.id === storageID);
    if (!target) return;
    void action(async () => {
      const body = { cluster_id: target.cluster_id, host_id: target.host_id, expected_generation: target.generation };
      const key = `${storageID}/${JSON.stringify(body)}`;
      recheckRequests.current[key] ??= crypto.randomUUID();
      await api(`storage/${encodeURIComponent(storageID)}/recheck`, "POST", { ...body, request_id: recheckRequests.current[key] });
      delete recheckRequests.current[key];
      await reload();
      setNotice(`Access recheck submitted for ${target.name}.`);
    });
  }

  async function requestSnapshot(vmID: string, name: string, description: string) {
    const target = data.vms.find(v => v.id === vmID);
    if (!target) throw new Error("The selected VM is no longer visible.");
    const blocked = vmOperationBlocker(target, "snapshot", data, Boolean(error));
    if (blocked) throw new Error(blocked);
    const body = { name: name || undefined, description: description || undefined };
    const key = JSON.stringify([vmID, body]);
    snapshotRequests.current[key] ??= crypto.randomUUID();
    const reply = await api<{ operation?: { id?: string } }>(`vms/${encodeURIComponent(vmID)}/snapshots`, "POST", { ...body, request_id: snapshotRequests.current[key] });
    delete snapshotRequests.current[key];
    return reply;
  }

  if (session === undefined) {
    return (
      <MantineProvider theme={nexTheme} cssVariablesResolver={nexCssVariablesResolver} forceColorScheme={colorScheme} getStyleNonce={getStyleNonce}>
        <ConnectingView />
      </MantineProvider>
    );
  }

  if (!session) {
    return (
      <MantineProvider theme={nexTheme} cssVariablesResolver={nexCssVariablesResolver} forceColorScheme={colorScheme} getStyleNonce={getStyleNonce}>
        <LoginView
          demo={__NEX_DEMO__}
          busy={busy}
          error={actionError || error}
          onSignIn={(username, password) =>
            action(async () => {
              await api<Session>("session", "POST", { username, password }).catch((e) => {
                throw (e as { status?: number }).status === 401 ? new Error("The username or password is incorrect.") : e;
              });
              const next = await api<Session>("session");
              rememberSignedIn(true);
              setSession(next);
            })
          }
        />
      </MantineProvider>
    );
  }

  const counts = taskCounts(data.operations);
  const running = counts.running + convergenceRunningCount(data.hosts, Boolean(error)) + (upload?.state === "uploading" ? 1 : 0);

  const ctx: ShellContext = {
    data, api, reload: () => reload(), session, upload, startIsoUpload, onCancelUpload: cancelUpload, access, busy, unavailable: Boolean(error), loading, onNotice: setNotice, openHostConsole, apps, dismissedTasks,
    ensureFullHosts, sseVersion,
    media: { controls: vmMediaControls, install: target => ({ busy: mediaBusy, note: vmMediaNote(target), onEject: () => void changeVMMedia(target.id, "eject", "install") }) },
    search,
    dialogs: {
      createSite: () => open("site"),
      addHost: siteID => open("enroll", siteID || ""),
      deleteSite: siteID => open("delete-site", siteID),
      moveCluster: clusterID => open("move", clusterID),
      removeCluster: clusterID => open("remove-cluster", clusterID),
      recheckStorage,
      refreshHost: refreshInventory,
      reenrollHost: hostID => open("reenroll", hostID),
      revokeHost: hostID => open("revoke", hostID),
      removeHost: hostID => open("remove", hostID),
    },
    vmOps: { snapshot: requestSnapshot },
  };

  const conditionsFor = (cluster: string) => scopedAttention(data, cluster, dismissedTasks,
    clearedOperations?.operations === data.operations ? clearedOperations.clusters : []);
  const dismissConditionTasks = (ids: string[]) => setDismissedTasks(dismissTasks(dismissedTasks, ids, data.operations));
  const clearConditions = (cluster: string) => {
    const hosts = cluster && cluster !== "*" ? data.hosts.filter(h => h.cluster_id === cluster) : data.hosts;
    dismissConditionTasks(attentionTasks(data, hosts).map(o => o.id));
    setClearedOperations(previous => ({ operations: data.operations,
      clusters: [...(previous?.operations === data.operations ? previous.clusters : []), cluster || "*"] }));
  };

  return (
    <MantineProvider theme={nexTheme} cssVariablesResolver={nexCssVariablesResolver} forceColorScheme={colorScheme} getStyleNonce={getStyleNonce}>
      <PermissionsContext.Provider value={permissions}>
        <LazyScreen>
          <LazyControllerConsole
            ctx={ctx}
            session={session}
                hash={route}
            permissions={permissions}
            colorScheme={colorScheme}
            onToggleTheme={toggleTheme}
            onSignOut={() => void signOut()}
            runningTasks={running}
            conditionsFor={conditionsFor}
            onDismissCondition={id => dismissConditionTasks([id])}
            onClearConditions={clearConditions}
            error={error}
            actionError={actionError}
            actionErrorOp={actionErrorOp}
            onDismissActionError={() => setActionError("")}
            notice={notice}
            noticeOp={noticeOp}
            noticeTone={noticeTone}
            onDismissNotice={() => setNotice("")}
            onRetry={() => void reload()}
            onAction={action}
            managementForm={form}
            managementTargetID={targetID}
            onCloseManagement={() => { setForm(null); setActionError(""); }}
            openVMConsole={openConsole}
          />
        </LazyScreen>
      </PermissionsContext.Provider>
    </MantineProvider>
  );
}

const rootEl = typeof document !== "undefined" ? document.getElementById("root") : null;
if (rootEl) createRoot(rootEl).render(<App />);
