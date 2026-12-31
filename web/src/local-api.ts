// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import type { API } from "./types";

// The Nex Core host page talks only to its own host's /api/local/v1. This module owns the fetch wrapper
// (same-origin credentials, CSRF header, typed errors) and the polling hook; the shell owns the session.
export type Session = { username: string; csrf_token: string; idle_expires_in?: number; expires_in?: number };
export type Host = { hostname: string; host_id: string; controller: string; bridge: string; storage_dir: string; defaults: { cpus: number; memory_mib: number; disk_gib: number }; preflight: { ready: boolean; blockers: string[]; cpus: number; memory_mib: number; disk_gib: number } };
export type VM = { id: string; name: string; state: string; blocked_reason?: string; managed: boolean; power_allowed: boolean };
export type Operation = { id: string; vm_id: string; kind: string; status: string; stage: string; error?: string; controller_url?: string; controller_cert_sha256?: string; progress?: number };

// network: the host could not be reached at all (no HTTP answer). Otherwise status is the HTTP status and
// message is the server's own words. retryAfter is the Retry-After header in whole seconds, when sent.
export class ApiError extends Error {
  readonly status: number;
  readonly network: boolean;
  readonly retryAfter?: number;
  constructor(message: string, init: { status?: number; network?: boolean; retryAfter?: number }) {
    super(message);
    this.name = "ApiError";
    this.status = init.status ?? 0;
    this.network = init.network ?? false;
    this.retryAfter = init.retryAfter;
  }
}

export function retryAfterSeconds(header: string | null): number | undefined {
  const seconds = header && /^\d+$/.test(header.trim()) ? Number(header) : NaN;
  return Number.isFinite(seconds) ? seconds : undefined;
}

// A 401 on a call that carried a CSRF token means the session this page held has ended: onUnauthorized
// tells the shell and nothing else changes, so views and drafts survive for an in-place sign-in. A 401
// without a token (sign-in itself, or the first session probe) is an ordinary answer.
export function createApi(csrf: () => string, onUnauthorized: (error: ApiError) => void): API {
  return async function api<T>(path: string, method = "GET", body?: unknown, _progress?: unknown, _register?: unknown, signal?: AbortSignal): Promise<T> {
    const token = csrf();
    let response: Response;
    try {
      response = await fetch(`/api/local/v1/${path}`, { method, credentials: "same-origin", signal, headers: { "Content-Type": "application/json", ...(token ? { "X-CSRF-Token": token } : {}) }, body: body === undefined ? undefined : JSON.stringify(body) });
    } catch (cause) {
      if (cause instanceof DOMException && cause.name === "AbortError") throw cause;
      throw new ApiError("This host did not answer.", { network: true });
    }
    if (!response.ok) {
      const detail = await response.json().catch(() => ({}));
      const error = new ApiError(detail.error || `Request failed (${response.status}).`, { status: response.status, retryAfter: retryAfterSeconds(response.headers.get("Retry-After")) });
      if (response.status === 401 && token) onUnauthorized(error);
      throw error;
    }
    return response.status === 204 ? undefined as T : response.json();
  } as API;
}

// Runs task now and then every intervalMs while enabled. Runs never overlap, and the latest task closure
// is always the one called, so callers pass an inline function.
export function usePolling(task: () => Promise<unknown>, intervalMs: number, enabled: boolean): void {
  const latest = useRef(task);
  latest.current = task;
  useEffect(() => {
    if (!enabled) return;
    let active = true, running = false;
    const tick = async () => {
      if (!active || running) return;
      running = true;
      try { await latest.current(); } catch { /* the task reports its own failure */ } finally { running = false; }
    };
    void tick();
    const timer = window.setInterval(tick, intervalMs);
    return () => { active = false; window.clearInterval(timer); };
  }, [enabled, intervalMs]);
}

// Keep-alive. GET polling never renews the session, so a page the operator is watching asks the host to.
// Policy: at most one refresh per five minutes, made when the operator gave pointer or key input since the
// last one, or when the tab is visible and something the host reports (a deploy, an update) is running.
// A page left alone with nothing running expires after the host's 30 idle minutes. Three minutes before
// that the page offers Stay signed in. A 404 or 405 (an older image) stops the keep-alive for this page
// load; it is not session loss.
export const KEEPALIVE_INTERVAL_MS = 5 * 60_000;
export const KEEPALIVE_WARN_MS = 3 * 60_000;
const DEFAULT_IDLE_SECONDS = 30 * 60;

// Milliseconds left on a session reply: the sooner of the idle and absolute limits, undefined if the reply
// carried neither (a sign-in reply).
export function sessionRemainingMs(s: Pick<Session, "idle_expires_in" | "expires_in">): number | undefined {
  const left = [s.idle_expires_in, s.expires_in].filter((n): n is number => typeof n === "number" && Number.isFinite(n));
  return left.length ? Math.max(0, Math.min(...left)) * 1000 : undefined;
}

export function keepAliveDue(a: { now: number; lastCall: number; input: boolean; watching: boolean; visible: boolean }): boolean {
  if (a.now - a.lastCall < KEEPALIVE_INTERVAL_MS) return false;
  return a.input || (a.watching && a.visible);
}

export const keepAliveWarning = (remainingMs: number | undefined): boolean => remainingMs !== undefined && remainingMs > 0 && remainingMs <= KEEPALIVE_WARN_MS;

// The Updates screen reports here while the host says an update operation is running.
let updateRunning = false;
const updateListeners = new Set<() => void>();
export function reportUpdateRunning(running: boolean): void {
  if (updateRunning === running) return;
  updateRunning = running;
  updateListeners.forEach(l => l());
}
export const useUpdateRunning = (): boolean => useSyncExternalStore(l => { updateListeners.add(l); return () => { updateListeners.delete(l); }; }, () => updateRunning);

// Drives the policy for one signed-in session. `watching` is true while a host-reported deploy or update
// is running. `warn` is true in the three minutes before idle expiry; stay() renews at once and resolves true
// only when the host really renewed the session (false: an older image without refresh, or a renewal already
// failing; it rejects when this host cannot be reached or answers an error).
export function useKeepAlive(api: API, session: Session | null, active: boolean, watching: boolean): { warn: boolean; stay: () => Promise<boolean> } {
  const [warn, setWarn] = useState(false);
  const state = useRef({ deadline: 0, lastCall: 0, input: false, stopped: false, inflight: null as Promise<boolean> | null });
  const latest = useRef({ api, active, watching });
  latest.current = { api, active, watching };

  // A new session object is a fresh read (probe) or sign-in: take its remaining time from now.
  useEffect(() => {
    if (!session) return;
    const st = state.current, now = Date.now(), left = sessionRemainingMs(session);
    st.deadline = now + (left ?? DEFAULT_IDLE_SECONDS * 1000);
    st.lastCall = left === undefined ? now : 0; // a sign-in just renewed; a probe says nothing about it
    st.input = false;
  }, [session]);

  const call = useCallback((force: boolean): Promise<boolean> => {
    const st = state.current;
    if (st.stopped) return Promise.resolve(false);
    if (st.inflight) return st.inflight;
    const before = st.lastCall, input = st.input;
    st.lastCall = Date.now(); st.input = false;
    const run = (async () => {
      try {
        const reply = await latest.current.api<Session>("session/refresh", "POST", {});
        st.deadline = Date.now() + (sessionRemainingMs(reply) ?? DEFAULT_IDLE_SECONDS * 1000);
        setWarn(false);
        return true;
      } catch (e) {
        if (e instanceof ApiError && (e.status === 404 || e.status === 405)) { st.stopped = true; setWarn(false); return false; }
        if (e instanceof ApiError && e.network) {
          st.lastCall = before; // unreachable: try again next tick
          st.input ||= input; // retain both the attempted input and any received in flight
        }
        if (force) throw e;
        return false;
      }
    })();
    st.inflight = run;
    return run.finally(() => { st.inflight = null; });
  }, []);

  useEffect(() => {
    if (!active || !session) { setWarn(false); return; }
    const mark = () => { state.current.input = true; };
    const events = ["pointerdown", "wheel", "keydown"] as const;
    events.forEach(n => window.addEventListener(n, mark, { passive: true, capture: true }));
    const tick = () => {
      const st = state.current;
      if (st.stopped) { setWarn(false); return; }
      if (keepAliveDue({ now: Date.now(), lastCall: st.lastCall, input: st.input, watching: latest.current.watching, visible: document.visibilityState === "visible" })) void call(false);
      else setWarn(keepAliveWarning(st.deadline - Date.now()));
    };
    tick();
    const timer = window.setInterval(tick, 5000);
    return () => { events.forEach(n => window.removeEventListener(n, mark, { capture: true })); window.clearInterval(timer); };
  }, [active, session, call]);

  return { warn, stay: () => call(true) };
}
