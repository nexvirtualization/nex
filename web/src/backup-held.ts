// SPDX-License-Identifier: AGPL-3.0-only
// A lost reply may hide a successful action. Replay the exact body because Core deduplicates
// by request_id. Keep this tab's requests in memory by cluster, outside the Backups page,
// so visiting Tasks and returning can't cause a retry with a new ID.
import { signedInBefore } from "./session";
import { rid, type BackupRecoveryPoint, type RestoreNetworkMap, type RestorePreview } from "./backup-types";

export type RestoreDraft = { name: string; host: string; storage: string; vmID: string; networkMap: RestoreNetworkMap; preview?: RestorePreview };
type HeldBody = { request_id: string };

export type Held = {
  // Frozen request bodies by action key: present only while an action is in flight or its outcome is unknown.
  bodies: Record<string, HeldBody>;
  // The restore form behind an unsettled restore, and the point it targets, so the form can be reopened.
  drafts: Record<string, RestoreDraft>;
  points: Record<string, BackupRecoveryPoint>;
};

const store = new Map<string, Held>();

// forgetHeld drops every held request when the session ends, so the next account never inherits one.
// The Google setup outlives a refresh, which ends no session, so it goes only when the browser is signed out.
export function forgetHeld() {
  store.clear();
  if (!signedInBefore()) forgetGoogleSetups();
}

// How far a Google Drive setup has come, kept in this tab so closing the wizard or refreshing the page
// loses nothing. It never holds the Google app's file or secret; Core holds a sign-in that has started.
export type GoogleSetup = {
  step: "account" | "app" | "file" | "sign-in";
  account?: "personal" | "work";
  open: boolean;
  // Core has the sign-in under request_id.
  started: boolean;
  request_id: string;
  registration_request_id: string;
  repository_id: string;
  name: string;
  folder: string;
  // The account to sign in with again, when the repository is registered already.
  replacing?: string;
};

// Registrations an open setup window tells about itself, so the page shows no message of its own for them.
export const shownInSetup = new Set<string>();

const googlePrefix = "nex-google-setup/";

export function googleSetups(account: string, clusterID: string) {
  const key = `${googlePrefix}${account}/${clusterID}`;
  return {
    get(): GoogleSetup | undefined {
      try { return JSON.parse(sessionStorage.getItem(key) || "null") ?? undefined; } catch { return undefined; }
    },
    set(setup?: GoogleSetup) {
      try {
        if (setup) sessionStorage.setItem(key, JSON.stringify(setup));
        else sessionStorage.removeItem(key);
      } catch { /* storage unavailable: kept until the page is left */ }
    },
  };
}

function forgetGoogleSetups() {
  try {
    const keys = Array.from({ length: sessionStorage.length }, (_, i) => sessionStorage.key(i) ?? "");
    for (const key of keys) if (key.startsWith(googlePrefix)) sessionStorage.removeItem(key);
  } catch { /* storage unavailable */ }
}

export function heldFor(clusterID: string): Held {
  let held = store.get(clusterID);
  if (!held) store.set(clusterID, held = { bodies: {}, drafts: {}, points: {} });
  return held;
}

// A definitive refusal (4xx other than timeout and conflict) means Core did not accept the request.
export const isDefinitive = (error: unknown) => {
  const status = (error as { status?: number } | null)?.status;
  return typeof status === "number" && status >= 400 && status < 500 && status !== 408 && status !== 409;
};

export type HeldOutcome<T, B> = { reply: T; body: B } | { error: unknown; definitive: boolean };

// sendHeld sends the frozen body for key, creating it on first use. Success and a
// definitive refusal release it; anything else keeps it so the next call replays it.
export async function sendHeld<B extends HeldBody, T>(held: Held, key: string, prefix: string, make: (requestID: string) => B, send: (body: B) => Promise<T>): Promise<HeldOutcome<T, B>> {
  const body = (held.bodies[key] ??= make(rid(prefix))) as B;
  try {
    const reply = await send(body);
    delete held.bodies[key];
    return { reply, body };
  } catch (error) {
    const definitive = isDefinitive(error);
    if (definitive) delete held.bodies[key];
    return { error, definitive };
  }
}
