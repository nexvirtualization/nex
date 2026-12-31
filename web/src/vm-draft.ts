// SPDX-License-Identifier: AGPL-3.0-only
import type { API } from "./types";

// Core owns the VM and can reject creation after the wizard closes. Keep the request body
// (which contains no secrets) in this tab so only the matching failed operation can reopen
// the draft with "Edit and try again".
const key = (operationID: string) => `nex-vm-draft/${operationID}`;
const reopenKey = "nex-vm-reopen";
const draftAccountKey = (operationID: string) => `${key(operationID)}/account`;

export function rememberDraft(operationID: string, payload: unknown, account = "") {
  try {
    sessionStorage.setItem(draftAccountKey(operationID), account);
    sessionStorage.setItem(key(operationID), JSON.stringify(payload));
  } catch { /* storage unavailable */ }
}

// The cluster a failed creation targeted, or "" when this tab has no draft for it.
export function draftCluster(operationID: string, account = ""): string {
  try {
    const owner = sessionStorage.getItem(draftAccountKey(operationID));
    if (owner && owner !== account) return "";
    return JSON.parse(sessionStorage.getItem(key(operationID)) || "null")?.cluster_id || "";
  } catch { return ""; }
}

// Moves the draft to the one-shot slot the wizard reads when it opens; the operation's draft is spent.
export function reopenDraft(operationID: string, account = "") {
  try {
    const owner = sessionStorage.getItem(draftAccountKey(operationID));
    if (owner && owner !== account) return;
    sessionStorage.setItem(reopenKey, sessionStorage.getItem(key(operationID)) || "null");
    sessionStorage.setItem(`${reopenKey}/account`, account);
    sessionStorage.removeItem(key(operationID));
    sessionStorage.removeItem(draftAccountKey(operationID));
  } catch { /* storage unavailable */ }
}

// Called once when the wizard opens. Only a draft for this cluster is taken, and a taken draft is spent.
export function takeDraft(clusterID: string, account = ""): Record<string, unknown> {
  try {
    const owner = sessionStorage.getItem(`${reopenKey}/account`);
    if (owner && owner !== account) return {};
    const draft = JSON.parse(sessionStorage.getItem(reopenKey) || "null");
    if (draft?.cluster_id !== clusterID) return {};
    sessionStorage.removeItem(reopenKey);
    sessionStorage.removeItem(`${reopenKey}/account`);
    return draft;
  } catch { return {}; }
}

// A creation that succeeded needs no draft.
export function dropSucceededDrafts(operations: { id: string; status: string }[]) {
  try {
    for (const o of operations) if (o.status === "succeeded") {
      sessionStorage.removeItem(key(o.id));
      sessionStorage.removeItem(draftAccountKey(o.id));
    }
  } catch { /* storage unavailable */ }
}

// Core refuses a name that a VM on the placement host already has. A failed creation leaves a
// registration behind that is not a VM, so it never counts.
export function duplicateNameIssue(name: string, hostID: string, vms: { name: string; host_id?: string; status?: string }[]): string {
  return hostID && vms.some(v => v.host_id === hostID && v.name === name && v.status !== "failed")
    ? "Another VM on this host already uses this name. Choose a different name or placement host." : "";
}

export type PendingVMCreate = { id: string; payload: string };
type PendingRecords = { vm?: PendingVMCreate; [kind: string]: unknown };
const pendingKey = (account: string, clusterID: string) => `nex-pending/${account}/${clusterID}`;
const pendingRecords = (key: string): PendingRecords => JSON.parse(sessionStorage.getItem(key) || "{}");

export function pendingVMCreate(account: string, clusterID: string): PendingVMCreate | undefined {
  try { return pendingRecords(pendingKey(account, clusterID)).vm; } catch { return undefined; }
}

export type AcceptedVMCreate = { vm_id: string; operation: { id: string }; warnings?: string[] };

export async function submitVMCreate(
  api: API, account: string, clusterID: string, held: PendingVMCreate | undefined,
  payload: Record<string, unknown>, onHeld: (request?: PendingVMCreate) => void,
): Promise<AcceptedVMCreate> {
  const key = pendingKey(account, clusterID);
  const records = pendingRecords(key);
  if (held && !records.vm) throw new Error("This request was resolved elsewhere. Check Tasks and reopen the form.");
  if (records.vm && records.vm.id !== held?.id) {
    onHeld(records.vm);
    throw new Error("Review the saved creation request before retrying.");
  }

  const request = records.vm || { id: crypto.randomUUID(), payload: JSON.stringify(payload) };
  const body = JSON.parse(request.payload);
  if (body.cluster_id !== clusterID) throw new Error("The saved request belongs to another cluster.");
  sessionStorage.setItem(key, JSON.stringify({ ...records, vm: request }));
  onHeld(request);

  function release() {
    const current = pendingRecords(key);
    if (current.vm?.id === request.id) {
      delete current.vm;
      sessionStorage.setItem(key, JSON.stringify(current));
    }
    onHeld(current.vm);
  }

  let accepted: AcceptedVMCreate;
  try {
    accepted = await api<AcceptedVMCreate>("vms", "POST", { ...body, request_id: request.id });
  } catch (error) {
    const status = (error as { status?: number }).status;
    if (status === 409) {
      const operations = await api<{ request_id: string }[]>("operations");
      if (operations.length < 1000 && !operations.some(op => op.request_id === request.id)) release();
    } else if ([400, 413, 507].includes(status ?? 0) || (!held && [401, 403, 404].includes(status ?? 0))) {
      // Authorization and visibility failures on replay cannot settle an earlier unanswered POST.
      release();
    }
    throw error;
  }
  rememberDraft(accepted.operation.id, body, account);
  release();
  return accepted;
}
