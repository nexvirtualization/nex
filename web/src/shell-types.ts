// SPDX-License-Identifier: AGPL-3.0-only
// Shared shell context contracts and VM count helpers.
import type { API, Data, Host, Session } from "./types";
import type { Access } from "./access";
import type { VM } from "./managed";
import type { ConsoleMedia } from "./console";
import type { Apps } from "./apps-model";
import type { ToastTone } from "./controller-ui/page-types";

export type Upload = {
  name: string;
  storage_id?: string;
  loaded: number;
  total: number;
  percent: number;
  rate: number;
  state: "uploading" | "succeeded" | "failed" | "cancelled";
  message: string;
  actor: string;
  updated_at: string;
};

type ShellDialogs = {
  createSite(): void;
  addHost(siteID?: string): void;
  deleteSite(siteID: string): void;
  moveCluster(clusterID: string): void;
  removeCluster(clusterID: string): void;
  recheckStorage(storageID: string): void;
  refreshHost(hostID: string): void;
  reenrollHost(hostID: string): void;
  revokeHost(hostID: string): void;
  removeHost(hostID: string): void;
};

export type ShellContext = {
  data: Data;
  api: API;
  reload: () => Promise<void>;
  search: string;
  session: Session;
  upload: Upload | null;
  startIsoUpload<T>(path: string, file: File): Promise<T>;
  onCancelUpload(): void;
  dismissedTasks: ReadonlySet<string>;
  access: Access;
  busy: boolean;
  unavailable: boolean;
  loading: boolean;
  onNotice: (text: string, operationID?: string, done?: string, tone?: ToastTone) => void;
  media: { controls(vm: VM): ConsoleMedia; install(vm: VM): { busy: boolean; note: string; onEject(): void } };
  openHostConsole(hostID: string): Promise<string>;
  dialogs: ShellDialogs;
  vmOps: {
    snapshot(vmID: string, name: string, description: string): Promise<{ operation?: { id?: string } }>;
  };
  apps?: Apps;
  ensureFullHosts?: (hostID?: string) => Promise<void>;
  sseVersion?: number;
};

// VMs whose state a fresh host is reporting now. Every other VM, on a stale host or while the
// inventory could not be loaded, is Unknown: never counted as running or as stopped.
export function vmStates(vms: VM[], hosts: Host[], unavailable: boolean) {
  const fresh = new Set(hosts.filter(h => h.connection === "fresh").map(h => h.id));
  const known = unavailable ? [] : vms.filter(v => v.freshness === "fresh" && fresh.has(v.host_id));
  return { running: known.filter(v => v.state === "running"), unknown: vms.length - known.length };
}
