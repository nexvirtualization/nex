// SPDX-License-Identifier: AGPL-3.0-only
// Shared inventory and session types for the Controller console and host-local screens.
import type { Media, Network, ClusterVMMigration, ClusterVMCrossSite, Storage, VM } from "./managed";

export type Site = { id: string; name: string };
export type Cluster = Site & { site_id: string; master_host_id: string; tag_colours?: Record<string, string> };
export type Check = {
  name: string;
  status: string;
  freshness: string;
  observed_at: string;
  last_success?: string;
  error?: string;
};
export type ISODownloadProgress = { operation_id: string; received_bytes: number; total_bytes?: number; bytes_per_second?: number };
export type ClusterConvergence = {
  operation_id: string;
  status: "running" | "succeeded" | "failed";
  phase: "storage" | "networks" | "media" | "complete";
  completed_items: number;
  total_items: number;
  current_item?: string;
  started_at: string;
  observed_at: string;
  error?: string;
};
export type CurrentUsage = { observed_at: string; valid_until: string; cpu_percent?: number; memory_used_bytes?: number };
export type Inventory = {
  current_usage?: CurrentUsage;
  observed_at: string;
  hostname: string;
  cpu_model: string;
  cpu_count: number;
  memory_bytes: number;
  virtualization: string[];
  os_version: string;
  agent_version: string;
  nics: { name: string; mac: string; kind?: string; master?: string; parent?: string; addresses: string[]; state: string; speed_mbps?: number }[];
  uptime_seconds?: number;
  disks: { name: string; size_bytes: number }[];
  checks: Check[];
  management_network?: {
    revision?: number;
    stage?: string;
    operation_id?: string;
    deadline?: string;
    window_seconds?: number;
    seconds_remaining?: number;
    last_error?: string;
    observed_at?: string;
    spec?: unknown;
    current?: unknown;
  } | null;
  // cluster_vm_migrations is reported by the cluster master only: its VM moves in progress.
  managed?: {
    outcomes?: { operation_id: string; kind: string; id: string; action?: string }[];
    backup_policies?: { id: string; name: string }[];
    disk_migrations?: {
      operation_id: string;
      vm_id: string;
      phase: "copy" | "verify";
      done_bytes: number;
      total_bytes?: number;
      bytes_per_second?: number;
      observed_at: string;
    }[] | null;
    iso_downloads?: ISODownloadProgress[] | null;
    cluster_vm_migrations?: ClusterVMMigration[] | null;
    cluster_vm_cross_site?: ClusterVMCrossSite[] | null;
    cluster_convergence?: ClusterConvergence | null;
  } | null;
};
export type Host = {
  id: string;
  cluster_id: string;
  hostname: string;
  revoked: boolean;
  capabilities?: string[];
  connection: string;
  last_seen: string | null;
  inventory: Inventory | null;
};
export type Operation = {
  id: string;
  host_id: string;
  kind: string;
  request_id: string;
  status: string;
  error?: string;
  created_at: string;
  updated_at: string;
  actor: string;
  // vm_id: a task about one existing VM; action: a vm-power or app-power task.
  vm_id?: string;
  action?: string;
  // app_name names an application task's application; app_id is set while the cluster master still reports it.
  app_id?: string;
  app_name?: string;
  // backup_job names the job whose scheduled or whole-job run a backup-now task is.
  backup_job?: string;
  // detached_id is the disk a finished vm-disk-detach or vm-disk-migrate task kept.
  detached_id?: string;
};
export type Audit = {
  id: number;
  actor: string;
  action: string;
  resource_id: string;
  created_at: string;
  detail?: string;
};
export type Data = {
  sites: Site[];
  clusters: Cluster[];
  hosts: Host[];
  operations: Operation[];
  audit: Audit[];
  vms: VM[];
  storage: Storage[];
  networks: Network[];
  media: Media[];
};
export type AccessScope = { global?: true; site_id?: string; cluster_id?: string };
export type AccessEntry = { scope: AccessScope; permissions: string[] };
export type ApiToken = { id: string; name: string; created: number; expires: number | null; last_used: number | null };
export type Account = { username: string; disabled: boolean; full_access: boolean; access: AccessEntry[] };
export type Session = { username: string; csrf_token?: string; credential: "session" | "token"; full_access: boolean; access: AccessEntry[] };
export type Permission = { id: string; group: string; label: string; description: string; scopes: ("global" | "site" | "cluster")[]; requires: string[]; dangerous: boolean };
// Where an object sits: its cluster and that cluster's site, or a site alone.
export type Place = { site_id?: string; cluster_id?: string };
export type API = <T>(path: string, method?: string, body?: unknown, progress?: (loaded: number, total: number) => void, register?: (xhr: XMLHttpRequest) => void, signal?: AbortSignal) => Promise<T>;

// Guided VM recovery, exactly as the cluster master's Nex Core reports and accepts it.
export type RecoveryPlan = { storage_ids?: string[]; vms?: { vm_id: string; host_id?: string }[]; network_map?: Record<string, string>; allow_unrecorded_volumes?: string[]; snapshot_settlements?: Record<string, "pivoted" | "not_pivoted">; start?: boolean };
export type RecoveryRepository = { id: string; name: string; kind: string; record: "ok" | "missing" | "stale" | "corrupt" | "incompatible" | "unreachable"; detail?: string; written_at?: string; source_cluster_id?: string; host_id?: string; host_name?: string; vms: number; recorded_vms: number; own_record?: boolean };
export type RecoveryNetwork = { id: string; name: string; kind?: string; vlan?: number; mapped_to?: string };
export type RecoveryVM = { vm_id: string; name: string; former_host?: string; former_host_same_machine?: boolean; owner_host_id?: string; source_cluster_id?: string; storage_ids: string[]; status: "ready" | "blocked" | "unknown" | "recovered"; blockers?: string[]; next_action?: string; networks?: RecoveryNetwork[]; unrecorded_volumes?: string[]; needs_snapshot_settlement?: boolean };
export type RecoveryDiscovery = { repositories: RecoveryRepository[]; vms: RecoveryVM[]; checked_at: string };
export type RecoveryCheck = { name: string; status: "passed" | "failed" | "warning"; detail?: string };
export type RecoveryChoice = { id: string; name: string };
export type RecoveryNetworkChoice = { id: string; name: string; mapped_to?: string; choices?: RecoveryChoice[] };
export type RecoveryPreflightVM = { vm_id: string; name: string; host_id?: string; host_name?: string; host_choices?: RecoveryChoice[]; networks?: RecoveryNetworkChoice[]; checks: RecoveryCheck[]; blockers?: string[]; ready: boolean };
export type RecoveryPreflight = { vms: RecoveryPreflightVM[]; powered_off_hosts: string[]; same_name_hosts?: string[]; confirmation_required: boolean; ready: boolean; checked_at: string };
export type RecoveryJobVM = { vm_id: string; name: string; host_id?: string; owner_host_id?: string; stage: "pending" | "ownership-recorded" | "imported" | "starting" | "started" | "left-stopped" | "failed" | "cancelled"; error?: string; attempts?: number };
export type RecoveryJob = { id: string; cluster_id: string; state: "running" | "finished" | "cancelled"; plan: RecoveryPlan; powered_off_hosts?: string[]; source_cluster_ids?: string[]; vms: RecoveryJobVM[]; cancel_requested?: boolean; cancellable?: boolean; error?: string; created_at: string; updated_at: string };
export type RecoveryReport = { cluster_id: string; connection: string; recovery?: RecoveryJob };

export type StatsSeries = { key: string; group: string; label: string; unit: string; values: (number | null)[] };
export type StatsHistory = { object: string; id: string; host_id?: string; range: string; step_seconds: number; start: string; series: StatsSeries[] };
export type PCIDevice = {
  address: string;
  class: string;
  class_id: string;
  vendor: string;
  vendor_id: string;
  device: string;
  device_id: string;
  iommu_group?: number;
  driver?: string;
  bundle?: string[];
  assignable?: boolean;
  blocker?: string;
  reset_helper?: string;
  assigned_vm_id?: string;
  application_assignable?: boolean;
  application_blocker?: string;
  assigned_application_id?: string;
  assigned_application_service?: string;
};
