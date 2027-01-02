// SPDX-License-Identifier: AGPL-3.0-only
// Pure cluster-managed resource types shared across Nex Controller views and helpers.
import type { Guest } from "./console";
import type { DiskRow, NICRow } from "./vm-create-model";
import type { VMUSBDevice } from "./vm-usb";
import type { BondChange, BondNetworkOperation } from "./cluster-types";

export type Registration = { id: string; cluster_id: string; host_id: string; name: string; operation_id: string; status: string; error?: string };
export type StorageSource = {
  nfs?: { server: string; export: string; directory?: string };
  zfs?: { pool: string; dataset: string; mount_path: string };
  smb?: { server: string; share: string; directory?: string };
  iscsi?: { portal: string; additional_portals?: string[]; target_iqn: string; lun: number; wwid: string; mode: "shared_lvm"; volume_group?: string };
};
// ISCSIPathStatus is one host's path through one portal to a multipath iSCSI LUN.
export type ISCSIPathStatus = { portal: string; state: "active" | "failed" | "missing" };
export type StorageInitialization = {
  operation_id: string;
  cluster_id: string;
  host_id: string;
  name: string;
  status: string;
  error?: string;
  stage?: string;
  source: StorageSource;
  expected_size_bytes: number;
};
// ZFSPoolStatus is Core's `zpool status` observation, passed through by the Controller.
export type ZFSPoolStatus = {
  name?: string;
  state: string;
  status?: string;
  action?: string;
  needs_attention?: boolean;
  data_errors?: string;
  scan?: { function: string; state: string; start_time?: string; end_time?: string; examined?: string; to_examine?: string; issued?: string; processed?: string; errors?: string };
  devices?: { name: string; path?: string; state: string; parent?: string; read_errors?: string; write_errors?: string; checksum_errors?: string }[];
};
export type StorageImportNetwork = { id: string; name: string; kind: string; vlan?: number; mapped_to?: string };
export type StorageImportRepository = { id: string; name: string; volume_group?: string; kind?: string; location?: string };
export type StorageImportPendingVM = {
  vm_id: string;
  name: string;
  networks?: StorageImportNetwork[] | null;
  error?: string;
  last_host_hostname?: string;
  same_hostname_host_id?: string;
  missing_repositories?: StorageImportRepository[] | null;
  unrecorded_volumes?: string[] | null;
  needs_snapshot_settlement?: boolean;
};
export type StorageRecoveryManifest = { written_at?: string; vms: number; error?: string; pending?: StorageImportPendingVM[] | null };
export type Storage = Registration & {
  path: string;
  kind?: string;
  source?: StorageSource;
  identity?: Record<string, unknown>;
  generation?: number;
  tombstone?: boolean;
  credential_present?: boolean;
  zfs_provisioned?: boolean;
  zfs_scope?: "host" | "cluster";
  capabilities?: { vm_disk?: boolean; iso?: boolean; thin?: boolean; thick?: boolean; shared?: boolean; eligible_host_ids?: string[] };
  access?: { status?: string; readable?: boolean; writable?: boolean; available_bytes?: number; total_bytes?: number; observed_at?: string; error?: string; zfs_pool?: ZFSPoolStatus; iscsi_paths?: ISCSIPathStatus[] };
  member_access?: { repository_id: string; host_id: string; generation: number; identity: string; readable: boolean; writable: boolean; qemu_writable: boolean; locking: boolean; observed_at?: string; error?: string; iscsi_paths?: ISCSIPathStatus[] }[];
  zfs_host_access?: { host_id: string; pool_guid?: string; dataset_guid?: string; path?: string; readable: boolean; writable: boolean; total_bytes?: number; available_bytes?: number; observed_at?: string; error?: string; pool?: ZFSPoolStatus }[];
  recovery_manifest?: StorageRecoveryManifest | null;
  // What Import existing data found on the storage; absent on storage added new.
  import_found?: { record: "found" | "none" | "unusable"; vms: number } | null;
};
export type HostUplink = { host_id: string; uplink: string; method?: "detected" | "manual" };
export type HostBridge = { host_id: string; bridge: string };
export type PrivateBinding = { host_id: string; interface: string; address: string; bond_id?: string };
export type PrivateTransport = { interface: string; address: string; mtu: number; max_guest_mtu: number; bond_id?: string; eligible: boolean; reason?: string };
export type Network = Registration & {
  kind: string;
  source: string;
  uplink?: string;
  vlan?: number;
  mtu?: number;
  generation?: number;
  private?: { vni: number; mtu: number; bindings: PrivateBinding[] };
  host_uplinks?: HostUplink[] | null;
  bridges?: HostBridge[] | null;
  member_access?: { network_id: string; host_id: string; generation: number; bridge?: string; uplink_present: boolean; observed_at?: string; expires_at?: string; state?: string; membership_generation?: number; endpoint_digest?: string; effective_mtu?: number; policy_verified?: boolean; error?: string }[];
};
export type Media = Registration & {
  storage_id: string;
  size_bytes: number;
  sha256?: string;
  file?: string;
};
export type CPUFeature = { name: string; policy: "require" | "disable" };
export type VMCPU = { count: number; sockets: number; cores: number; threads: number; model: string; features?: CPUFeature[] | null; vendor_id?: string; limit?: CPUFeature[] | null; keep?: boolean; nested?: boolean | null };
export type VMSpec = {
  revision?: number;
  description: string;
  guest_os: string;
  cpu: VMCPU;
  memory: { mode: string; size_mib: number };
  disks: DiskRow[] | null;
  nics: NICRow[] | null;
  boot: { firmware: string; machine: string; media_boot_order: number; secure_boot?: string; tpm?: string };
  media_id: string;
  drivers_media_id?: string;
  start_after_create: boolean;
  autostart: boolean;
  tags?: string[] | null;
  devices?: VMDevice[] | null;
  usb_devices?: VMUSBDevice[] | null;
};
export type VMDevice = { address: string; vendor_id: string; device_id: string; name?: string };
export type VMUsage = {
  observed_at?: string;
  sample_window_ms?: number;
  cpu_percent?: number | null;
  memory_assigned_bytes?: number;
  memory_maximum_bytes?: number;
  memory_host_bytes?: number | null;
  disk_used_bytes?: number | null;
  disk_capacity_bytes?: number | null;
};
export type ClusterVMMigrationProgress = { processed_bytes: number; remaining_bytes: number; total_bytes: number; bytes_per_second?: number; observed_at: string };
export type ClusterVMMoveStorage = { id: string; name: string; kind?: string; free_bytes?: number };
export type ClusterVMMoveCopy = { source_storage_id: string; source_storage_name?: string; disks: string[]; bytes: number; target: ClusterVMMoveStorage; choices?: ClusterVMMoveStorage[] | null };
export type ClusterVMMovePreview = { vm_id: string; target_host_id: string; live: boolean; blocker?: string; copies?: ClusterVMMoveCopy[] | null; notices?: string[] | null };
export type PendingMigration = {
  operation_id: string;
  source_host_id: string;
  target_host_id: string;
  live: boolean;
  stage: string;
  retargetable?: boolean;
  snapshot_settlement?: string;
  progress?: ClusterVMMigrationProgress | null;
  copies?: ClusterVMMoveCopy[] | null;
  source_undone?: boolean;
  target_undone?: boolean;
};
export type ClusterVMMigration = PendingMigration & { vm_id: string };
export type ClusterVMCrossSite = {
  vm_id: string;
  transfer_id: string;
  operation_id?: string;
  direction: string;
  source_cluster_id?: string;
  source_host_id?: string;
  destination_cluster_id?: string;
  destination_host_id?: string;
  stage: string;
  bytes?: number;
  total_bytes?: number;
  bytes_per_second?: number;
  committed: boolean;
  cancellable: boolean;
  needs_attention?: boolean;
  source_copy?: string;
  source_copy_bytes?: number;
  error?: string;
};
export type VM = Registration & {
  spec?: VMSpec;
  state: string;
  freshness: string;
  role: string;
  protected: boolean;
  guest?: Guest | null;
  detected_os?: { os: string; os_id?: string; observed_at: string } | null;
  usage?: VMUsage | null;
  pending_migration?: PendingMigration | null;
  migration?: { id: string; status: string; error?: string; updated_at?: string } | null;
  cross_site?: ClusterVMCrossSite | null;
  cross_site_moves?: ClusterVMCrossSite[] | null;
  cross_site_request?: { id: string; kind: string; status: string; error?: string; updated_at?: string } | null;
  retained_originals?: boolean;
  source_cluster_id?: string;
  conflict?: string;
};
type NIC = { name: string; mac: string; kind?: string; master?: string; parent?: string; state: string; speed_mbps?: number; addresses?: string[] | null };
export type Host = {
  id: string;
  cluster_id: string;
  hostname: string;
  connection: string;
  revoked: boolean;
  capabilities?: string[];
  inventory: {
    observed_at?: string;
    cpu_count: number;
    cpu_models?: string[] | null;
    cpu_baseline?: { model: string; features: CPUFeature[] | null; vendor_id?: string; machine: string; generation: number; member_count: number; excluded_members?: string[]; observed_at: string; error?: string } | null;
    memory_bytes: number;
    nics?: NIC[] | null;
    vms?: { id: string; state: string }[] | null;
    managed?: {
      bond_management_changes?: BondChange[];
      bond_network_operations?: BondNetworkOperation[] | null;
      bond_member_choices?: { name: string; permanent_mac?: string; eligible: boolean; requires_stage?: boolean; reason?: string; mtu?: number }[] | null;
      membership?: { cluster_id: string; master_host_id: string; generation: number };
      private_transports?: PrivateTransport[] | null;
      iso_downloads?: { operation_id: string; received_bytes: number; total_bytes?: number }[] | null;
      storage_initializations?: StorageInitialization[] | null;
    } | null;
  } | null;
};
