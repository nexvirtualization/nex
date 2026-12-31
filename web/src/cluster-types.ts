// SPDX-License-Identifier: AGPL-3.0-only
// Pure cluster membership, authority, evacuation, promotion, rollout, bond, host-network, image-update, and MD types/helpers.
import type { HostPowerReport } from "./host-power";

// Cluster authority and transfer
export type Transfer = {
  operation_id: string;
  action: string;
  role: string;
  target_host_id: string;
  stage: string;
  status: "pending" | "succeeded" | "failed" | "needs_attention";
  error?: string;
  authority_generation?: number;
  frozen?: boolean;
  observed_at?: string;
  cancellable?: boolean;
  handed_off?: boolean;
};
export type Authority = { generation: number; digest?: string; observed_at?: string };
export type LastTransfer = { operation_id: string; action: string; status: string; error?: string; reason?: string; conflict?: boolean; retryable?: boolean };
export type AuthorityMember = {
  host_id: string;
  name?: string;
  role: "master" | "member";
  status?: string;
  connection?: string;
  peer_origin?: string;
  replica?: { generation: number; acknowledged_generation: number } | null;
  transfer?: Transfer | null;
};
export type AuthorityReport = {
  cluster_id: string;
  cluster_name: string;
  master_host_id: string;
  master_connection: string;
  generation: number;
  authoritative: boolean;
  authority?: Authority | null;
  transfer?: Transfer | null;
  last_transfer?: LastTransfer | null;
  master_conflict?: string[];
  members?: AuthorityMember[];
};

export function transferInProgress(transfer?: Transfer | null) {
  return Boolean(transfer) && transfer!.status === "pending";
}

// Cluster promotion
export type PromotionCheck = { name: string; status: "passed" | "blocked" | "unknown"; reason?: string; hosts?: string[]; vms?: string[] };
export type PromotionHost = {
  host_id: string;
  reachable: boolean;
  role?: string;
  error?: string;
  authority_generation?: number;
  replica_generation?: number;
  membership_generation?: number;
  blocks?: boolean;
};
export type PromotionVM = { vm_id: string; host_id: string; state: "confirmed" | "fenced" | "blocked"; reason?: string };
export type PromotionVerdict = {
  cluster_id: string;
  candidate_host_id: string;
  old_master_host_id?: string;
  operation_id?: string;
  authority_generation: number;
  can_promote: boolean;
  checks?: PromotionCheck[];
  hosts?: PromotionHost[];
  vms?: PromotionVM[];
  blocking?: string[];
  observed_at?: string;
  ready_to_fence?: boolean;
  fence_host_ids?: string[];
};
export type Promotion = {
  host_id: string;
  operation_id?: string;
  stage?: string;
  status?: "pending" | "succeeded" | "failed" | "needs_attention";
  error?: string;
  verdict?: PromotionVerdict | null;
  observed_at?: string;
  cancellable?: boolean;
};
export type LastPromotion = { operation_id: string; action: string; status: string; error?: string; conflict?: boolean; retryable?: boolean };
export type Restricted = { reason: string; kind?: "superseded"; since?: string; conflicts?: string[]; observed_at?: string };

// Cluster evacuation
export type EvacuationVMState = "pending" | "moving" | "moved" | "blocked" | "stays";
export type EvacuationVM = { vm_id: string; name?: string; state: EvacuationVMState; was_running?: boolean; target_host_id?: string; reason?: string };
export type Evacuation = { host_id: string; state: "evacuating" | "needs_attention" | "evacuated" | "returning"; message?: string; returning?: boolean; vms: EvacuationVM[] };
export type EvacuationPreview = { host_id: string; vms: EvacuationVM[]; guests?: EvacuationVM[] };
type HostLabel = (hostID?: string) => string;
type EvacuatedHost = { host_id: string; name?: string; maintenance?: boolean | null; evacuation?: Evacuation | null };

const vmName = (vm: EvacuationVM) => vm.name || vm.vm_id;

export function evacuationVMText(vm: EvacuationVM, hostLabel: HostLabel) {
  switch (vm.state) {
    case "moved": return `${vmName(vm)} moved to ${hostLabel(vm.target_host_id)}`;
    case "moving": return `${vmName(vm)} is moving to ${hostLabel(vm.target_host_id)}${vm.reason ? `: ${vm.reason}` : ""}`;
    case "pending": return vm.target_host_id ? `${vmName(vm)} proposed destination: ${hostLabel(vm.target_host_id)}` : `${vmName(vm)} waits to move${vm.reason ? `: ${vm.reason}` : ""}`;
    case "blocked": return `${vmName(vm)} cannot move: ${vm.reason || "Core gave no reason."}`;
    default: return `${vmName(vm)} stays: ${vm.reason || "Core keeps it on this host."}`;
  }
}

export function evacuationSummary(evacuation: Evacuation) {
  const count = (...states: EvacuationVMState[]) => evacuation.vms.filter(vm => states.includes(vm.state)).length;
  const plural = (n: number) => `${n} VM${n === 1 ? "" : "s"}`;
  switch (evacuation.state) {
    case "needs_attention": return evacuation.message || "Some VMs could not be moved. Nothing was shut down.";
    case "evacuating": return `Moving VMs to other hosts: ${count("moved")} moved, ${plural(count("pending", "moving"))} to go.`;
    case "returning": return `Moving VMs back: ${plural(count("pending", "moving"))} to go.`;
    default: return `${plural(count("moved"))} moved to other hosts. Return them when the work on this host is done.${count("stays") ? ` ${plural(count("stays"))} stay${count("stays") === 1 ? "s" : ""} here.` : ""}`;
  }
}

export function evacuationActions(member: EvacuatedHost, authoritative: boolean) {
  const evacuation = member.evacuation;
  const state = evacuation?.state;
  const stuckGoingBack = state === "needs_attention" && Boolean(evacuation?.returning);
  return {
    evacuate: authoritative && (!state || (state === "needs_attention" && !stuckGoingBack)),
    evacuateLabel: state === "needs_attention" ? "Try evacuation again" : "Evacuate",
    returnVMs: authoritative && Boolean(state) && state !== "returning",
  };
}

// Cluster members
type Connection = "fresh" | "stale" | "unknown" | "revoked";
type MemberCheck = { name: string; status: "healthy" | "failed" | "unknown" | "degraded"; detail?: string };
type MemberAccess = { healthy: number; pending: number; failed: number; stale: number };
type MemberFailure = { kind: string; id: string; name: string; error: string };
export type JoinStatus = { operation_id?: string; stage: string; status: "pending" | "succeeded" | "failed" | "needs_attention"; error?: string; observed_at?: string };
export type MemberOperation = { operation_id: string; action?: string; status: string; error?: string; conflict?: boolean };
export type Guests = { known: boolean; total: number; running: number; names?: string[] };
export type ReplicaState = "current" | "behind" | "unverified" | "refused" | "awaiting" | "unknown";
export type Replica = { generation: number; digest?: string; verified: boolean; received_at?: string; acknowledged_generation: number; acknowledged_at?: string; error?: string; state: ReplicaState };
export type Member = {
  host_id: string;
  name: string;
  role: "master" | "member";
  status: string;
  error?: string;
  peer_origin?: string;
  connection: Connection;
  checks?: MemberCheck[];
  access?: MemberAccess;
  failures?: MemberFailure[];
  join?: JoinStatus | null;
  maintenance?: boolean | null;
  maintenance_since?: string;
  guests?: Guests;
  last_maintenance?: MemberOperation | null;
  controller_link?: "" | "connected" | "converging" | "manual";
  replica?: Replica | null;
  transfer?: Transfer | null;
  restricted?: Restricted | null;
  evacuation?: Evacuation | null;
  last_evacuation?: MemberOperation | null;
  joined_at?: string;
  power?: HostPowerReport;
};
export type MembersReport = {
  cluster_id: string;
  cluster_name: string;
  master_host_id: string;
  master_connection: Connection;
  master_seen_at?: string;
  generation: number;
  authoritative: boolean;
  authority?: Authority | null;
  transfer?: Transfer | null;
  last_transfer?: LastTransfer | null;
  master_conflict?: string[];
  promotion?: Promotion | null;
  last_promotion?: LastPromotion | null;
  members?: Member[];
};
type CandidateRow = { check: string; subject: string; result: "compatible" | "will_not_converge" | "refuses_join"; detail?: string };
export type Candidate = { host_id: string; name: string; connection: Connection; eligible: boolean; rows?: CandidateRow[]; peer_address?: string; peer_port: number };

export function membershipVersionReady(report: Pick<MembersReport, "authoritative" | "generation"> | null) {
  return Boolean(report?.authoritative && report.generation > 0);
}

export function maintenanceInFlight(op?: MemberOperation | null) {
  return Boolean(op) && !["succeeded", "failed", "needs_attention"].includes(op!.status);
}

export function currentMembers(report: MembersReport | null) {
  return (report?.members || []).filter(member => member.status !== "ejected");
}

// Cluster rollout
export type RolloutHost = { host_id: string; stage: string; stopped_by_update?: string[]; evacuated_by_update?: boolean; error?: string; attempt?: number };
export type RolloutController = { stage: string; host_id?: string; error?: string; attempt?: number };
export type Rollout = {
  id: string;
  cluster_id: string;
  sequence: number;
  running_vms: string;
  state: string;
  phase: string;
  pause?: { code: string; message: string };
  pause_requested?: boolean;
  hosts: RolloutHost[];
  controller?: RolloutController;
  finalized_sequence?: number;
  created_at: string;
  updated_at: string;
};
export type RolloutView = { cluster_id: string; connection: string; supported: boolean; rollout?: Rollout };
export type RolloutControl = "pause" | "resume" | "abort" | "rollback_host";
export type RunningVMsPolicy = "evacuate" | "shutdown" | "refuse";

// Bonds and host networking
export type BondMember = { name: string; permanent_mac: string };
export type BondBinding = { host_id: string; mtu: number; members: BondMember[]; device?: string; mac?: string };
export type BondIntent = { name: string; mode: string; bindings: BondBinding[] };
export type Bond = BondIntent & { id: string; cluster_id: string; generation: number };
export type BondRegistration = {
  bond: Bond;
  operation_id?: string;
  tombstone?: boolean;
  status: string;
  error?: string;
  observations?: { host_id: string; observed_at: string; generation: number; status: string; health: string; usable: boolean; active_member?: string; partner?: string; error?: string }[];
};
export type BondNetworkOperation = {
  operation_id: string;
  cluster_id: string;
  host_id: string;
  revision: number;
  stage: string;
  status: string;
  bond_id?: string;
  network_id?: string;
  bond?: Bond;
  network?: { name?: string; kind: string; private?: { mtu: number; bindings: { host_id: string }[] } };
  error?: string;
};
export type HostNetworkNIC = { name: string; mac?: string; kind?: string; master?: string; parent?: string; addresses?: string[]; state?: string };
export type ManagementNIC = { name: string; mac: string; bond_id?: string; bridge_mac?: string; mode: string; vlan?: number; address?: string; ipv6_address?: string; gateway?: string; management?: boolean };
export type BondChange = { operation_id: string; host_id: string; action: string; bond: Bond; expected_generation: number };
export type ManagementSpec = { interfaces: ManagementNIC[]; dns?: string[]; bond?: BondChange };
export type ManagementRecord = {
  revision: number;
  stage: string;
  operation_id?: string;
  spec?: ManagementSpec;
  current?: ManagementSpec;
  observed_gateway?: string;
  deadline?: string;
  window_seconds?: number;
  seconds_remaining?: number;
  last_error?: string;
  requested_rollback?: boolean;
  observed_at?: string;
};
export type LastNetworkOperation = { operation_id: string; action?: string; status: string; error?: string; conflict?: boolean };
export type HostNetworkView = {
  host_id: string;
  hostname: string;
  connection: Connection;
  state: string;
  management_network: ManagementRecord | null;
  nics?: HostNetworkNIC[];
  private_transports?: { interface: string; bond_id?: string }[] | null;
  bond_changes?: BondChange[];
  bondInterfaces?: { interface: string; bond_id: string }[];
  check?: { name: string; status: string; detail?: string } | null;
  last_operation?: LastNetworkOperation | null;
};

// Image updates
export type ImageRelease = { label: string; sequence: number; root_hash?: string; slot?: string };
export type ImageError = { code: string; message: string };
export type ImageOperation = { id: string; kind: string; phase: string; sequence?: number; error?: ImageError; started_at: string; finished_at?: string };
export type ImageStatus = {
  booted: ImageRelease;
  staged?: ImageRelease;
  previous?: ImageRelease;
  available?: ImageRelease;
  channel?: string;
  base_url?: string;
  phase: string;
  rollback_floor: number;
  state_format: number;
  secure_boot?: boolean;
  operation?: ImageOperation;
  failure?: ImageError;
  controller?: { status: "unknown" | "up_to_date" | "update_available" | "no_image"; current_sha256?: string; available?: { label: string; sequence: number; sha256?: string }; checked_at?: string };
};
export type ImageAction = "check" | "apply" | "activate" | "rollback" | "cancel";

// System disk MD mirror
export type MDMember = { name: string; device: string; slot: string; state: string };
export type MDArray = { name: string; device: string; level: string; raid_disks: number; degraded: number; sync_action?: string; sync_percent?: number; sync_speed_kbs?: number; members: MDMember[] };
export type SystemDiskResync = { array: string; member: string; state: string; action?: string; percent?: number; speed_kbs?: number; degraded: number };
export type SystemDiskReplacement = {
  request_id: string;
  by_id: string;
  serial: string;
  size_bytes: number;
  phase: string;
  status: "running" | "succeeded" | "failed";
  error?: string;
  started_at: string;
  finished_at?: string;
  resync?: SystemDiskResync;
};
export type SystemDiskReport = { booted_disk?: string; replacement?: SystemDiskReplacement };

/** The https origin a cluster master dials to reach a joining host, or why the address is unusable. */
export function peerOriginOf(address: string, port: number): { origin: string; error: string } {
  const value = address.trim();
  const only = {
    origin: "",
    error: "Enter the address only, for example 192.0.2.12. The port is the host's own.",
  };
  if (!value || /[/@?#\s]/.test(value)) return only;
  const literal = value.includes(":") ? `[${value}]` : value;
  let url: URL;
  try {
    url = new URL(`https://${literal}:${port}`);
  } catch {
    return only;
  }
  if (url.host !== `${literal.toLowerCase()}:${port}`) return only;
  return { origin: url.origin, error: "" };
}
