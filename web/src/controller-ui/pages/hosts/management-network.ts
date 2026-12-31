// SPDX-License-Identifier: AGPL-3.0-only
import type { BondChange, HostNetworkNIC, HostNetworkView, ManagementNIC, ManagementRecord, ManagementSpec } from "../../../cluster-types";

export const MIN_WINDOW_MINUTES = 2;
export const MAX_WINDOW_MINUTES = 30;
export const DEFAULT_WINDOW_MINUTES = 10;
export const MAX_DNS_SERVERS = 8;

const stageText: Record<string, string> = {
  none: "No change staged",
  staged: "Staged, not applied",
  applied: "Applied, waiting to be confirmed",
  confirmed: "Confirmed",
  cancelled: "Cancelled",
  "rolled-back": "Rolled back automatically",
  unknown: "Unknown",
};
// Text carries the state; the badge colour only repeats it.
const stageBadges: Record<string, string> = { staged: "queued", applied: "warning", confirmed: "ok", "rolled-back": "failed", unknown: "unknown" };

// A rollback the operator asked for reached the same stage as an automatic one, but it is the
// outcome they chose: the host reports which it was, and neither the wording nor the badge
// calls a deliberate undo a failure.
export function stageLabel(state: string, requested = false) {
  if (state === "rolled-back" && requested) return { label: "Rolled back at your request", badge: "neutral" };
  return { label: stageText[state] || state, badge: stageBadges[state] ?? "neutral" };
}

export function windowError(minutes: number) {
  if (!Number.isInteger(minutes) || minutes < MIN_WINDOW_MINUTES || minutes > MAX_WINDOW_MINUTES) {
    return `The rollback window must be a whole number of minutes between ${MIN_WINDOW_MINUTES} and ${MAX_WINDOW_MINUTES}.`;
  }
  return "";
}

// A bonded non-management interface may use DHCP only when tagged; the option is
// disabled in the form, and Stage rejects the same shape if it is already selected.
export function bondDHCPBlocked(row: { name: string; bondID: string; vlan: string }, management: string) {
  return Boolean(row.bondID && management !== row.name && (!row.vlan.trim() || Number(row.vlan) === 0));
}
export function untaggedBondDHCPError(rows: { name: string; bondID: string; vlan: string; mode: string }[], management: string) {
  return rows.some(row => row.mode === "dhcp" && bondDHCPBlocked(row, management))
    ? "A bonded non-management interface needs a VLAN tag before it can use DHCP."
    : "";
}

// The interfaces an operator can build a management configuration from: the host's own physical
// and bonded NICs. Bridges, VLAN devices and VM ports are rendered by Core, not chosen here.
export function manageableNICs(nics?: HostNetworkNIC[]) {
  const bonds = new Set((nics || []).filter(nic => nic.kind === "bond").map(nic => nic.name));
  return (nics || []).filter(nic => nic.name !== "lo" && (!nic.kind || nic.kind === "physical" || nic.kind === "bond") && (!nic.master || !bonds.has(nic.master)));
}

// The configuration the edit form starts from: the host's live on-disk layout when Core reported
// it, otherwise the last change ManagementSpec. ManagementSpec alone is the staged/applied proposal, which must not
// overwrite the form after a rollback with something that is no longer running.
export function editSeed(record?: ManagementRecord | null): ManagementSpec | null | undefined {
  return record?.current ?? record?.spec;
}

export function describeNIC(nic: ManagementNIC) {
  const parts = [nic.mode === "dhcp" ? "DHCP" : nic.mode === "disabled" ? "not configured" : nic.address || "no address"];
  if (nic.gateway) parts.push(`via ${nic.gateway}`);
  if (nic.ipv6_address) parts.push(nic.ipv6_address);
  if (nic.vlan) parts.push(`VLAN ${nic.vlan}`);
  if (nic.management) parts.push("management");
  if (nic.bridge_mac) parts.push(`bridge MAC ${nic.bridge_mac}`);
  return parts.join(" · ");
}

export function diffRows(nics: HostNetworkNIC[] | undefined, spec: ManagementSpec, current?: ManagementSpec) {
  const observed = new Map(manageableNICs(nics).map(nic => [nic.name, nic.addresses?.join(", ") || "no address reported"]));
  for (const nic of current?.interfaces ?? []) observed.set(nic.name, describeNIC(nic));
  const rows = spec.interfaces.map(nic => {
    const now = observed.get(nic.name) ?? "not reported by this host";
    const proposed = describeNIC(nic);
    observed.delete(nic.name);
    return { name: nic.name, now, proposed, changed: now !== proposed };
  });
  for (const [name, now] of observed) rows.push({ name, now, proposed: "left out of this configuration", changed: true });
  return rows;
}

export function networkReviewKey(view?: HostNetworkView | null) {
  const record = view?.management_network;
  return view && record?.spec && record.operation_id && JSON.stringify([view.host_id, record.operation_id, record.revision, record.spec, record.window_seconds]);
}

// If the host omits its rollback window, show the allowed range without guessing a deadline.
export function stagedWindowText(windowSeconds?: number) {
  if (!windowSeconds) return `Once applied, the host restores its previous configuration by itself unless you confirm it within the rollback window it recorded (${MIN_WINDOW_MINUTES}\u2013${MAX_WINDOW_MINUTES} minutes); this host did not report which.`;
  const minutes = Math.max(1, Math.round(windowSeconds / 60));
  return `Once applied, the host restores its previous configuration by itself after ${minutes} minute${minutes === 1 ? "" : "s"} unless you confirm it.`;
}

export function reportedRollbackSeconds(view: HostNetworkView): number | null {
  if (view.connection !== "fresh" || view.state !== "applied") return null;
  return view.management_network?.seconds_remaining ?? 0;
}

export function countdownText(seconds: number | null) {
  if (seconds === null) return "";
  if (seconds <= 0) return "The rollback deadline has passed. The host restores its previous configuration by itself; this page shows it once the host reports again.";
  const minutes = Math.floor(seconds / 60);
  return `Rolls back in ${minutes}:${String(seconds % 60).padStart(2, "0")} unless you confirm it.`;
}

export type ManagementRow = {
  name: string;
  mac: string;
  linkUp?: boolean;
  kind?: string;
  bondID: string;
  bridgeMAC: string;
  preserveBridgeMAC: boolean;
  mode: string;
  vlan: string;
  address: string;
  ipv6Address: string;
  gateway: string;
};

export function rowsFromHost(nics: HostNetworkNIC[] | undefined, spec?: ManagementSpec | null, bonds: { interface: string; bond_id?: string }[] | null = [], preserveBridge = false): ManagementRow[] {
  const managementNIC = spec?.interfaces.find(nic => nic.management);
  const bridgeMAC = managementNIC?.bridge_mac || (preserveBridge ? managementNIC?.mac : "") || "";
  return manageableNICs(nics).map(nic => {
    const planned = (spec?.interfaces || []).find(i => i.name === nic.name);
    return {
      name: nic.name,
      mac: nic.mac || planned?.mac || "",
      linkUp: nic.state?.toLowerCase() === "up",
      kind: nic.kind,
      bondID: planned?.bond_id || bonds?.find(option => option.interface === nic.name && option.bond_id)?.bond_id || "",
      bridgeMAC,
      preserveBridgeMAC: Boolean(managementNIC?.bridge_mac),
      mode: planned?.mode || "disabled",
      vlan: planned?.vlan ? String(planned.vlan) : "",
      address: planned?.address || "",
      ipv6Address: planned?.ipv6_address || "",
      gateway: planned?.gateway || "",
    };
  });
}

export function specFromRows(rows: ManagementRow[], management: string, dns: string | string[]): ManagementSpec {
  const dnsList = Array.isArray(dns)
    ? dns.map(entry => entry.trim()).filter(Boolean)
    : dns.split(/[\s,]+/).filter(Boolean);
  return {
    interfaces: rows.filter(row => row.kind !== "bond" || row.name === management || row.mode !== "disabled" || row.vlan.trim() || row.ipv6Address.trim()).map(row => ({
      name: row.name,
      mac: row.mac,
      ...(row.bondID ? { bond_id: row.bondID } : {}),
      ...(row.name === management && (row.bondID || row.preserveBridgeMAC) && row.bridgeMAC && row.bridgeMAC.toLowerCase() !== row.mac.toLowerCase() ? { bridge_mac: row.bridgeMAC } : {}),
      mode: row.mode,
      ...(row.vlan.trim() ? { vlan: Number(row.vlan.trim()) } : {}),
      ...(row.mode === "static" && row.address.trim() ? { address: row.address.trim() } : {}),
      ...(row.ipv6Address.trim() ? { ipv6_address: row.ipv6Address.trim() } : {}),
      ...(row.name === management && row.mode === "static" && row.gateway.trim() ? { gateway: row.gateway.trim() } : {}),
      ...(row.name === management ? { management: true } : {}),
    })),
    dns: dnsList,
  };
}

export function parseIPv4(raw: string): number | null {
  const trimmed = raw.trim();
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(trimmed);
  if (!match) return null;
  let value = 0;
  for (let i = 1; i <= 4; i++) {
    const part = match[i];
    if (part.length > 1 && part.startsWith("0")) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    value = ((value << 8) | octet) >>> 0;
  }
  return value;
}

export function formatIPv4(ip: number): string {
  return [(ip >>> 24) & 255, (ip >>> 16) & 255, (ip >>> 8) & 255, ip & 255].join(".");
}

export type ParsedCIDR = {
  ip: number;
  prefix: number;
  mask: number;
  network: number;
  networkCIDR: string;
};

export function parseIPv4CIDR(raw: string): ParsedCIDR | { error: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { error: "Required for static" };
  const slash = trimmed.indexOf("/");
  if (slash === -1) {
    return parseIPv4(trimmed) === null
      ? { error: "Not a valid IPv4 address" }
      : { error: "Add a prefix, e.g. /24" };
  }
  if (trimmed.indexOf("/", slash + 1) !== -1) {
    return { error: "Not a valid IPv4 address" };
  }
  const ip = parseIPv4(trimmed.slice(0, slash));
  if (ip === null) return { error: "Not a valid IPv4 address" };
  const prefixPart = trimmed.slice(slash + 1);
  if (!prefixPart) return { error: "Add a prefix, e.g. /24" };
  if (!/^\d+$/.test(prefixPart)) return { error: "Prefix must be 0–32" };
  const prefix = Number(prefixPart);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    return { error: "Prefix must be 0–32" };
  }
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (ip & mask) >>> 0;
  return { ip, prefix, mask, network, networkCIDR: `${formatIPv4(network)}/${prefix}` };
}

export function suggestGateway(cidrRaw: string): string {
  const parsed = parseIPv4CIDR(cidrRaw);
  if ("error" in parsed || parsed.prefix < 1 || parsed.prefix > 30) return "";
  const candidate = (parsed.network + 1) >>> 0;
  if (candidate === parsed.ip) return "";
  return formatIPv4(candidate);
}

export type RowValidation = { address: string; gateway: string; vlan: string };

export function validateRow(
  row: Pick<ManagementRow, "mode" | "address" | "gateway" | "vlan">,
  isManagement = true,
): RowValidation {
  let vlan = "";
  const vlanTrimmed = row.vlan.trim();
  if (vlanTrimmed) {
    const num = Number(vlanTrimmed);
    if (!/^\d+$/.test(vlanTrimmed) || !Number.isInteger(num) || num < 1 || num > 4094) {
      vlan = "VLAN must be 1–4094";
    }
  }
  if (row.mode !== "static") {
    return { address: "", gateway: "", vlan };
  }
  const cidr = parseIPv4CIDR(row.address);
  const address = "error" in cidr ? cidr.error : "";
  let gateway = "";
  const gwTrimmed = isManagement ? row.gateway.trim() : "";
  if (gwTrimmed) {
    const gwIP = parseIPv4(gwTrimmed);
    if (gwIP === null) {
      gateway = "Not a valid IPv4 address";
    } else if (!("error" in cidr) && ((gwIP & cidr.mask) >>> 0) !== cidr.network) {
      gateway = `Not inside ${cidr.networkCIDR}`;
    }
  }
  return { address, gateway, vlan };
}

export function invalidDNSEntries(entries: string[]): string[] {
  return entries.filter(entry => parseIPv4(entry) === null);
}

export function nextRowMode(mode: string, blockDHCP = false): "disabled" | "dhcp" | "static" {
  if (mode === "disabled") return blockDHCP ? "static" : "dhcp";
  if (mode === "dhcp") return "static";
  return "disabled";
}

export function countPendingChanges(
  initialRows: ManagementRow[],
  currentRows: ManagementRow[],
  initialManagement: string,
  currentManagement: string,
  initialDNS: string[],
  currentDNS: string[],
  bondChange: string,
): number {
  let count = 0;
  if (currentManagement !== initialManagement) count += 1;
  if (bondChange) count += 1;
  const initialByName = new Map(initialRows.map(row => [row.name, row]));
  for (const row of currentRows) {
    const init = initialByName.get(row.name);
    if (!init) continue;
    if (row.mode !== init.mode) count += 1;
    const curAddr = row.mode === "static" ? row.address.trim() : "";
    const initAddr = init.mode === "static" ? init.address.trim() : "";
    if (curAddr !== initAddr) count += 1;
    const curGw = row.name === currentManagement && row.mode === "static" ? row.gateway.trim() : "";
    const initGw = init.name === initialManagement && init.mode === "static" ? init.gateway.trim() : "";
    if (curGw !== initGw) count += 1;
    if (row.vlan.trim() !== init.vlan.trim()) count += 1;
    if (row.ipv6Address.trim() !== init.ipv6Address.trim()) count += 1;
  }
  if (initialDNS.length !== currentDNS.length || initialDNS.some((entry, idx) => entry !== currentDNS[idx])) {
    count += 1;
  }
  return count;
}

export function managementBondSpec(current: ManagementSpec, change: BondChange, hostID: string, bridgeMAC: string): ManagementSpec | null {
  const binding = change.bond.bindings.find(binding => binding.host_id === hostID);
  const previous = current.interfaces.find(nic => nic.management);
  if (!binding?.device || !binding.mac || !previous || !bridgeMAC || change.host_id !== hostID) return null;
  const members = new Set(binding.members.map(member => member.name));
  return { ...current, bond: change, interfaces: [
    ...current.interfaces.filter(nic => nic.name !== binding.device && !members.has(nic.name)).map(nic => ({ ...nic, management: false })),
    { ...previous, name: binding.device, mac: binding.mac, bond_id: change.bond.id, bridge_mac: bridgeMAC, management: true },
  ] };
}

