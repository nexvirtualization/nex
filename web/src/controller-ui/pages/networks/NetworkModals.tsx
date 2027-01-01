// SPDX-License-Identifier: AGPL-3.0-only
// Pure network helpers and Register, Edit/Rename, and Delete/Discard Network Modals.
import { networkRequests } from "./network-requests";
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import {
  Badge,
  Box,
  Button,
  Checkbox,
  Group,
  Modal,
  NumberInput,
  Paper,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Text,
  TextInput,
  Tooltip,
  UnstyledButton,
} from "@mantine/core";
import { IconBond, IconPlus } from "../../../icons";
import { ConfirmModal, InlineAlert, StatusBadge, type ToastMessage } from "../..";
import { allows, clusterPlace, refusal } from "../../../access";
import { sentence, statusLabel } from "../../../labels";
import type { ShellContext } from "../../../shell-types";
import type { Cluster, Data, Host } from "../../../types";
import { hostDownReason } from "../../../vm-state";
import type { Host as ManagedHost, HostBridge } from "../../../managed";
import { isDockerBridge, sharedAccess, sharedNetworkBody, sharedNetworkChanges } from "../../../shared-network";
import { networkUsable } from "../../../vm-create-model";
import { SharedBridgePicker } from "./SharedNetwork";

export type Network = Data["networks"][number];
export type VM = Data["vms"][number];
export type AppStatus = NonNullable<
  NonNullable<ShellContext["apps"]>["reports"][string]
>["applications"][number];

export type HostUplink = { host_id: string; uplink: string; method?: "detected" | "manual" };
export type PrivateBinding = { host_id: string; interface: string; address: string; bond_id?: string };
export type PrivateTransport = {
  interface: string;
  address: string;
  mtu: number;
  max_guest_mtu: number;
  bond_id?: string;
  eligible: boolean;
  reason?: string;
};
export type BondMember = { name: string; permanent_mac: string };
export type BondBinding = {
  host_id: string;
  mtu: number;
  members: BondMember[];
  device?: string;
  mac?: string;
};
export type BondIntent = { name: string; mode: string; bindings: BondBinding[] };
export type Bond = BondIntent & { id: string; cluster_id: string; generation: number };
export type BondMemberChoice = {
  name: string;
  permanent_mac?: string;
  eligible: boolean;
  requires_stage?: boolean;
  reason?: string;
  mtu?: number;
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
  network?: {
    name?: string;
    kind: string;
    private?: { mtu: number; bindings: { host_id: string }[] };
  };
  error?: string;
};
export type HostManagedNetworkExtra = {
  membership?: { cluster_id: string; master_host_id: string; generation: number };
  private_transports?: PrivateTransport[] | null;
  bond_network_operations?: BondNetworkOperation[] | null;
  bond_member_choices?: BondMemberChoice[] | null;
};

export type NetworkHostReadiness = {
  host: Host;
  tone: "ok" | "warn" | "bad" | "unknown" | "neutral";
  label: string;
  detail: string;
  statusKey: string;
};

export type NetworkHealthSummary = {
  tone: "ok" | "warn" | "bad" | "neutral";
  statusKey: string;
  label: string;
  error: string;
  readyCount: number;
  totalCount: number;
  unknownCount: number;
};

export type NetworkKindFilter = "all" | "uplink" | "private" | "swarm";

export function hostManagedExtra(host?: Host): HostManagedNetworkExtra | null | undefined {
  return host?.inventory?.managed as HostManagedNetworkExtra | null | undefined;
}

export function readyHost(host?: Host): boolean {
  return Boolean(
    host &&
      !host.revoked &&
      host.connection === "fresh",
  );
}

export function hostBlocker(host?: Host): string {
  if (!host) return "The host that owns this resource is not known to Nex Controller.";
  if (readyHost(host)) return "";
  if (host.revoked) return hostDownReason(host);
  return `${hostDownReason(host)} Changes to this cluster resource wait until it reports again.`;
}

// Core's generations are 1-based on the wire; 0 or absent means generation 1.
export function resourceGeneration(value?: number): number {
  return (value || 0) > 0 ? (value as number) : 1;
}

// Only Core-managed cluster networks can be renamed, mapped, or removed centrally.
export function networkRemovable(n: Network): boolean {
  return n.kind === "vlan" || n.kind === "private" || n.kind === "shared";
}

export function networkRemovalReady(n: Network): boolean {
  return (
    n.status === "succeeded" ||
    (n.kind === "private" && (n.status === "needs_attention" || n.status === "failed"))
  );
}

export function networkDiscardable(n: Network): boolean {
  return n.kind !== "private" && n.status === "failed" && Boolean(n.id);
}

export function validResourceName(name: string): boolean {
  const value = name.trim();
  return value.length > 0 && value.length <= 100 && !value.includes("/") && !/[\u0000-\u001f\u007f]/.test(value);
}

export function networkNameIssue(name: string): string {
  return validResourceName(name)
    ? ""
    : "A network name is required, at most 100 characters, without slashes or control characters.";
}

export function renameChanged(current: string, next: string): boolean {
  return validResourceName(next) && next.trim() !== current;
}

export function lifecycleBlocker(opts: {
  unavailable: boolean;
  inFlight: boolean;
  ready: boolean;
  hostDown: string;
}): string {
  if (opts.unavailable) {
    return "Controller inventory may be out of date. Refresh inventory before changing this cluster resource.";
  }
  if (!opts.ready) return "Wait for Nex Core to confirm this resource before changing it.";
  if (opts.hostDown) return opts.hostDown;
  if (opts.inFlight) {
    return "A request for this resource is already in flight. Wait for Nex Core to report its result.";
  }
  return "";
}

export function networkRemoveBody(n: Network, clusterID: string) {
  return {
    cluster_id: clusterID,
    expected_generation: resourceGeneration(n.generation),
  };
}

export function networkRenameBody(
  base: { cluster_id: string; expected_generation: number },
  name: string,
) {
  return { ...base, name: name.trim() };
}

export function stableRequestID(
  store: Record<string, { key: string; id: string }>,
  scope: string,
  body: unknown,
): string {
  const key = JSON.stringify(body);
  if (store[scope]?.key !== key) {
    store[scope] = { key, id: crypto.randomUUID() };
  }
  return store[scope].id;
}

export function privateTransportValue(
  transport: Pick<PrivateTransport, "interface" | "address" | "bond_id">,
): string {
  return JSON.stringify([transport.interface, transport.address, transport.bond_id || ""]);
}

export function parsePrivateTransportValue(value: string): [string, string, string] | null {
  try {
    const parsed: unknown = JSON.parse(value);
    if (
      Array.isArray(parsed) &&
      parsed.length === 3 &&
      parsed.every((item) => typeof item === "string")
    ) {
      return [parsed[0], parsed[1], parsed[2]];
    }
  } catch {
    // Invalid serialized transport
  }
  return null;
}

const nicUp = (state?: string) => (state || "").toLowerCase() === "up";
const isBMCNic = (name?: string) => /^idrac/i.test(name || "");

function compareNICs(
  a: { name: string; state?: string; speed_mbps?: number },
  b: { name: string; state?: string; speed_mbps?: number },
): number {
  const rank = (nic: { name: string; state?: string }) =>
    isBMCNic(nic.name) ? 2 : nicUp(nic.state) ? 0 : 1;
  return (
    rank(a) - rank(b) ||
    Number(nicUp(b.state)) - Number(nicUp(a.state)) ||
    (b.speed_mbps || 0) - (a.speed_mbps || 0) ||
    a.name.localeCompare(b.name)
  );
}

export function formatNicSpeed(speedMbps?: number): string {
  if (!speedMbps) return "";
  return speedMbps >= 1000 ? `${speedMbps / 1000} Gb/s` : `${speedMbps} Mb/s`;
}

export function uplinkChoices(
  host?: Host,
): { name: string; label: string; isManagement: boolean; isUp: boolean; mac: string; speed: string; kind?: string }[] {
  const nics = host?.inventory?.nics || [];
  const bonds = new Set(nics.filter((nic) => nic.kind === "bond").map((nic) => nic.name));
  return nics
    .filter(
      (nic) =>
        (nic.kind === "physical" || nic.kind === "bond") &&
        !(nic.master && bonds.has(nic.master)) &&
        /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,9}$/.test(nic.name),
    )
    .sort(compareNICs)
    .map((nic) => {
      const speed = formatNicSpeed(nic.speed_mbps);
      const isManagement = Boolean(nic.addresses?.length);
      const isUp = nicUp(nic.state);
      const label = [
        nic.name,
        nic.kind === "bond" ? "bond" : "",
        nic.state || "unknown",
        speed,
        isManagement ? "management" : "",
      ]
        .filter(Boolean)
        .join(" · ");
      return {
        name: nic.name,
        label,
        isManagement,
        isUp,
        mac: nic.mac || "",
        speed,
        kind: nic.kind,
      };
    });
}

export function defaultVLANUplink(host: Host, masterUplink: string): string {
  const choices = uplinkChoices(host);
  const hasMatch = choices.some((c) => c.name === masterUplink);
  if (hasMatch && choices.find((c) => c.name === masterUplink)?.isUp) return masterUplink;
  const upNonBMC = choices.filter((c) => c.isUp && !isBMCNic(c.name));
  if (upNonBMC.length === 1) return upNonBMC[0].name;
  return hasMatch ? masterUplink : "";
}

export function localUplink(n: Network, hostID: string): string {
  return (
    n.host_uplinks?.find((m) => m.host_id === hostID)?.uplink ||
    (hostID === n.host_id ? n.uplink || "" : "")
  );
}

export function uplinkMethod(n: Network, hostID: string): string {
  if (hostID === n.host_id) return "Master";
  const method = n.host_uplinks?.find((m) => m.host_id === hostID)?.method;
  return method === "detected" ? "Detected" : method === "manual" ? "Manual" : "-";
}

export function networkMemberState(
  n: Network,
  a: NonNullable<Network["member_access"]>[number],
): string {
  if (a.error) return a.error;
  if (resourceGeneration(a.generation) !== resourceGeneration(n.generation)) return "converging";
  return a.uplink_present ? "ready" : "pending";
}

// Stale or revoked hosts always report Unknown for network readiness.
export function networkHostAccess(
  n: Network,
  hosts: Host[],
  unavailable = false,
): NetworkHostReadiness[] {
  const owner = hosts.find((h) => h.id === n.host_id)?.hostname || n.host_id;
  return hosts.map((host) => {
    const row = (
      tone: NetworkHostReadiness["tone"],
      label: string,
      statusKey: string,
      detail = "",
    ): NetworkHostReadiness => ({ host, tone, label, statusKey, detail });

    if (unavailable) {
      return row("unknown", "Unknown", "unknown", "Controller inventory is unavailable.");
    }
    if (n.kind === "private") {
      const access = n.member_access?.find((a) => a.host_id === host.id);
      if (host.revoked || host.connection !== "fresh" || !access) {
        return row(
          "unknown",
          "Unknown",
          "unknown",
          access?.error || "Waiting for this host's private network paths to be checked.",
        );
      }
      if (networkUsable(n, host.id, hosts as unknown as ManagedHost[])) {
        return access.state === "degraded"
          ? row("warn", "Degraded", "degraded", `Private network · MTU ${access.effective_mtu}`)
          : row("ok", "Accessible", "ready", `Private network · MTU ${access.effective_mtu}`);
      }
      return access.state === "needs_configuration"
        ? row(
            "warn",
            "Needs configuration",
            "needs_attention",
            access.error || "Configure a transport address on this host.",
          )
        : row(
            "unknown",
            "Unknown",
            "unknown",
            access.error || "This host's private network paths have not been checked yet.",
          );
    }
    if (n.kind === "shared") {
      if (!n.bridges) return row("unknown", "Unknown", "unknown", "Host bridge details are unavailable.");
      if (!n.bridges.some((b) => b.host_id === host.id)) return row("neutral", "Not included", "stopped");
    }
    if (n.kind !== "vlan" && n.kind !== "shared" && host.id !== n.host_id) {
      return row("neutral", "No access", "stopped", `Host network on ${owner}; it exists only there.`);
    }
    if (host.revoked || host.connection !== "fresh") {
      return row(
        "unknown",
        "Unknown",
        "unknown",
        "The host is not reporting, so its network state is not current.",
      );
    }
    const a = n.kind === "shared" ? sharedAccess(n, host.id, hosts)
      : n.kind === "vlan" ? n.member_access?.find((item) => item.host_id === host.id) : undefined;
    if (!a && host.id === n.host_id && n.kind !== "shared") {
      return n.status === "succeeded"
        ? row("ok", "Accessible", "ready", "Confirmed by this host when the network was registered.")
        : row("unknown", "Unknown", "unknown", "The host has not confirmed this network yet.");
    }
    if (!a) {
      return row(
        "unknown",
        "Unknown",
        "unknown",
        "The cluster master has not reported this host's state for this network.",
      );
    }
    const uplink = localUplink(n, host.id);
    if (!uplink && a.error?.endsWith("detecting")) {
      return row("warn", "Detecting", "pending", a.error);
    }
    if (!uplink && a.error?.endsWith("map an uplink")) {
      return row("warn", "Needs uplink", "needs_attention", a.error);
    }
    if (a.error === "awaiting member reconciliation") {
      return row("warn", "Checking", "pending", "Waiting for a current check from this host.");
    }
    const state = networkMemberState(n, a);
    if (state === "ready") {
      return row(
        "ok",
        "Accessible",
        "ready",
        `Bridge ${a.bridge || "present"}${uplink ? ` on uplink ${uplink}` : ""}.`,
      );
    }
    if (state === "converging") {
      return row("warn", "Applying", "pending", "This host has not applied the current settings yet.");
    }
    if (state === "pending") {
      return row(
        "warn",
        "Uplink missing",
        "degraded",
        `This host does not report the uplink NIC${uplink ? ` ${uplink}` : ""}.`,
      );
    }
    return row("bad", "Error", "error", state);
  });
}

export function networkHealthSummary(
  n: Network,
  hosts: Host[],
  unavailable = false,
): NetworkHealthSummary {
  const activeHosts = hosts.filter((h) => !h.revoked);
  const lights = networkHostAccess(n, n.kind === "shared" && !n.bridges ? [] : activeHosts, unavailable).filter(
    (a) => a.tone !== "neutral",
  );
  const readyCount = lights.filter((a) => a.tone === "ok").length;
  const totalCount = lights.length;
  const unknownCount = lights.filter((a) => a.tone === "unknown").length;

  if (unavailable) {
    return {
      tone: "neutral",
      statusKey: "unknown",
      label: "Unknown",
      error: "",
      readyCount: 0,
      totalCount,
      unknownCount: totalCount,
    };
  }
  if (n.status !== "succeeded") {
    const tone =
      n.status === "failed"
        ? "bad"
        : n.status === "needs_attention"
          ? "warn"
          : "neutral";
    return {
      tone,
      statusKey: n.status,
      label: statusLabel(n.status),
      error: n.error || "",
      readyCount,
      totalCount,
      unknownCount,
    };
  }

  const bad = lights.filter((a) => a.tone === "bad");
  const warn = lights.filter((a) => a.tone === "warn");
  const count = (found: NetworkHostReadiness[]) =>
    `${found.length} of ${totalCount} host${totalCount === 1 ? "" : "s"}`;

  if (bad.length) {
    return {
      tone: "bad",
      statusKey: "error",
      label: `Error on ${count(bad)}`,
      error: bad.map((a) => `${a.host.hostname}: ${a.detail || a.label}`).join("; "),
      readyCount,
      totalCount,
      unknownCount,
    };
  }
  if (unknownCount > 0 || totalCount === 0) {
    return {
      tone: "neutral",
      statusKey: "unknown",
      label: totalCount > 0 ? `Unknown on ${unknownCount} of ${totalCount}` : "Unknown",
      error: "",
      readyCount,
      totalCount,
      unknownCount,
    };
  }
  if (warn.length && warn.every((a) => a.label === "Checking")) {
    return {
      tone: "neutral",
      statusKey: "pending",
      label: `Checking ${count(warn)}`,
      error: "",
      readyCount,
      totalCount,
      unknownCount,
    };
  }
  if (warn.length) {
    return {
      tone: "warn",
      statusKey: "needs_attention",
      label: `Attention on ${count(warn)}`,
      error: "",
      readyCount,
      totalCount,
      unknownCount,
    };
  }
  return {
    tone: "ok",
    statusKey: "healthy",
    label: "Healthy",
    error: "",
    readyCount,
    totalCount,
    unknownCount,
  };
}

export function networkKindLabel(n: Network): string {
  if (n.kind === "private") return "Private VXLAN";
  if (n.kind === "shared") return "Shared";
  if (n.kind === "vlan") return n.vlan ? `VLAN ${n.vlan}` : "Untagged VLAN";
  if (n.kind === "bridge") return "Host bridge";
  if (n.kind === "network") return "Libvirt network";
  return n.kind || "Network";
}

export function networkKindColor(n: Network): string {
  return n.kind === "private" ? "violet" : n.kind === "shared" ? "teal" : n.kind === "vlan" ? "nexBlue" : "gray";
}

export function networkSubtitle(n: Network, hosts: Host[]): string {
  const active = hosts.filter((h) => !h.revoked);
  const span = `${active.length} ${active.length === 1 ? "host" : "hosts"}`;
  if (n.kind === "private") {
    const parts = ["Private network"];
    if (n.private?.vni) parts.push(`VNI ${n.private.vni}`);
    if (n.private?.mtu) parts.push(`MTU ${n.private.mtu}`);
    parts.push(span);
    return parts.join(" · ");
  }
  if (n.kind === "vlan") {
    return `${n.vlan ? `VLAN ${n.vlan}` : "Untagged VLAN"}${n.uplink ? ` · ${n.uplink}` : ""} · ${span}`;
  }
  if (n.kind === "shared") return n.bridges ? `Shared network · ${n.bridges.length} of ${span}` : "Shared network";
  const owner = hosts.find((h) => h.id === n.host_id)?.hostname || n.host_id;
  const kind = n.kind === "bridge" ? "Bridge" : n.kind === "network" ? "Libvirt network" : n.kind || "Host network";
  return owner ? `${kind} · ${owner}` : kind;
}

export function attachedVMsForNetwork(n: Network, vms: VM[]): VM[] {
  return vms.filter(
    (v) =>
      v.cluster_id === n.cluster_id &&
      Boolean(v.spec?.nics?.some((nic) => nic.network_id === n.id)),
  );
}

export function attachedAppsForNetwork(n: Network, ctx: ShellContext): AppStatus[] {
  const apps = ctx.apps?.reports?.[n.cluster_id]?.applications ?? [];
  return apps.filter(
    (app) =>
      app.application.settings.primary_network === n.id ||
      Boolean(app.application.settings.networks?.some((an) => an.network_id === n.id)) ||
      Boolean(app.networks?.some((an) => an.network_id === n.id)),
  );
}

export function privateNetworkAvailable(hosts: Host[], masterHostID: string): boolean {
  return Boolean(masterHostID) && hosts.some((h) => !h.revoked);
}

export function managedBondAvailable(hosts: Host[]): boolean {
  const active = hosts.filter((h) => !h.revoked);
  return active.length > 0 && active.every((h) => readyHost(h));
}

export function newNetworkMasterBlocker(hosts: Host[], masterHostID: string): string {
  const master = hosts.find((h) => h.id === masterHostID);
  if (!master) return "The cluster master is not known to Nex Controller.";
  return readyHost(master)
    ? ""
    : `${hostDownReason(master)} Adding this network needs the cluster master.`;
}

export function bondRequestRejected(failure: unknown): boolean {
  return [400, 409].includes((failure as { status?: number } | null)?.status || 0);
}

export function bondTransportBindings(parent: BondNetworkOperation): BondBinding[] {
  const selected = new Set(parent.network?.private?.bindings?.map((b) => b.host_id));
  return parent.bond?.bindings.filter((b) => selected.has(b.host_id)) || [];
}

// Inline bond editor

type InlineBondEditorProps = {
  hosts: Host[];
  initial?: BondIntent | null;
  busy: boolean;
  onSave: (intent: BondIntent) => void;
  onCancel: () => void;
};

function InlineBondEditor({ hosts, initial, busy, onSave, onCancel }: InlineBondEditorProps) {
  const activeHosts = useMemo(() => hosts.filter((h) => !h.revoked), [hosts]);
  const [name, setName] = useState(initial?.name || "");
  const [mode, setMode] = useState(initial?.mode || "active-backup");
  const [bindings, setBindings] = useState<BondBinding[]>(
    () =>
      initial?.bindings.map((b) => ({
        host_id: b.host_id,
        mtu: b.mtu,
        members: b.members.map((m) => ({ ...m })),
      })) || [],
  );
  const [error, setError] = useState("");

  const handleSave = () => {
    if (!name.trim()) {
      setError("Enter a name for the new bond.");
      return;
    }
    if (!bindings.length || bindings.some((b) => b.members.length < 2)) {
      setError("Choose at least two physical interfaces on each selected host.");
      return;
    }
    setError("");
    onSave({ name: name.trim(), mode, bindings });
  };

  return (
    <Paper withBorder radius="md" p="md" bg="var(--nex-surface-subtle)">
      <Stack gap="sm">
        <Group justify="space-between" align="center">
          <Group gap="xs">
            <IconBond size={16} aria-hidden="true" />
            <Text size="sm" fw={600}>
              {initial ? "Edit bonded uplink draft" : "New bonded uplink"}
            </Text>
          </Group>
        </Group>

        <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
          <TextInput
            label="Bond name"
            placeholder="e.g. uplink-bond0"
            maxLength={128}
            required
            value={name}
            disabled={busy}
            onChange={(e) => setName(e.currentTarget.value)}
          />
          <Select
            label="Bond mode"
            value={mode}
            disabled={busy}
            data={[
              { value: "active-backup", label: "Active-backup" },
              { value: "802.3ad", label: "LACP (802.3ad)" },
            ]}
            onChange={(val) => val && setMode(val)}
          />
        </SimpleGrid>

        {mode === "802.3ad" && (
          <InlineAlert tone="warn">
            <Text size="xs">Configure matching LACP ports on your switch before applying.</Text>
          </InlineAlert>
        )}

        <Stack gap="xs">
          {activeHosts.map((host) => {
            const binding = bindings.find((b) => b.host_id === host.id);
            const choices = hostManagedExtra(host)?.bond_member_choices || [];
            const updateBinding = (next: BondBinding) =>
              setBindings((cur) => cur.map((b) => (b.host_id === host.id ? next : b)));

            return (
              <Paper key={host.id} withBorder radius="sm" p="sm">
                <Stack gap="xs">
                  <Checkbox
                    label={
                      <Group gap={6}>
                        <Text size="xs" fw={600}>
                          {host.hostname}
                        </Text>
                        {host.connection !== "fresh" && (
                          <StatusBadge status={host.connection} size="xs" />
                        )}
                      </Group>
                    }
                    checked={Boolean(binding)}
                    disabled={busy || host.connection !== "fresh"}
                    onChange={(e) => {
                      const checked = e.currentTarget.checked;
                      setBindings((cur) =>
                        checked
                          ? [...cur, { host_id: host.id, mtu: 1500, members: [] }]
                          : cur.filter((b) => b.host_id !== host.id),
                      );
                    }}
                  />

                  {binding && (
                    <Stack gap="xs" pl="md">
                      {choices.length === 0 ? (
                        <Text size="xs" c="dimmed">
                          Waiting for Nex Core&apos;s physical interface checks.
                        </Text>
                      ) : (
                        <Stack gap={6}>
                          {choices.map((choice) => {
                            const selected = binding.members.some(
                              (m) =>
                                m.name === choice.name &&
                                m.permanent_mac === choice.permanent_mac,
                            );
                            return (
                              <Checkbox
                                key={choice.name}
                                size="xs"
                                checked={selected}
                                disabled={busy || !choice.permanent_mac || !choice.eligible}
                                label={
                                  <Group gap={6} wrap="wrap">
                                    <Text size="xs" fw={600} ff="monospace">
                                      {choice.name}
                                    </Text>
                                    <Text size="xs" c="dimmed" ff="monospace">
                                      {choice.permanent_mac || "Identity unavailable"}
                                    </Text>
                                    {choice.requires_stage && (
                                      <Badge size="xs" color="orange" variant="light">
                                        Staged management confirmation
                                      </Badge>
                                    )}
                                    {!choice.eligible && (
                                      <Text size="xs" c="dimmed">
                                        {choice.reason || "Unavailable"}
                                      </Text>
                                    )}
                                  </Group>
                                }
                                onChange={(e) => {
                                  const checked = e.currentTarget.checked;
                                  if (!choice.permanent_mac) return;
                                  updateBinding({
                                    ...binding,
                                    members: checked
                                      ? [
                                          ...binding.members,
                                          {
                                            name: choice.name,
                                            permanent_mac: choice.permanent_mac,
                                          },
                                        ]
                                      : binding.members.filter((m) => m.name !== choice.name),
                                  });
                                }}
                              />
                            );
                          })}
                        </Stack>
                      )}

                      <NumberInput
                        label="Link MTU"
                        size="xs"
                        min={576}
                        max={65535}
                        value={binding.mtu}
                        disabled={busy}
                        maw={160}
                        onChange={(val) =>
                          updateBinding({
                            ...binding,
                            mtu: typeof val === "number" && Number.isFinite(val) ? val : 1500,
                          })
                        }
                      />
                    </Stack>
                  )}
                </Stack>
              </Paper>
            );
          })}
        </Stack>

        {error && (
          <InlineAlert tone="error">
            <Text size="xs">{error}</Text>
          </InlineAlert>
        )}

        <Group justify="flex-end" gap="xs">
          <Button type="button" size="xs" variant="default" disabled={busy} onClick={onCancel}>
            Back
          </Button>
          <Button type="button" size="xs" color="nexBlue" disabled={busy} onClick={handleSave}>
            Use this bond
          </Button>
        </Group>
      </Stack>
    </Paper>
  );
}

// Network registration and editing

type CreateNetworkMode = "vlan" | "shared" | "private" | "host";

export type NetworkFormModalProps = {
  opened: boolean;
  mode: "create" | "edit";
  network?: Network | null;
  defaultClusterID: string;
  ctx: ShellContext;
  onClose: () => void;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
  onOpenHostMappings?: (network: Network) => void;
};

export function NetworkFormModal({
  opened,
  mode,
  network,
  defaultClusterID,
  ctx,
  onClose,
  onNotify,
  onOpenHostMappings,
}: NetworkFormModalProps) {
  const { data, access, unavailable, reload } = ctx;
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  // Clusters the operator is allowed to manage networks in
  const manageableClusters = useMemo(
    () =>
      data.clusters.filter((c) =>
        allows(access, "network.manage", clusterPlace(data, c.id)),
      ),
    [data, access],
  );

  const initialClusterID = useMemo(() => {
    if (mode === "edit" && network) return network.cluster_id;
    if (
      defaultClusterID &&
      defaultClusterID !== "*" &&
      manageableClusters.some((c) => c.id === defaultClusterID)
    ) {
      return defaultClusterID;
    }
    return manageableClusters[0]?.id || data.clusters[0]?.id || "";
  }, [mode, network, defaultClusterID, manageableClusters, data.clusters]);

  const [targetClusterID, setTargetClusterID] = useState(initialClusterID);
  const [createMode, setCreateMode] = useState<CreateNetworkMode>("vlan");
  const [name, setName] = useState("");
  const [vlanID, setVlanID] = useState<number | string>(100);
  const [masterUplink, setMasterUplink] = useState("");
  const [memberUplinks, setMemberUplinks] = useState<Record<string, string>>({});
  const [sharedBridges, setSharedBridges] = useState<HostBridge[]>([]);
  const [privateMTU, setPrivateMTU] = useState<number | string>(1450);
  const [privateTransports, setPrivateTransports] = useState<Record<string, string>>({});
  const [inlineBond, setInlineBond] = useState<BondIntent | null>(null);
  const [editingBond, setEditingBond] = useState(false);

  // Host bridge / libvirt network fields
  const [hostNetHostID, setHostNetHostID] = useState("");
  const [hostNetKind, setHostNetKind] = useState<"bridge" | "network">("bridge");
  const [hostNetSource, setHostNetSource] = useState("");

  // Request submission & idempotency
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestLock = useRef(false);
  const editSnapshotRef = useRef<{
    id: string;
    name: string;
    bridges: HostBridge[];
    body: { cluster_id: string; expected_generation: number };
  } | null>(null);
  const editRequestsRef = useRef<Record<string, { key: string; id: string }>>({});

  const activeCluster: Cluster | undefined = useMemo(
    () => data.clusters.find((c) => c.id === targetClusterID),
    [data.clusters, targetClusterID],
  );
  const masterHostID = activeCluster?.master_host_id || "";
  const clusterHosts = useMemo(
    () => data.hosts.filter((h) => h.cluster_id === targetClusterID && !h.revoked),
    [data.hosts, targetClusterID],
  );
  const masterHost = useMemo(
    () => clusterHosts.find((h) => h.id === masterHostID),
    [clusterHosts, masterHostID],
  );
  const clusterNetworks = useMemo(
    () => data.networks.filter((n) => n.cluster_id === targetClusterID),
    [data.networks, targetClusterID],
  );

  // Reset form cleanly whenever modal opens or mode/network changes
  useEffect(() => {
    if (!opened) return;
    setError("");
    setBusy(false);
    setEditingBond(false);
    setInlineBond(null);

    if (mode === "edit" && network) {
      setTargetClusterID(network.cluster_id);
      setName(network.name);
      setSharedBridges(network.bridges || []);
      editSnapshotRef.current = {
        id: network.id,
        name: network.name,
        bridges: network.bridges || [],
        body: networkRemoveBody(network, network.cluster_id),
      };
      return;
    }

    editSnapshotRef.current = null;
    setTargetClusterID(initialClusterID);
    setCreateMode("vlan");
    setName("");
    setVlanID(100);
    setPrivateMTU(1450);
    setHostNetKind("bridge");
    setHostNetSource("");
  }, [opened, mode, network?.id, network?.cluster_id]);

  // Seed default master uplink, member uplinks, private transports, and host bridge host when cluster changes in create mode
  useEffect(() => {
    if (!opened || mode !== "create") return;
    const master = clusterHosts.find((h) => h.id === masterHostID);
    const masterChoices = uplinkChoices(master);
    const defaultMasterNic =
      masterChoices.find((c) => c.isUp && !isBMCNic(c.name))?.name ||
      masterChoices[0]?.name ||
      "";
    setMasterUplink(defaultMasterNic);

    const nextMembers: Record<string, string> = {};
    for (const h of clusterHosts) {
      if (h.id !== masterHostID && readyHost(h)) {
        nextMembers[h.id] = defaultVLANUplink(h, defaultMasterNic);
      }
    }
    setMemberUplinks(nextMembers);

    const nextTransports: Record<string, string> = {};
    const mtuNum = typeof privateMTU === "number" ? privateMTU : Number(privateMTU || 1450);
    for (const h of clusterHosts) {
      const choices = (hostManagedExtra(h)?.private_transports || []).filter(
        (t) => !isDockerBridge(t.interface),
      );
      const eligible = choices.filter((t) => t.eligible && t.max_guest_mtu >= mtuNum);
      if (eligible.length === 1) {
        nextTransports[h.id] = privateTransportValue(eligible[0]);
      }
    }
    setPrivateTransports(nextTransports);

    const defaultReadyHost =
      (master && readyHost(master) ? master.id : clusterHosts.find((h) => readyHost(h))?.id) ||
      "";
    setHostNetHostID(defaultReadyHost);
    setHostNetSource("");
    setSharedBridges([]);
    setInlineBond(null);
    setEditingBond(false);
  }, [opened, mode, targetClusterID, masterHostID]);

  // Update member VLAN defaults when masterUplink changes
  const handleSelectMasterUplink = (uplink: string) => {
    setMasterUplink(uplink);
    setInlineBond(null);
    setMemberUplinks((prev) => {
      const next: Record<string, string> = { ...prev };
      for (const h of clusterHosts) {
        if (h.id !== masterHostID && readyHost(h)) {
          next[h.id] = defaultVLANUplink(h, uplink);
        }
      }
      return next;
    });
  };

  const place = targetClusterID ? clusterPlace(data, targetClusterID) : {};
  const manageWhy = allows(access, "network.manage", place)
    ? ""
    : refusal("change networks");

  const masterUplinkChoices = useMemo(() => uplinkChoices(masterHost), [masterHost]);
  const bondSupported = useMemo(() => managedBondAvailable(clusterHosts), [clusterHosts]);
  const privateSupported = useMemo(
    () => privateNetworkAvailable(clusterHosts, masterHostID),
    [clusterHosts, masterHostID],
  );
  const masterBlocker = useMemo(
    () => (createMode === "shared" || (createMode === "vlan" && !inlineBond) ? newNetworkMasterBlocker(clusterHosts, masterHostID) : ""),
    [createMode, inlineBond, clusterHosts, masterHostID],
  );

  const selectedBridgeHost = useMemo(
    () => clusterHosts.find((h) => h.id === hostNetHostID),
    [clusterHosts, hostNetHostID],
  );
  const availableHostBridges = useMemo(() => {
    const nics = selectedBridgeHost?.inventory?.nics || [];
    return nics.filter(
      (n) =>
        n.kind === "bridge" &&
        !isDockerBridge(n.name) &&
        !clusterNetworks.some((net) => net.host_id === hostNetHostID && net.source === n.name),
    );
  }, [selectedBridgeHost, clusterNetworks, hostNetHostID]);

  const duplicateName =
    mode === "create" &&
    Boolean(name.trim()) &&
    clusterNetworks.some((n) => n.name.toLowerCase() === name.trim().toLowerCase());

  const requests = networkRequests(ctx.session.username, targetClusterID);
  const pending = mode === "create" ? requests.get("network") : undefined;

  async function sendRegistration(saved: { payload: string; id: string }, replaying = false) {
    if (requestLock.current || busy || unavailable || manageWhy) return;
    requestLock.current = true;
    setBusy(true);
    setError("");
    try {
      const body = JSON.parse(saved.payload);
      await apiRef.current("networks", "POST", { ...body, request_id: saved.id });
      requests.set("network", undefined, saved.id);
      onNotify(`Network registration requested for ${body.name}.`, { tone: "success" });
      onClose();
      await reload();
    } catch (e) {
      const code = (e as Error & { status?: number }).status;
      const refused = [400, 413, 507].includes(code ?? 0) || (!replaying && [401, 403, 404].includes(code ?? 0));
      if (refused) {
        requests.set("network", undefined, saved.id);
      } else if (code === 409) {
        try {
          const ops = await apiRef.current<{ request_id: string }[]>("operations");
          if (ops.length < 1000 && !ops.some((op) => op.request_id === saved.id)) {
            requests.set("network", undefined, saved.id);
          }
        } catch {
          // Keep the original request if its admission cannot be determined.
        }
      }
      setError((e as Error).message);
    } finally {
      requestLock.current = false;
      setBusy(false);
    }
  }

  async function submitCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (requestLock.current || busy || unavailable || manageWhy || requests.get("network")) return;
    setError("");

    const trimmedName = name.trim();
    const issue = networkNameIssue(trimmedName);
    if (issue) {
      setError(issue);
      return;
    }
    if (duplicateName) {
      setError(`A network named ${trimmedName} is already listed in this cluster.`);
      return;
    }
    if (!targetClusterID) {
      setError("Select a cluster for this network.");
      return;
    }

    let payload: Record<string, unknown>;

    try {
      if (createMode === "vlan") {
        const parsedVlan = typeof vlanID === "number" ? vlanID : Number(vlanID);
        if (!Number.isInteger(parsedVlan) || parsedVlan < 0 || parsedVlan > 4094) {
          setError("VLAN ID must be a whole number between 0 (untagged) and 4094.");
          return;
        }
        if (inlineBond) {
          if (!bondSupported) {
            setError("Creating a bonded uplink requires every active cluster host to be online and reporting.");
            return;
          }
          if (!inlineBond.bindings.some((b) => b.host_id === masterHostID)) {
            setError("Choose physical bond members on the cluster master.");
            return;
          }
          payload = {
            name: trimmedName,
            host_id: masterHostID,
            cluster_id: targetClusterID,
            kind: "vlan",
            vlan: parsedVlan,
            bond: inlineBond,
          };

        } else {
          if (masterBlocker) {
            setError(masterBlocker);
            return;
          }
          if (!masterUplink) {
            setError(
              `Choose an uplink interface on ${masterHost?.hostname || masterHostID}, the cluster master.`,
            );
            return;
          }
          const hostUplinks: HostUplink[] = clusterHosts
            .filter((h) => h.id !== masterHostID && Boolean(memberUplinks[h.id]))
            .map((h) => ({ host_id: h.id, uplink: memberUplinks[h.id] }));

          payload = {
            name: trimmedName,
            host_id: masterHostID,
            cluster_id: targetClusterID,
            kind: "vlan",
            uplink: masterUplink,
            vlan: parsedVlan,
            ...(hostUplinks.length > 0 ? { host_uplinks: hostUplinks } : {}),
          };
        }
      } else if (createMode === "shared") {
        if (masterBlocker) {
          setError(masterBlocker);
          return;
        }
        if (!sharedBridges.length) {
          setError("Tick a bridge on at least one host.");
          return;
        }
        payload = sharedNetworkBody(trimmedName, targetClusterID, masterHostID, sharedBridges);
      } else if (createMode === "private") {
        if (!privateSupported) {
          setError("A private network requires the cluster master and at least one active host.");
          return;
        }
        const mtuNum = typeof privateMTU === "number" ? privateMTU : Number(privateMTU || 1450);
        if (!Number.isInteger(mtuNum) || mtuNum < 1280 || mtuNum > 9216) {
          setError("Guest MTU must be between 1280 and 9216 bytes.");
          return;
        }
        if (inlineBond) {
          if (!bondSupported) {
            setError("Creating a bonded transport requires every active cluster host to be online and reporting.");
            return;
          }
          if (!inlineBond.bindings.some((b) => b.host_id === masterHostID)) {
            setError("Choose physical bond members on the cluster master.");
            return;
          }
          payload = {
            name: trimmedName,
            host_id: masterHostID,
            cluster_id: targetClusterID,
            kind: "private",
            bond: inlineBond,
            private: {
              mtu: mtuNum,
              bindings: inlineBond.bindings.map((b) => ({ host_id: b.host_id })),
            },
          };

        } else {
          const bindings: PrivateBinding[] = [];
          for (const h of clusterHosts) {
            const rawVal = privateTransports[h.id];
            if (!rawVal) continue;
            const parsed = parsePrivateTransportValue(rawVal);
            if (!parsed) {
              setError("Select a reported transport address.");
              return;
            }
            const reported = hostManagedExtra(h)?.private_transports?.find(
              (opt) => privateTransportValue(opt) === rawVal,
            );
            if (!reported?.eligible) {
              setError(`Select an available transport address on ${h.hostname}.`);
              return;
            }
            if (mtuNum > reported.max_guest_mtu) {
              setError(
                `${h.hostname} supports guest MTU up to ${reported.max_guest_mtu} on this transport. Choose another path or lower Guest MTU.`,
              );
              return;
            }
            bindings.push({
              host_id: h.id,
              interface: parsed[0],
              address: parsed[1],
              ...(parsed[2] ? { bond_id: parsed[2] } : {}),
            });
          }
          if (!bindings.some((b) => b.host_id === masterHostID)) {
            setError("Select the cluster master's transport address.");
            return;
          }
          payload = {
            name: trimmedName,
            host_id: masterHostID,
            cluster_id: targetClusterID,
            kind: "private",
            private: { mtu: mtuNum, bindings },
          };

        }
      } else {
        if (!hostNetHostID) {
          setError("Select an online host for this bridge or libvirt network.");
          return;
        }
        const src = hostNetSource.trim();
        if (!src || src.length > 63) {
          setError("Enter an existing bridge or libvirt network name (1–63 characters).");
          return;
        }
        payload = {
          name: trimmedName,
          host_id: hostNetHostID,
          cluster_id: targetClusterID,
          kind: hostNetKind,
          source: src,
        };
      }
    } catch (e) {
      setError((e as Error).message);
      return;
    }

    const saved = { payload: JSON.stringify(payload), id: crypto.randomUUID() };
    requests.set("network", saved);
    await sendRegistration(saved);
  }

  const editShared = mode === "edit" && network?.kind === "shared";
  const editBody = (snapshot: NonNullable<typeof editSnapshotRef.current>) => {
    if (!validResourceName(name)) return null;
    if (editShared) return sharedNetworkChanges(snapshot, name, sharedBridges);
    return renameChanged(snapshot.name, name) ? networkRenameBody(snapshot.body, name) : null;
  };

  async function submitEdit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const snapshot = editSnapshotRef.current;
    if (!network || !snapshot || busy || unavailable || manageWhy) return;
    const body = editBody(snapshot);
    if (!body) return;
    if (editShared && !sharedBridges.length) {
      setError("Tick a bridge on at least one host.");
      return;
    }
    const scope = `network:${snapshot.id}:edit`;
    const request_id = stableRequestID(editRequestsRef.current, scope, body);

    setBusy(true);
    setError("");
    try {
      await apiRef.current(`networks/${encodeURIComponent(snapshot.id)}`, "PATCH", {
        request_id,
        ...body,
      });
      delete editRequestsRef.current[scope];
      await reload();
      onNotify(
        editShared ? `Changes to ${snapshot.name} requested.` : `Rename requested for ${snapshot.name}.`,
        { tone: "success" },
      );
      onClose();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  // Edit mode UI
  if (mode === "edit" && network) {
    const removable = networkRemovable(network);
    const editMasterDown = hostBlocker(masterHost);
    const editBlocker = lifecycleBlocker({
      unavailable,
      inFlight: busy,
      ready: Boolean(network.id) && network.status === "succeeded",
      hostDown: editMasterDown,
    });
    const canSubmitEdit =
      removable &&
      !manageWhy &&
      !editBlocker &&
      Boolean(editSnapshotRef.current && editBody(editSnapshotRef.current));

    return (
      <Modal
        opened={opened}
        onClose={busy ? () => {} : onClose}
        title={`Edit network · ${network.name}`}
        zIndex={300} // above the drawer it can be opened from
        centered
        size={editShared ? "lg" : "md"}
        radius="md"
        closeOnClickOutside={!busy}
        closeOnEscape={!busy}
        withCloseButton={!busy}
      >
        <form onSubmit={submitEdit}>
          <Stack gap="md">
            {!removable ? (
              <InlineAlert tone="warn">
                <Text size="xs">
                  {network.name} is a host-local {networkKindLabel(network).toLowerCase()} managed directly on its host. Nex Core does not rename or re-plumb host-automatic bridges or existing libvirt networks.
                </Text>
              </InlineAlert>
            ) : (
              <>
                {!editShared && (
                  <Text size="xs" c="dimmed">
                    The cluster master records the new name and every member host converges on its next pass. Existing VMs, applications, VLAN tags, and VXLAN settings stay uninterrupted.
                  </Text>
                )}

                <TextInput
                  label="Network name"
                  required
                  maxLength={100}
                  value={name}
                  disabled={busy || Boolean(manageWhy) || Boolean(editBlocker)}
                  onChange={(e) => setName(e.currentTarget.value)}
                  error={name.trim() && !validResourceName(name) ? networkNameIssue(name) : undefined}
                  data-autofocus
                />

                {editShared ? (
                  <SharedBridgePicker
                    hosts={data.hosts.filter(
                      (h) => h.cluster_id === network.cluster_id && (!h.revoked || network.bridges?.some((b) => b.host_id === h.id)),
                    )}
                    networks={clusterNetworks}
                    vms={data.vms}
                    edited={network}
                    value={sharedBridges}
                    disabled={busy || Boolean(manageWhy) || Boolean(editBlocker)}
                    onChange={(next) => {
                      setSharedBridges(next);
                      setError("");
                    }}
                  />
                ) : (
                  <Paper withBorder radius="sm" p="sm" bg="var(--nex-surface-subtle)">
                    <Stack gap={6}>
                      <Group justify="space-between" wrap="wrap">
                        <Text size="xs" fw={600}>
                          {network.kind === "private"
                            ? "Per-host transport mappings"
                            : "Per-host member uplinks"}
                        </Text>
                        {onOpenHostMappings && (
                          <Button
                            type="button"
                            size="compact-xs"
                            variant="light"
                            color="nexBlue"
                            onClick={() => {
                              onClose();
                              onOpenHostMappings(network);
                            }}
                          >
                            {network.kind === "private" ? "Edit host mappings" : "Edit member uplinks"}
                          </Button>
                        )}
                      </Group>
                      <Text size="xs" c="dimmed">
                        {network.kind === "private"
                          ? "Host transport interfaces and addresses can be updated anytime in the Network Inspector without removing this network. VNI and guest MTU are fixed at creation."
                          : "Member host uplinks can be changed anytime in the Network Inspector even while VMs are attached. To change the VLAN ID or cluster master uplink, remove and re-add the network."}
                      </Text>
                    </Stack>
                  </Paper>
                )}
              </>
            )}

            {(manageWhy || editBlocker) && removable && (
              <InlineAlert tone="warn">
                <Text size="xs">{manageWhy || editBlocker}</Text>
              </InlineAlert>
            )}

            {error && (
              <InlineAlert tone="error">
                <Text size="xs">{error}</Text>
              </InlineAlert>
            )}

            <Group justify="flex-end" gap="sm">
              <Button type="button" variant="default" disabled={busy} onClick={onClose}>
                Cancel
              </Button>
              {removable && (
                <Button
                  type="submit"
                  color="nexBlue"
                  loading={busy}
                  disabled={!canSubmitEdit}
                >
                  {editShared ? "Save" : "Save name"}
                </Button>
              )}
            </Group>
          </Stack>
        </form>
      </Modal>
    );
  }

  if (pending) {
    const { name } = JSON.parse(pending.payload);
    return (
      <Modal opened={opened} onClose={busy ? () => {} : onClose} title="Retry network registration"
        closeOnEscape={!busy} closeOnClickOutside={!busy} withCloseButton={!busy} centered>
        <Stack>
          <InlineAlert tone="warn">The result of registering {name} in {activeCluster?.name} is unknown.</InlineAlert>
          {error && <InlineAlert tone="error">{error}</InlineAlert>}
          <Group justify="flex-end">
            <Button variant="default" onClick={onClose} disabled={busy}>Close</Button>
            <Button onClick={() => void sendRegistration(pending, true)} loading={busy}
              disabled={unavailable || Boolean(manageWhy)}>Resend same request</Button>
          </Group>
        </Stack>
      </Modal>
    );
  }

  // Create mode UI
  const mtuNum = typeof privateMTU === "number" ? privateMTU : Number(privateMTU || 1450);

  return (
    <Modal
      opened={opened}
      onClose={busy ? () => {} : onClose}
      title="Register network"
      centered
      size="lg"
      radius="md"
      closeOnClickOutside={!busy}
      closeOnEscape={!busy}
      withCloseButton={!busy}
    >
      <form onSubmit={submitCreate}>
        <Stack gap="md">
          {manageWhy && (
            <InlineAlert tone="warn">
              <Text size="xs">{manageWhy}</Text>
            </InlineAlert>
          )}

          {data.clusters.length > 1 && (
            <Select
              label="Cluster"
              required
              value={targetClusterID}
              disabled={busy}
              data={data.clusters.map((c) => {
                const site = data.sites.find((s) => s.id === c.site_id);
                const allowed = allows(access, "network.manage", clusterPlace(data, c.id));
                return {
                  value: c.id,
                  label: `${site ? `${site.name} · ` : ""}${c.name}${allowed ? "" : " (no permission)"}`,
                  disabled: !allowed,
                };
              })}
              onChange={(val) => val && setTargetClusterID(val)}
            />
          )}

          <Box>
            <Text size="xs" fw={600} mb={6}>
              Network type
            </Text>
            <Box style={{ overflowX: "auto", maxWidth: "100%" }}>
              <SegmentedControl
                fullWidth
                style={{ minWidth: 480 }}
                size="xs"
                value={createMode}
                disabled={busy}
                onChange={(val) => {
                  setCreateMode(val as CreateNetworkMode);
                  setInlineBond(null);
                  setEditingBond(false);
                  setError("");
                }}
                data={[
                  { label: "Cluster VLAN", value: "vlan" },
                  { label: "Shared Network", value: "shared" },
                  {
                    label: "Private VXLAN",
                    value: "private",
                    disabled: !privateSupported,
                  },
                  { label: "Host Bridge / Libvirt", value: "host" },
                ]}
              />
            </Box>
          </Box>

          <TextInput
            label="Network name"
            placeholder={
              createMode === "private"
                ? "e.g. App Overlay"
                : createMode === "vlan"
                  ? "e.g. VLAN 100 · Servers"
                  : createMode === "shared"
                    ? "e.g. VLAN1"
                    : "e.g. Management Bridge"
            }
            required
            maxLength={100}
            value={name}
            disabled={busy}
            onChange={(e) => setName(e.currentTarget.value)}
            error={
              duplicateName
                ? `A network named ${name.trim()} is already listed in this cluster.`
                : name.trim() && !validResourceName(name)
                  ? networkNameIssue(name)
                  : undefined
            }
            data-autofocus
          />

          {masterBlocker && (
            <InlineAlert tone="warn">
              <Text size="xs">{masterBlocker}</Text>
            </InlineAlert>
          )}

          {createMode === "shared" && (
            <SharedBridgePicker
              hosts={clusterHosts}
              networks={clusterNetworks}
              vms={data.vms}
              value={sharedBridges}
              disabled={busy}
              onChange={(next) => {
                setSharedBridges(next);
                setError("");
              }}
            />
          )}

          {/* Cluster VLAN fields */}
          {createMode === "vlan" && (
            <Stack gap="sm">
              <NumberInput
                label="VLAN ID"
                description="0 creates an untagged cluster bridge on the selected uplink; 1–4094 tags traffic with 802.1Q."
                required
                min={0}
                max={4094}
                step={1}
                allowDecimal={false}
                value={vlanID}
                disabled={busy}
                onChange={(val) => setVlanID(val)}
              />

              {editingBond ? (
                <InlineBondEditor
                  hosts={clusterHosts}
                  initial={inlineBond}
                  busy={busy}
                  onCancel={() => setEditingBond(false)}
                  onSave={(intent) => {
                    setInlineBond(intent);
                    setEditingBond(false);
                  }}
                />
              ) : (
                <>
                  <Group justify="space-between" align="center" wrap="wrap">
                    <Text size="xs" fw={600}>
                      Cluster master uplink ({masterHost?.hostname || masterHostID || "Unknown"})
                    </Text>
                    <Tooltip
                      label={
                        bondSupported
                          ? "Create a new multi-host bonded uplink together with this VLAN"
                          : "Requires all active cluster hosts to be online and reporting"
                      }
                    >
                      <Button
                        type="button"
                        size="compact-xs"
                        variant="light"
                        color="nexBlue"
                        leftSection={<IconBond size={14} />}
                        disabled={busy || !bondSupported}
                        onClick={() => setEditingBond(true)}
                      >
                        {inlineBond ? "Edit new bond draft" : "New bonded uplink…"}
                      </Button>
                    </Tooltip>
                  </Group>

                  {inlineBond ? (
                    <Paper withBorder radius="sm" p="sm" bg="var(--nex-surface-subtle)">
                      <Group justify="space-between" wrap="wrap">
                        <Group gap="xs">
                          <Badge color="nexBlue" variant="light" size="sm">
                            New bond
                          </Badge>
                          <Text size="xs" fw={600}>
                            {inlineBond.name}
                          </Text>
                          <Text size="xs" c="dimmed">
                            {inlineBond.mode} · {inlineBond.bindings.length} host
                            {inlineBond.bindings.length === 1 ? "" : "s"}
                          </Text>
                        </Group>
                        <Button
                          type="button"
                          size="compact-xs"
                          variant="subtle"
                          color="gray"
                          onClick={() => setInlineBond(null)}
                        >
                          Use existing NIC
                        </Button>
                      </Group>
                    </Paper>
                  ) : (
                    <>
                      {masterUplinkChoices.length > 0 ? (
                        <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="xs">
                          {masterUplinkChoices.map((nic) => {
                            const selected = masterUplink === nic.name;
                            return (
                              <UnstyledButton
                                key={nic.name}
                                type="button"
                                disabled={busy}
                                onClick={() => handleSelectMasterUplink(nic.name)}
                                style={{
                                  borderRadius: "var(--mantine-radius-sm)",
                                  border: selected
                                    ? "2px solid var(--mantine-color-nexBlue-5)"
                                    : "1px solid var(--nex-border)",
                                  backgroundColor: "var(--nex-surface-subtle)",
                                  padding: "8px 10px",
                                  textAlign: "left",
                                }}
                              >
                                <Group justify="space-between" wrap="nowrap" gap="xs">
                                  <Group gap={6} wrap="nowrap">
                                    <Text size="xs" fw={700} ff="monospace">
                                      {nic.name}
                                    </Text>
                                    {nic.kind === "bond" && (
                                      <Badge size="xs" variant="light" color="nexBlue">
                                        Bond
                                      </Badge>
                                    )}
                                    {nic.isManagement && (
                                      <Badge size="xs" variant="light" color="orange">
                                        Mgmt
                                      </Badge>
                                    )}
                                  </Group>
                                  <StatusBadge
                                    status={nic.isUp ? "up" : "down"}
                                    label={nic.isUp ? "UP" : "DOWN"}
                                    size="xs"
                                  />
                                </Group>
                                <Group gap={6} mt={4} wrap="wrap">
                                  {nic.speed && (
                                    <Text size="11px" c="dimmed">
                                      {nic.speed}
                                    </Text>
                                  )}
                                  {nic.mac && (
                                    <Text size="11px" c="dimmed" ff="monospace">
                                      {nic.mac}
                                    </Text>
                                  )}
                                </Group>
                              </UnstyledButton>
                            );
                          })}
                        </SimpleGrid>
                      ) : (
                        <InlineAlert tone="warn">
                          <Text size="xs">
                            No physical NICs or bonds reported on the cluster master yet. Wait for a fresh host inventory report.
                          </Text>
                        </InlineAlert>
                      )}

                      {clusterHosts.filter((h) => h.id !== masterHostID).length > 0 && (
                        <Paper withBorder radius="sm" p="sm">
                          <Stack gap="xs">
                            <Text size="xs" fw={600}>
                              Member host uplinks
                            </Text>
                            <Text size="xs" c="dimmed">
                              Defaults to the matching UP NIC or a member&apos;s sole UP interface. You can also edit member uplinks anytime after creation.
                            </Text>
                            {clusterHosts
                              .filter((h) => h.id !== masterHostID)
                              .map((host) => {
                                if (!readyHost(host)) {
                                  return (
                                    <Group key={host.id} justify="space-between" wrap="wrap">
                                      <Text size="xs" fw={500}>
                                        {host.hostname}
                                      </Text>
                                      <Text size="xs" c="dimmed">
                                        Offline or not reporting: map its uplink once it reconnects.
                                      </Text>
                                    </Group>
                                  );
                                }
                                const choices = uplinkChoices(host);
                                return (
                                  <Select
                                    key={host.id}
                                    size="xs"
                                    label={host.hostname}
                                    placeholder="Auto-detect on host"
                                    clearable
                                    value={memberUplinks[host.id] || null}
                                    disabled={busy}
                                    data={choices.map((c) => ({
                                      value: c.name,
                                      label: c.label,
                                    }))}
                                    onChange={(val) =>
                                      setMemberUplinks((prev) => ({
                                        ...prev,
                                        [host.id]: val || "",
                                      }))
                                    }
                                  />
                                );
                              })}
                          </Stack>
                        </Paper>
                      )}
                    </>
                  )}
                </>
              )}
            </Stack>
          )}

          {/* Private VXLAN overlay fields */}
          {createMode === "private" && (
            <Stack gap="sm">
              <Text size="xs" c="dimmed">
                Nex Core allocates the VXLAN VNI and bridge devices across participating hosts using explicit host transport addresses.
              </Text>

              <NumberInput
                label="Guest MTU"
                description="Default 1450 bytes fits standard 1500-byte underlay transports; increase on jumbo-frame transports."
                min={1280}
                max={9216}
                step={1}
                allowDecimal={false}
                required
                value={privateMTU}
                disabled={busy}
                onChange={(val) => setPrivateMTU(val)}
              />

              {editingBond ? (
                <InlineBondEditor
                  hosts={clusterHosts}
                  initial={inlineBond}
                  busy={busy}
                  onCancel={() => setEditingBond(false)}
                  onSave={(intent) => {
                    setInlineBond(intent);
                    setEditingBond(false);
                  }}
                />
              ) : (
                <>
                  <Group justify="space-between" align="center" wrap="wrap">
                    <Text size="xs" fw={600}>
                      Host transport addresses
                    </Text>
                    <Tooltip
                      label={
                        bondSupported
                          ? "Create a new bonded transport across hosts first"
                          : "Requires all active cluster hosts to be online and reporting"
                      }
                    >
                      <Button
                        type="button"
                        size="compact-xs"
                        variant="light"
                        color="nexBlue"
                        leftSection={<IconBond size={14} />}
                        disabled={busy || !bondSupported}
                        onClick={() => setEditingBond(true)}
                      >
                        {inlineBond ? "Edit bonded transport" : "Create bonded transport…"}
                      </Button>
                    </Tooltip>
                  </Group>

                  {inlineBond ? (
                    <Paper withBorder radius="sm" p="sm" bg="var(--nex-surface-subtle)">
                      <Stack gap={6}>
                        <Group justify="space-between" wrap="wrap">
                          <Group gap="xs">
                            <Badge color="nexBlue" variant="light" size="sm">
                              New bonded transport
                            </Badge>
                            <Text size="xs" fw={600}>
                              {inlineBond.name}
                            </Text>
                            <Text size="xs" c="dimmed">
                              {inlineBond.mode} · {inlineBond.bindings.length} hosts
                            </Text>
                          </Group>
                          <Button
                            type="button"
                            size="compact-xs"
                            variant="subtle"
                            color="gray"
                            onClick={() => setInlineBond(null)}
                          >
                            Use reported addresses
                          </Button>
                        </Group>
                        <Text size="xs" c="dimmed">
                          After Core creates this bond, configure its IP address on each host and resume the pending operation from Networks.
                        </Text>
                      </Stack>
                    </Paper>
                  ) : (
                    <Stack gap="xs">
                      {clusterHosts.map((host) => {
                        const isMaster = host.id === masterHostID;
                        const choices = (hostManagedExtra(host)?.private_transports || []).filter(
                          (t) => !isDockerBridge(t.interface),
                        );
                        const ready = readyHost(host);
                        return (
                          <Select
                            key={host.id}
                            size="xs"
                            label={
                              <Group gap={6}>
                                <Text size="xs" fw={600}>
                                  {host.hostname}
                                </Text>
                                {isMaster && (
                                  <Badge size="xs" variant="light" color="nexBlue">
                                    Master (required)
                                  </Badge>
                                )}
                                {!ready && <StatusBadge status={host.connection} size="xs" />}
                              </Group>
                            }
                            placeholder={
                              isMaster ? "Select transport address" : "Map later (optional)"
                            }
                            clearable={!isMaster}
                            required={isMaster}
                            disabled={busy || !ready}
                            value={privateTransports[host.id] || null}
                            data={choices.map((c) => {
                              const ok = c.eligible && c.max_guest_mtu >= mtuNum;
                              const suffix = c.eligible
                                ? `max guest MTU ${c.max_guest_mtu}`
                                : c.reason || "Unavailable";
                              return {
                                value: privateTransportValue(c),
                                label: `${c.interface} · ${c.address || c.reason || "No IP"} · ${suffix}`,
                                disabled: !ok,
                              };
                            })}
                            onChange={(val) =>
                              setPrivateTransports((prev) => ({
                                ...prev,
                                [host.id]: val || "",
                              }))
                            }
                          />
                        );
                      })}
                    </Stack>
                  )}
                </>
              )}
            </Stack>
          )}

          {/* Host Bridge / Libvirt Network fields */}
          {createMode === "host" && (
            <Stack gap="sm">
              <Select
                label="Host"
                required
                value={hostNetHostID || null}
                disabled={busy}
                placeholder="Select an online host"
                data={clusterHosts.map((h) => ({
                  value: h.id,
                  label: `${h.hostname}${h.connection !== "fresh" ? ` · ${h.connection}` : ""}`,
                  disabled: !readyHost(h),
                }))}
                onChange={(val) => {
                  setHostNetHostID(val || "");
                  setHostNetSource("");
                }}
              />

              <Select
                label="Source kind"
                value={hostNetKind}
                disabled={busy}
                data={[
                  { value: "bridge", label: "Existing Linux bridge" },
                  { value: "network", label: "Existing libvirt network" },
                ]}
                onChange={(val) => val && setHostNetKind(val as "bridge" | "network")}
              />

              {hostNetKind === "bridge" && availableHostBridges.length > 0 && (
                <Box>
                  <Text size="xs" c="dimmed" mb={6}>
                    Unregistered bridges reported on {selectedBridgeHost?.hostname}:
                  </Text>
                  <Group gap={6} wrap="wrap">
                    {availableHostBridges.map((br) => (
                      <Button
                        key={br.name}
                        type="button"
                        size="compact-xs"
                        variant={hostNetSource === br.name ? "filled" : "light"}
                        color="nexBlue"
                        onClick={() => setHostNetSource(br.name)}
                      >
                        {br.name}
                      </Button>
                    ))}
                  </Group>
                </Box>
              )}

              <TextInput
                label={hostNetKind === "bridge" ? "Bridge interface name" : "Libvirt network name"}
                placeholder={hostNetKind === "bridge" ? "br0" : "default"}
                required
                maxLength={63}
                value={hostNetSource}
                disabled={busy}
                onChange={(e) => setHostNetSource(e.currentTarget.value)}
              />
            </Stack>
          )}

          {!clusterHosts.some((h) => readyHost(h)) && (
            <InlineAlert tone="warn">
              <Text size="xs">
                No host in this cluster is online. Enroll or reconnect a host first.
              </Text>
            </InlineAlert>
          )}

          {error && (
            <InlineAlert tone="error">
              <Text size="xs">{error}</Text>
            </InlineAlert>
          )}

          <Group justify="flex-end" gap="sm">
            <Button type="button" variant="default" disabled={busy} onClick={onClose}>
              Cancel
            </Button>
            <Button
              type="submit"
              color="nexBlue"
              loading={busy}
              leftSection={<IconPlus size={15} />}
              disabled={
                busy ||
                editingBond ||
                unavailable ||
                Boolean(manageWhy) ||
                Boolean(masterBlocker) ||
                Boolean(duplicateName) ||
                !clusterHosts.some((h) => readyHost(h))
              }
            >
              Register and check access
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

// Deleting or discarding a network requires an exact target match.

export type DeleteNetworkModalProps = {
  opened: boolean;
  network: Network | null;
  ctx: ShellContext;
  onClose: () => void;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
  onDeleted?: () => void;
};

export function DeleteNetworkModal({
  opened,
  network,
  ctx,
  onClose,
  onNotify,
  onDeleted,
}: DeleteNetworkModalProps) {
  const { data, access, unavailable, reload } = ctx;
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const removeRequestsRef = useRef<Record<string, { key: string; id: string }>>({});
  const snapshotRef = useRef<{
    id: string;
    name: string;
    discard: boolean;
    body: { cluster_id: string; expected_generation: number };
  } | null>(null);

  useEffect(() => {
    if (!opened || !network) return;
    setError("");
    setBusy(false);
    snapshotRef.current = {
      id: network.id,
      name: network.name,
      discard: networkDiscardable(network),
      body: networkRemoveBody(network, network.cluster_id),
    };
  }, [opened, network?.id]);

  if (!network) return null;

  const cluster = data.clusters.find((c) => c.id === network.cluster_id);
  const clusterHosts = data.hosts.filter((h) => h.cluster_id === network.cluster_id && !h.revoked);
  const master = clusterHosts.find((h) => h.id === cluster?.master_host_id);
  const place = clusterPlace(data, network.cluster_id);
  const deleteWhy = allows(access, "network.delete", place) ? "" : refusal("remove networks");
  const isDiscard = networkDiscardable(network);
  const removalBlocker = isDiscard
    ? unavailable
      ? "Controller inventory is unavailable."
      : ""
    : lifecycleBlocker({
        unavailable,
        inFlight: busy,
        ready: Boolean(network.id) && networkRemovalReady(network),
        hostDown: hostBlocker(master),
      });

  const attachedVMs = attachedVMsForNetwork(network, data.vms);
  const attachedApps = attachedAppsForNetwork(network, ctx);
  const totalAttached = attachedVMs.length + attachedApps.length;

  const handleConfirm = async () => {
    const snap = snapshotRef.current;
    if (!snap || deleteWhy || removalBlocker) return;
    setBusy(true);
    setError("");
    try {
      if (snap.discard) {
        await apiRef.current(`networks/${encodeURIComponent(snap.id)}`, "DELETE");
        await reload();
        onNotify(
          `Failed registration for ${snap.name} discarded.`,
          { tone: "info" },
        );
      } else {
        const scope = `network:${snap.id}:remove`;
        const request_id = stableRequestID(removeRequestsRef.current, scope, snap.body);
        await apiRef.current(`networks/${encodeURIComponent(snap.id)}`, "DELETE", {
          request_id,
          ...snap.body,
        });
        delete removeRequestsRef.current[scope];
        await reload();
        onNotify(
          `Removal requested for ${snap.name}.`,
          { tone: "success" },
        );
      }
      onClose();
      onDeleted?.();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <ConfirmModal
      opened={opened}
      onClose={onClose}
      onConfirm={handleConfirm}
      title={isDiscard ? `Discard failed registration · ${network.name}` : `Remove network · ${network.name}`}
      description={
        isDiscard
          ? `Discard the failed network registration ${network.name}? This only clears the failed request; no host is changed. Task and audit history are kept.`
          : network.kind === "shared"
            ? `Remove ${network.name} from cluster ${cluster?.name || network.cluster_id}? Every host keeps its bridge and its address.`
            : `Remove ${network.name} (${networkKindLabel(network)}) from cluster ${cluster?.name || network.cluster_id}? It is removed from every host that uses it.`
      }
      targetName={network.name}
      targetNoun="network"
      confirmLabel={isDiscard ? "Discard registration" : "Remove network"}
      confirmColor="red"
      busy={busy}
      disabled={Boolean(deleteWhy || removalBlocker)}
      error={error || deleteWhy || removalBlocker || undefined}
    >
      {!isDiscard && totalAttached > 0 && (
        <InlineAlert tone="warn" title="Workloads still attached">
          <Stack gap={4}>
            <Text size="xs">
              Nex Core will refuse removal while any VM or application still references this network. Detach it from these workloads first:
            </Text>
            {attachedVMs.length > 0 && (
              <Text size="xs" fw={600}>
                VMs ({attachedVMs.length}):{" "}
                {attachedVMs
                  .slice(0, 5)
                  .map((v) => v.name)
                  .join(", ")}
                {attachedVMs.length > 5 ? ` +${attachedVMs.length - 5} more` : ""}
              </Text>
            )}
            {attachedApps.length > 0 && (
              <Text size="xs" fw={600}>
                Applications ({attachedApps.length}):{" "}
                {attachedApps
                  .slice(0, 5)
                  .map((a) => a.application.settings.name)
                  .join(", ")}
                {attachedApps.length > 5 ? ` +${attachedApps.length - 5} more` : ""}
              </Text>
            )}
          </Stack>
        </InlineAlert>
      )}
    </ConfirmModal>
  );
}
