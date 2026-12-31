// SPDX-License-Identifier: AGPL-3.0-only
// HA continuity policies as the cluster master stores them (internal/protocol/cluster_ha.go), with the
// plain-language text the console shows and the same rules Core enforces, so a form can explain a
// refusal before it is sent. Core still validates every request.

import type { VMDevice } from "./managed";
import type { VMUSBDevice } from "./vm-usb";

// A service's fallback on hosts other than its device host; a host not listed runs it without hardware.
export type ApplicationHardware = { application_id: string; service: string; hosts: { host_id: string; mode: "devices" | "none" | "disallow"; devices?: VMDevice[]; usb_devices?: VMUSBDevice[] }[] };
export type HAAction = { kind: string; ask?: boolean };
export type HATrigger = { id: string; kind: string; target?: string; expect_status?: number; expect_text?: string; max_response_ms?: number; skip_tls_verify?: boolean; from_host_id?: string; interval_seconds?: number; timeout_seconds?: number; failures?: number; action: HAAction };
export type HAPolicy = {
  id: string; name: string; application_hardware?: ApplicationHardware[]; vm_ids?: string[]; tags?: string[]; triggers?: HATrigger[];
  return: { mode: string; after_minutes?: number };
  placement: { preferred_host_ids?: string[]; avoid_host_ids?: string[]; spread?: boolean };
  limits: { priority?: number; max_actions_per_hour: number; cooldown_minutes?: number; quiet_hours?: { start: string; end: string; time_zone: string } };
  exclude_from_balancing?: boolean;
};
export type HABalancing = { mode: string; metric: string; threshold_percent: number; sustain_minutes: number };
export type ClusterHA = { enabled: boolean; policies?: HAPolicy[]; default_policy_id?: string; balancing?: HABalancing };
export type HAApproval = { id: string; policy_id?: string; trigger_id?: string; vm_id: string; action: string; target_host_id?: string; reason: string; created_at: string };
export type HACheck = { trigger_id: string; state: "ok" | "failing" | "fired" | "unknown"; failures?: number; detail?: string; since: string };
export type HAVMStatus = { vm_id: string; policy_id?: string; source?: "direct" | "tag" | "default"; checks?: HACheck[] };
export type HAEvent = { at: string; vm_id: string; policy_id?: string; trigger_id?: string; action: string; result: string; host_id?: string; detail?: string };
export type HAReport = { cluster_id: string; authoritative: boolean; connection: string; ha: ClusterHA | null; refusals?: Record<string, string> | null; status?: HAVMStatus[] | null; approvals?: HAApproval[] | null; events?: HAEvent[] | null };

export function policySaveOutcome(report: HAReport | undefined, desired: ClusterHA, status?: string) {
  if (!report?.authoritative) return "waiting";
  if (canonical(report.ha) === canonical(desired)) return "confirmed";
  return status === "succeeded" ? "different" : status === "needs_attention" ? "attention" : "waiting";
}

// What each trigger may do (HAAllowedActions in Core): only a stopped host may start a VM elsewhere.
export const allowedActions: Record<string, string[]> = {
  "host-down": ["notify", "restart-elsewhere"],
  "vm-stopped": ["notify", "restart"],
  "guest-agent": ["notify", "restart", "move"],
  ping: ["notify", "restart", "move"], tcp: ["notify", "restart", "move"], http: ["notify", "restart", "move"], dns: ["notify", "restart", "move"],
};
export const triggerKinds: { kind: string; label: string; help: string }[] = [
  { kind: "host-down", label: "Host down", help: "The VM's host stops answering the cluster master and its disk leases have expired." },
  { kind: "vm-stopped", label: "VM stopped", help: "The VM crashes or stops without an operator asking." },
  { kind: "guest-agent", label: "Guest agent", help: "The agent inside the VM stops answering." },
  { kind: "ping", label: "Ping", help: "An address stops answering ping." },
  { kind: "tcp", label: "TCP port", help: "A host and port stop accepting connections." },
  { kind: "http", label: "HTTP", help: "A web address fails: wrong status, missing text or too slow." },
  { kind: "dns", label: "DNS", help: "A name stops resolving." },
];
export const actionLabels: Record<string, string> = { notify: "Notify only", restart: "Restart on its host", "restart-elsewhere": "Restart on another host", move: "Live-move to another host" };
const shortAction: Record<string, string> = { notify: "Notify", restart: "Restart", "restart-elsewhere": "Restart elsewhere", move: "Live-move" };
const sentenceAction: Record<string, string> = { notify: "notify you", restart: "restart the VM on its host", "restart-elsewhere": "restart the VM on another host", move: "live-move the VM to another host" };
export const triggerLabel = (kind: string) => triggerKinds.find(k => k.kind === kind)?.label ?? kind;
export const networkKind = (kind: string) => ["ping", "tcp", "http", "dns"].includes(kind);
export const returnLabels: Record<string, string> = { stay: "Stay", "move-back": "Move back", ask: "Ask first" };
export const sourceLabels: Record<string, string> = { direct: "Direct", tag: "Tag", default: "Default" };
export const targetHint: Record<string, string> = { ping: "Host name or IP address", tcp: "host:port", http: "https://example.test/health", dns: "Name to look up" };

// "Host down → Restart elsewhere", "HTTP → Ask: Restart".
export const triggerChip = (t: HATrigger) => `${triggerLabel(t.kind)} → ${t.action.ask ? "Ask: " : ""}${shortAction[t.action.kind] ?? t.action.kind}`;

const subject: Record<string, (t: HATrigger) => string> = {
  "vm-stopped": () => "the check that the VM is running", "guest-agent": () => "the guest agent check",
  ping: t => `the ping to ${t.target}`, tcp: t => `the connection to ${t.target}`, http: t => `the check of ${t.target}`, dns: t => `the lookup of ${t.target}`,
};
// "When the ping to 192.0.2.10 fails 3 times in a row, restart the VM on its host."
export function triggerSentence(t: HATrigger) {
  const action = `${t.action.ask && t.action.kind !== "notify" ? "ask you first, then " : ""}${sentenceAction[t.action.kind] ?? t.action.kind}`;
  if (t.kind === "host-down") return `When its host stops answering, ${action}.`;
  return `When ${subject[t.kind]?.(t) ?? t.kind} fails ${t.failures} ${t.failures === 1 ? "time" : "times"} in a row, ${action}.`;
}

export const appliesTo = (p: HAPolicy) => [p.vm_ids?.length ? `${p.vm_ids.length} ${p.vm_ids.length === 1 ? "VM" : "VMs"}` : "", p.tags?.length ? `tags: ${p.tags.join(", ")}` : "", p.application_hardware?.length ? `${p.application_hardware.length} application services` : ""].filter(Boolean).join(" · ");

export function slug(name: string, taken: string[] = []) {
  const base = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 56).replace(/-+$/, "") || "policy";
  let id = base;
  for (let n = 2; taken.includes(id); n++) id = `${base}-${n}`;
  return id;
}

export const defaultTrigger = (kind: string, taken: string[] = []): HATrigger => ({
  id: slug(kind, taken), kind, action: { kind: allowedActions[kind].includes("restart-elsewhere") ? "restart-elsewhere" : "notify" },
  ...(kind === "host-down" ? {} : { interval_seconds: 30, timeout_seconds: 5, failures: 3 }),
});
export const newPolicy = (): HAPolicy => ({ id: "", name: "", triggers: [defaultTrigger("host-down")], return: { mode: "stay" }, placement: {}, limits: { priority: 50, max_actions_per_hour: 3, cooldown_minutes: 10 } });

const sortedUnique = (values?: string[]) => [...new Set((values ?? []).map(v => v.trim()).filter(Boolean))].sort();
const none = <T,>(list: T[]) => list.length ? list : undefined;

// The policy as Core is asked to store it: lists sorted and unique, and only the fields its trigger kind takes.
export function normalizePolicy(p: HAPolicy): HAPolicy {
  return {
    ...p, application_hardware: p.application_hardware?.map(a => ({ ...a, hosts: a.hosts.map(h => ({ ...h, ...(h.devices ? { devices: [...h.devices].sort((a, b) => a.address.localeCompare(b.address)) } : {}) })).sort((a, b) => a.host_id.localeCompare(b.host_id)) })).sort((a, b) => a.application_id.localeCompare(b.application_id) || a.service.localeCompare(b.service)),
    name: p.name.trim(), vm_ids: none(sortedUnique(p.vm_ids)), tags: none(sortedUnique(p.tags)),
    triggers: none((p.triggers ?? []).map(t => {
      const network = networkKind(t.kind), http = t.kind === "http", host = t.kind === "host-down";
      return {
        id: t.id, kind: t.kind, action: { kind: t.action.kind, ...(t.action.ask && t.action.kind !== "notify" ? { ask: true } : {}) },
        ...(network ? { target: t.target?.trim() } : {}), ...(network && t.from_host_id ? { from_host_id: t.from_host_id } : {}),
        ...(http && t.expect_status ? { expect_status: t.expect_status } : {}), ...(http && t.expect_text ? { expect_text: t.expect_text } : {}),
        ...(http && t.max_response_ms ? { max_response_ms: t.max_response_ms } : {}), ...(http && t.skip_tls_verify ? { skip_tls_verify: true } : {}),
        ...(host ? {} : { interval_seconds: t.interval_seconds, timeout_seconds: t.timeout_seconds, failures: t.failures }),
      };
    })),
    return: p.return.mode === "stay" ? { mode: "stay" } : { mode: p.return.mode, after_minutes: p.return.after_minutes },
    placement: { ...(sortedUnique(p.placement.preferred_host_ids).length ? { preferred_host_ids: sortedUnique(p.placement.preferred_host_ids) } : {}), ...(sortedUnique(p.placement.avoid_host_ids).length ? { avoid_host_ids: sortedUnique(p.placement.avoid_host_ids) } : {}), ...(p.placement.spread ? { spread: true } : {}) },
    limits: { ...(p.limits.priority ? { priority: p.limits.priority } : {}), max_actions_per_hour: p.limits.max_actions_per_hour, ...(p.limits.cooldown_minutes ? { cooldown_minutes: p.limits.cooldown_minutes } : {}), ...(p.limits.quiet_hours ? { quiet_hours: p.limits.quiet_hours } : {}) },
    exclude_from_balancing: p.exclude_from_balancing || undefined,
  };
}

const inRange = (n: number | undefined, min: number, max: number) => Number.isInteger(n) && n! >= min && n! <= max;
const validHost = (h: string) => h !== "" && h.length <= 253 && !/[\s/:@?#]/.test(h) && h.replace(/^[.-]+|[.-]+$/g, "") !== "";
const validIPv6 = (h: string) => /^\[?[0-9a-f:]+\]?$/i.test(h) && h.includes(":");

// The first thing wrong with each step, as Core's validation would say it; "" when the step is fine.
export function generalIssue(p: HAPolicy) {
  if (!p.name.trim() || new TextEncoder().encode(p.name).length > 200 || /[/\p{Cc}￾￿]/u.test(p.name)) return "Give the policy a name of up to 200 characters, without slashes.";
  const tags = sortedUnique(p.tags);
  if (tags.length > 16 || tags.some(t => !/^[a-z0-9-]{1,32}$/.test(t))) return "Tags are up to 16 lowercase words of letters, digits and hyphens, at most 32 characters each.";
  return "";
}
export function triggerIssue(t: HATrigger) {
  if (!allowedActions[t.kind]?.includes(t.action.kind)) return `A ${triggerLabel(t.kind).toLowerCase()} trigger cannot ${actionLabels[t.action.kind]?.toLowerCase() ?? "do that"}.`;
  if (t.kind !== "host-down") {
    if (!inRange(t.interval_seconds, 10, 3600)) return "Check every 10 to 3600 seconds.";
    if (!inRange(t.timeout_seconds, 1, 60) || t.timeout_seconds! >= t.interval_seconds!) return "The timeout must be 1 to 60 seconds and shorter than the interval.";
    if (!inRange(t.failures, 1, 10)) return "Failures in a row must be 1 to 10.";
  }
  const target = t.target?.trim() ?? "";
  if (t.kind === "ping" && validIPv6(target)) return "Ping supports IPv4 addresses and names only.";
  if (t.kind === "ping" || t.kind === "dns") return validHost(target) || validIPv6(target) ? "" : "Enter a host name or IP address.";
  if (t.kind === "tcp") {
    const at = target.lastIndexOf(":"), port = Number(target.slice(at + 1)), host = target.slice(0, at);
    return at > 0 && Number.isInteger(port) && port >= 1 && port <= 65535 && (validHost(host) || validIPv6(host)) ? "" : "Enter the target as host:port.";
  }
  if (t.kind === "http") {
    let url: URL | undefined;
    try { url = new URL(target); } catch { /* reported below */ }
    if (!url || !["http:", "https:"].includes(url.protocol) || !url.host || target.length > 2048) return "Enter an http or https address.";
    if (t.expect_status && !inRange(t.expect_status, 100, 599)) return "The expected status must be 100 to 599.";
    if ((t.expect_text ?? "").length > 256) return "The expected text allows at most 256 characters.";
    if (t.max_response_ms && !inRange(t.max_response_ms, 100, 60000)) return "The response time limit must be 100 to 60000 milliseconds.";
  }
  return "";
}
export const triggersIssue = (p: HAPolicy) => (p.triggers?.length ?? 0) > 16 ? "A policy allows at most 16 triggers." : (p.triggers ?? []).filter(t => t.kind === "host-down").length > 1 ? "A policy can have only one host down trigger." : (p.triggers ?? []).map(triggerIssue).find(Boolean) ?? "";
export function returnIssue(p: HAPolicy) {
  if (p.return.mode !== "stay" && !inRange(p.return.after_minutes, 1, 1440)) return "Wait 1 to 1440 minutes before returning.";
  const avoid = sortedUnique(p.placement.avoid_host_ids);
  return sortedUnique(p.placement.preferred_host_ids).some(h => avoid.includes(h)) ? "A host cannot be both preferred and avoided." : "";
}
export function limitsIssue(p: HAPolicy) {
  const { priority = 0, max_actions_per_hour: max, cooldown_minutes: cooldown = 0, quiet_hours: q } = p.limits;
  if (!inRange(priority, 0, 100)) return "Priority is 0 to 100.";
  if (!inRange(max, 1, 60)) return "Actions per hour must be 1 to 60.";
  if (!inRange(cooldown, 0, 1440)) return "The cooldown is 0 to 1440 minutes.";
  if (q && (!/^([01]\d|2[0-3]):[0-5]\d$/.test(q.start) || !/^([01]\d|2[0-3]):[0-5]\d$/.test(q.end) || q.start === q.end)) return "Quiet hours need different start and end times.";
  if (q && (!q.time_zone || /[\s\\]/.test(q.time_zone))) return "Quiet hours need a time zone name, such as Australia/Sydney.";
  return "";
}
export function hardwareIssue(p: HAPolicy) {
  const seen = new Set<string>();
  for (const a of p.application_hardware ?? []) {
    const key = JSON.stringify([a.application_id, a.service]);
    if (!a.application_id || !a.service || seen.has(key)) return "Choose each application service only once.";
    seen.add(key);
    const hosts = new Set<string>();
    for (const h of a.hosts) {
      if (!h.host_id || hosts.has(h.host_id)) return "Choose each host only once per service.";
      hosts.add(h.host_id);
      if (!["devices", "none", "disallow"].includes(h.mode)) return "Choose a hardware mode for each host.";
      if (h.mode === "devices" && !h.devices?.length && !h.usb_devices?.length) return "Select at least one PCI or USB device for each host using devices.";
      if (h.mode !== "devices" && (h.devices?.length || h.usb_devices?.length)) return "Remove device mappings before changing the host mode.";
      if (h.devices?.some(d => !/^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$/i.test(d.address) || !/^[0-9a-f]{4}$/i.test(d.vendor_id) || !/^[0-9a-f]{4}$/i.test(d.device_id))) return "Device mappings require exact PCI address, vendor and device IDs.";
      if (new Set(h.devices?.map(d => d.address)).size !== (h.devices?.length ?? 0) || new Set(h.usb_devices?.map(u => u.id)).size !== (h.usb_devices?.length ?? 0)) return "A device can only be mapped once per host and service.";
    }
  }
  return "";
}
export const policyIssue = (p: HAPolicy) => generalIssue(p) || hardwareIssue(p) || triggersIssue(p) || returnIssue(p) || limitsIssue(p);

// The whole setting after saving a policy: it replaces the one with its ID (or is added last), takes its
// VMs from any other policy that named them directly, and becomes the default when asked.
export function withPolicy(ha: ClusterHA, policy: HAPolicy, makeDefault: boolean): ClusterHA {
  const saved = normalizePolicy(policy), policies = ha.policies ?? [];
  const conflict = policies.some(p => p.id !== saved.id && p.application_hardware?.some(a => saved.application_hardware?.some(b => a.application_id === b.application_id && a.service === b.service)));
  if (conflict) throw new Error("This application service already belongs to another policy. Remove it there first.");
  const taken = new Set(saved.vm_ids);
  const next = policies.some(p => p.id === saved.id) ? policies.map(p => p.id === saved.id ? saved : p) : [...policies, saved];
  return { ...ha, policies: next.map(p => p === saved ? p : dropVMs(p, taken)), default_policy_id: makeDefault ? saved.id : ha.default_policy_id === saved.id ? undefined : ha.default_policy_id };
}
const dropVMs = (p: HAPolicy, vmIDs: Set<string>): HAPolicy => vmIDs.size && p.vm_ids?.some(v => vmIDs.has(v)) ? { ...p, vm_ids: none(p.vm_ids.filter(v => !vmIDs.has(v))) } : p;

// Direct assignment of VMs: to one policy (leaving whatever policy named them before) or to none.
export function assignVMs(ha: ClusterHA, vmIDs: string[], policyID: string | null): ClusterHA {
  const moving = new Set(vmIDs);
  return { ...ha, policies: (ha.policies ?? []).map(p => p.id === policyID ? { ...p, vm_ids: sortedUnique([...(p.vm_ids ?? []).filter(v => !moving.has(v)), ...vmIDs]) } : dropVMs(p, moving)) };
}
export function removePolicy(ha: ClusterHA, id: string): ClusterHA {
  return { ...ha, policies: none((ha.policies ?? []).filter(p => p.id !== id)), default_policy_id: ha.default_policy_id === id ? undefined : ha.default_policy_id };
}
export function movePolicy(ha: ClusterHA, id: string, by: -1 | 1): ClusterHA {
  const list = [...(ha.policies ?? [])], at = list.findIndex(p => p.id === id), to = at + by;
  if (at < 0 || to < 0 || to >= list.length) return ha;
  [list[at], list[to]] = [list[to], list[at]];
  return { ...ha, policies: list };
}
export const duplicatePolicy = (ha: ClusterHA, id: string): HAPolicy | undefined => {
  const p = ha.policies?.find(x => x.id === id);
  return p && { ...p, name: `${p.name} copy`, id: slug(`${p.name} copy`, ha.policies!.map(x => x.id)), vm_ids: undefined, application_hardware: undefined };
};

// The report and what was sent compare equal when they hold the same values, whatever the key order or omitted empties.
export function canonical(value: unknown): string {
  const clean = (v: unknown): unknown => Array.isArray(v) ? v.map(clean) : v && typeof v === "object"
    ? Object.fromEntries(Object.entries(v).filter(([, x]) => x !== undefined && x !== null && x !== false && x !== 0 && x !== "" && !(Array.isArray(x) && !x.length)).sort(([a], [b]) => a.localeCompare(b)).map(([k, x]) => [k, clean(x)])) : v;
  return JSON.stringify(clean(value));
}
