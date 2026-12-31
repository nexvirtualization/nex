// SPDX-License-Identifier: AGPL-3.0-only
// Host health and status helpers shared by the Hosts list and Overview.
import type { Check, Host } from "./types";
import { badgeTone, statusLabel } from "./labels";
import { hostDownReason } from "./vm-state";

function checkHealth(check: Check) {
  return check.freshness === "fresh"
    ? check.status
    : check.freshness || "unknown";
}

// How long a host has been up: what it last reported plus the time since.
export function hostUptimeSeconds(host: Host): number | undefined {
  const { uptime_seconds: uptime, observed_at: at } = host.inventory ?? {};
  const observed = at && !at.startsWith("0001-") ? Date.parse(at) : NaN;
  const seconds = (uptime ?? NaN) + Math.max(0, (Date.now() - observed) / 1000);
  return Number.isFinite(seconds) ? seconds : undefined;
}

export type HealthIssue = { name: string; status: string; reason: string };
export type HealthSummary = { status: string; issues: HealthIssue[] };

const healthSeverity: Record<string, number> = {
  healthy: 0,
  unsupported: 1,
  degraded: 2,
  unknown: 3,
  stale: 4,
  failed: 5,
};

export function hostHealth(host: Host): HealthSummary {
  if (host.revoked) return { status: "revoked", issues: [{ name: "Management access", status: "revoked", reason: "Access revoked; this host is not reporting." }] };
  const checks = host.inventory?.checks || [];
  const issues = checks.filter((check) => checkHealth(check) !== "healthy").map((check) => {
    const status = checkHealth(check);
    return {
      name: check.name,
      status,
      reason:
        check.error ||
        (status === "stale"
          ? "No recent update from Nex Core."
          : status === "unknown"
            ? "Not yet observed by Nex Core."
            : status === "unsupported"
              ? "Not supported on this host."
              : "No reason reported by Nex Core."),
    };
  });
  if (host.connection !== "fresh") {
    issues.unshift({
      name: "Management connection",
      status: host.connection === "stale" ? "stale" : "unknown",
      reason: host.connection === "stale" ? "The host is not reporting fresh data; current workload execution is unknown." : "The host has not reported a current management connection.",
    });
  }
  if (!checks.length && host.connection === "fresh") {
    return { status: "unknown", issues: [{ name: "Health checks", status: "unknown", reason: "No health checks have been observed." }] };
  }
  if (!issues.length) return { status: "healthy", issues };
  return { status: issues.reduce((worst, issue) => healthSeverity[issue.status] > healthSeverity[worst] ? issue.status : worst, issues[0].status), issues };
}

export function hostConsoleBlocker(host: Host): string {
  const down = hostDownReason(host);
  if (down) return `${down} Its console cannot be opened now.`;
  return "";
}

// The one reading of a host's health for the tree dot, the cluster badge and the Needs-attention
// list: all derive from hostHealth, so they cannot disagree. Unknown is a hollow dot, never green.
type StateDot = "ok" | "warn" | "bad" | "unknown";
function hostState(host: Host): { dot: StateDot; label: string } {
  if (host.revoked) return { dot: "bad", label: "Revoked" };
  if (host.connection !== "fresh") return host.connection === "stale" ? { dot: "warn", label: "Stale" } : { dot: "unknown", label: "Unknown" };
  const { status } = hostHealth(host);
  if (status === "healthy") return { dot: "ok", label: "Online" };
  const tone = badgeTone(status);
  return { dot: tone === "ok" || tone === "warn" || tone === "bad" ? tone : "unknown", label: statusLabel(status) };
}

export function clusterState(hosts: Host[], unavailable = false): { dot: StateDot; label: string } {
  if (unavailable || !hosts.length) return { dot: "unknown", label: "Unknown" };
  const states = hosts.map(hostState);
  if (states.every(s => s.dot === "ok")) return { dot: "ok", label: "All hosts online" };
  return {
    dot: states.some(s => s.dot === "bad") ? "bad" : "warn",
    label: hosts.every(h => h.connection === "fresh" && !h.revoked) ? "A host needs attention" : "A host is not reporting",
  };
}
