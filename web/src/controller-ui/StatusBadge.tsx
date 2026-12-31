// SPDX-License-Identifier: AGPL-3.0-only
import { Badge } from "@mantine/core";
import { statusLabel } from "../labels";

export type StatusTone = "ok" | "info" | "warn" | "bad" | "neutral";

const OK_STATES = new Set([
  "running",
  "healthy",
  "fresh",
  "succeeded",
  "completed",
  "online",
  "verified",
  "ok",
  "up",
  "passed",
  "current",
  "available",
  "confirmed",
  "connected",
  "ready",
  "in_sync",
  "met",
  "enabled",
  "active",
]);

const INFO_STATES = new Set([
  "in_progress",
  "migrating",
  "updating",
  "queued",
  "dispatched",
  "uploading",
  "master",
  "cluster_master",
  "provisioned",
  "connecting",
  "scheduled",
  "downloading",
  "starting",
  "restarting",
  "rebalancing",
]);

const WARN_STATES = new Set([
  "backing_up",
  "stale",
  "degraded",
  "maintenance",
  "warning",
  "needs_attention",
  "pending",
  "paused",
  "unverified",
  "timeout",
  "uncertain",
  "behind",
  "disconnected",
  "unresponsive",
  "staged",
  "applied",
  "unmet",
  "nearly_full",
  "draining",
  "evacuating",
  "partial",
]);

const BAD_STATES = new Set([
  "failed",
  "error",
  "revoked",
  "offline",
  "faulted",
  "critical",
  "crashed",
  "down",
  "blocked",
  "rejected",
  "unavailable",
  "unreachable",
  "will_not_converge",
  "refuses_join",
  "corrupt",
]);

function normalizeStatus(status: string): string {
  return status.trim().toLowerCase().replaceAll(/[\s-]+/g, "_");
}

export function statusTone(status: string): StatusTone {
  const key = normalizeStatus(status);
  if (!key) return "neutral";
  if (OK_STATES.has(key)) return "ok";
  if (INFO_STATES.has(key)) return "info";
  if (WARN_STATES.has(key)) return "warn";
  if (BAD_STATES.has(key)) return "bad";
  return "neutral";
}

export function statusColor(status: string): string {
  switch (statusTone(status)) {
    case "ok":
      return "teal";
    case "info":
      return "nexBlue";
    case "warn":
      return "orange";
    case "bad":
      return "red";
    default:
      return "gray";
  }
}

export type StatusBadgeProps = {
  status: string;
  label?: string;
  size?: "xs" | "sm" | "md";
  variant?: "light" | "filled" | "dot" | "outline";
};

export function StatusBadge({
  status,
  label,
  size = "sm",
  variant = "light",
}: StatusBadgeProps) {
  const tone = statusTone(status);
  const color = statusColor(status);
  const text = label ?? statusLabel(status);

  return (
    <Badge
      color={color}
      variant={variant}
      size={size}
      radius="sm"
      data-status-tone={tone}
      styles={{
        root: {
          fontWeight: 600,
          letterSpacing: "0.02em",
          whiteSpace: "nowrap",
        },
      }}
    >
      {text}
    </Badge>
  );
}
