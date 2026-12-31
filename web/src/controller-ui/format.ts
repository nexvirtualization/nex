// SPDX-License-Identifier: AGPL-3.0-only
// Shared pure formatting and error helpers for Controller views.

export function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

export function formatBytes(bytes: number | null | undefined, empty = "-"): string {
  if (bytes == null || !Number.isFinite(bytes)) return empty;
  if (bytes < 0) return empty;
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  let value = bytes;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  const decimals = idx > 0 && value < 10 ? 1 : 0;
  return `${value.toFixed(decimals)} ${units[idx]}`;
}

export function formatRate(bytesPerSec: number | null | undefined, empty = "-"): string {
  if (bytesPerSec == null || !Number.isFinite(bytesPerSec) || bytesPerSec < 0) return empty;
  return `${formatBytes(bytesPerSec, empty)}/s`;
}

export function formatNetworkRate(bytesPerSec: number | null | undefined, empty = "-"): string {
  if (bytesPerSec == null || !Number.isFinite(bytesPerSec) || bytesPerSec < 0) return empty;
  const units = ["bps", "Kbps", "Mbps", "Gbps", "Tbps"];
  let value = bytesPerSec * 8;
  let idx = 0;
  while (value >= 1000 && idx < units.length - 1) {
    value /= 1000;
    idx += 1;
  }
  const decimals = idx > 0 && value < 10 ? 1 : 0;
  return `${value.toFixed(decimals)} ${units[idx]}`;
}

export function formatTimeLeft(seconds: number, empty = ""): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return empty;
  if (seconds < 60) return `${Math.max(1, Math.ceil(seconds))} s left`;
  if (seconds < 3600) return `${Math.ceil(seconds / 60)} min left`;
  return `${Math.floor(seconds / 3600)} h ${Math.ceil((seconds % 3600) / 60)} min left`;
}

export function formatUptime(seconds: number | undefined, empty = ""): string {
  if (seconds === undefined) return empty;
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  return days ? `${days}d ${hours}h` : hours ? `${hours}h ${minutes}m` : `${minutes}m`;
}

export function formatDate(iso: string | null | undefined, empty = "-"): string {
  if (!iso || iso.startsWith("0001-")) return empty;
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return iso;
  const d = new Date(parsed);
  return d.getUTCFullYear() <= 1 ? empty : d.toLocaleString();
}
