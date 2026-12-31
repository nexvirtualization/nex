// SPDX-License-Identifier: AGPL-3.0-only
// Shared telemetry formatting, row bucketing, and polling helpers for Controller views.
import { useEffect, useRef, useState } from "react";
import type { API, StatsHistory, StatsSeries } from "../types";
import { errorMessage } from "./format";

export type MonitorRange = "10m" | "24h" | "30d" | "1y";

export function formatAxisTime(ms: number, range: MonitorRange = "10m"): string {
  const date = new Date(ms);
  if (range === "30d" || range === "1y") {
    return date.toLocaleDateString(undefined, { month: "short", day: "numeric" });
  }
  if (range === "24h") {
    return date.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", hour12: false });
  }
  return date.toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

export function lastNonNull(values: (number | null)[] | undefined): number | null {
  if (!values) return null;
  for (let i = values.length - 1; i >= 0; i--) {
    const v = values[i];
    if (v != null && Number.isFinite(v)) return v;
  }
  return null;
}

// Zero, half and full marks for a memory chart. Full is the peak rounded up to a quarter of its
// power of two, so the marks are round numbers: 16.3 GiB is drawn on a 20 GiB scale.
export function memoryMarks(peak: number): number[] {
  const step = 2 ** Math.floor(Math.log2(Math.max(peak, 1024))) / 4;
  const full = Math.ceil(peak / step) * step || step;
  return [0, full / 2, full];
}

export function buildChartRows(
  history: StatsHistory | null,
  seriesList: StatsSeries[],
  formatTime: (ms: number) => string,
): Record<string, string | number | null>[] {
  if (!history || seriesList.length === 0) return [];
  const startMs = Date.parse(history.start);
  const stepMs = (history.step_seconds || 1) * 1000;
  const maxLen = Math.max(0, ...seriesList.map((s) => s.values.length));
  if (maxLen === 0 || !Number.isFinite(startMs)) return [];
  const stride = history.range === "live" ? 1 : Math.max(1, Math.ceil(maxLen / 60));
  const out: Record<string, string | number | null>[] = [];
  for (let i = 0; i < maxLen; i += stride) {
    const row: Record<string, string | number | null> = {
      label: formatTime(startMs + i * stepMs),
    };
    for (const s of seriesList) {
      const val = s.values[i];
      row[s.key] = val != null && Number.isFinite(val) ? Number(val.toFixed(2)) : null;
    }
    out.push(row);
  }
  return out;
}

export function useStatsHistory({
  api,
  path,
  enabled,
  offlineError,
  pollMs,
}: {
  api: API;
  path: string | null;
  enabled: boolean;
  offlineError?: string;
  pollMs?: number;
}) {
  const apiRef = useRef(api);
  apiRef.current = api;
  const [history, setHistory] = useState<StatsHistory | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [tick, setTick] = useState(0);

  useEffect(() => {
    if (!enabled) return;
    if (!path) {
      setHistory(null);
      setLoading(false);
      setError(offlineError ?? "");
      return;
    }

    let cancelled = false;
    let pending = false;
    let failed = false;
    const realtime = path.endsWith("?range=live");
    const controller = new AbortController();

    const load = async (initial: boolean) => {
      if (pending || failed) return;
      pending = true;
      if (initial) setLoading(true);
      try {
        const res = await apiRef.current<StatsHistory>(
          path,
          "GET",
          undefined,
          undefined,
          undefined,
          controller.signal,
        );
        if (cancelled) return;
        setHistory({ ...res, series: res?.series || [] });
        setError("");
      } catch (err) {
        if (cancelled || controller.signal.aborted) return;
        failed = realtime;
        setError(errorMessage(err));
      } finally {
        pending = false;
        if (!cancelled) setLoading(false);
      }
    };

    setHistory(null);
    setError("");
    if (!realtime || document.visibilityState !== "hidden") void load(true);

    const timer =
      pollMs && pollMs > 0
        ? window.setInterval(() => {
            if (document.visibilityState !== "hidden") {
              void load(false);
            }
          }, pollMs)
        : undefined;

    return () => {
      cancelled = true;
      controller.abort();
      if (timer !== undefined) window.clearInterval(timer);
    };
  }, [path, enabled, offlineError, pollMs, tick]);

  return {
    history,
    loading,
    error,
    reload: () => setTick((t) => t + 1),
  };
}

export function useRealtimeStats(enabled: boolean) {
  const [realtime, setRealtime] = useState(false);
  useEffect(() => {
    if (!enabled) {
      setRealtime(false);
      return;
    }
    if (!realtime) return;
    const timer = window.setTimeout(() => setRealtime(false), 10 * 60_000);
    return () => window.clearTimeout(timer);
  }, [enabled, realtime]);
  return [enabled && realtime, setRealtime] as const;
}
