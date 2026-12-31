// SPDX-License-Identifier: AGPL-3.0-only
// Unified framed 4-up metric strip with hairline dividers, semantic status dots, and thin meters.
import type { ReactNode } from "react";

export type MetricStripAccent = "info" | "ok" | "warn" | "bad" | "muted";

export type MetricStripItem = {
  label: string;
  value: ReactNode;
  denominator?: string;
  delta?: string;
  deltaTone?: "positive" | "negative" | "neutral";
  meterPct?: number | null;
  accent?: MetricStripAccent;
  caption?: string;
  active?: boolean;
  onClick?: () => void;
};

export function MetricStrip({ items }: { items: readonly MetricStripItem[] }) {
  return (
    <div className="nex-metric-strip nex-card">
      {items.map((item) => {
        const content = (
          <>
            <span className="nex-metric-top">
              <span className="nex-metric-label">{item.label}</span>
              <span className="nex-metric-dot" aria-hidden="true" />
            </span>
            <span className="nex-metric-values">
              <strong>
                {item.value}
                {item.denominator && (
                  <span className="nex-metric-denom"> {item.denominator}</span>
                )}
              </strong>
              {item.delta && (
                <span className="nex-metric-delta" data-tone={item.deltaTone || "neutral"}>
                  {item.delta}
                </span>
              )}
            </span>
            <span className="nex-metric-meter" aria-hidden="true">
              {item.meterPct !== null && item.meterPct !== undefined && (
                <span
                  className="nex-metric-meter-fill"
                  style={{ width: `${Math.max(0, Math.min(100, item.meterPct))}%` }}
                />
              )}
            </span>
            {item.caption && <span className="nex-metric-caption">{item.caption}</span>}
          </>
        );

        if (item.onClick) {
          return (
            <button
              key={item.label}
              type="button"
              className="nex-metric-cell nex-metric-cell-interactive"
              data-accent={item.accent || "info"}
              data-active={item.active ? "true" : undefined}
              onClick={item.onClick}
            >
              {content}
            </button>
          );
        }

        return (
          <div
            key={item.label}
            className="nex-metric-cell"
            data-accent={item.accent || "info"}
          >
            {content}
          </div>
        );
      })}
    </div>
  );
}
