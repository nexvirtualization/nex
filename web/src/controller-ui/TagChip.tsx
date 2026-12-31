// SPDX-License-Identifier: AGPL-3.0-only
// Ticket-shaped tag chip coloured from the cluster's tag colour, readable in both themes.
import type { CSSProperties } from "react";
import { tagShades } from "../tag-colours";
import "./tag-chip.css";

export function TagChip({
  tag,
  clusterColour,
  onClick,
  size = "sm",
}: {
  tag: string;
  clusterColour?: string | null;
  onClick?: () => void;
  size?: "sm" | "md";
}) {
  const { light, dark } = tagShades(clusterColour);
  const className = size === "md" ? "tag-chip tag-chip--md" : "tag-chip";
  const style = {
    "--tag-fill": light.fill,
    "--tag-text": light.text,
    "--tag-fill-dark": dark.fill,
    "--tag-text-dark": dark.text,
  } as CSSProperties;
  if (!onClick) return <span className={className} style={style}>{tag}</span>;
  return (
    <button type="button" className={className} style={style} aria-label={`Filter by tag ${tag}`} onClick={onClick}>
      {tag}
    </button>
  );
}
