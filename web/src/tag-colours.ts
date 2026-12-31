// SPDX-License-Identifier: AGPL-3.0-only
// Tag colours: the preset palette, the light/dark shades drawn from a stored colour, and lookups.
// The colours themselves live on the cluster master; this only turns them into readable chips.
import type { Cluster } from "./types";

export const TAG_COLOUR_PRESETS: readonly { name: string; hex: string }[] = [
  { name: "Red", hex: "#e5484d" },
  { name: "Orange", hex: "#f76b15" },
  { name: "Amber", hex: "#e5a00d" },
  { name: "Yellow", hex: "#d4b106" },
  { name: "Lime", hex: "#7cb342" },
  { name: "Green", hex: "#30a46c" },
  { name: "Teal", hex: "#12a594" },
  { name: "Cyan", hex: "#05a2c2" },
  { name: "Blue", hex: "#3e63dd" },
  { name: "Indigo", hex: "#5b5bd6" },
  { name: "Violet", hex: "#8e4ec6" },
  { name: "Pink", hex: "#d6409f" },
];

export type TagShade = { fill: string; text: string };

const NO_COLOUR = {
  light: { fill: "#e6e8f0", text: "#3a4060" },
  dark: { fill: "#2a3050", text: "#d6dbf0" },
};

// Returns hue (0-360) and saturation (0-100) of a #rrggbb colour, or null when it is not one.
function hueAndSaturation(hex: string): [number, number] | null {
  if (!/^#[0-9a-f]{6}$/i.test(hex)) return null;
  const [r, g, b] = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255);
  const max = Math.max(r, g, b);
  const min = Math.min(r, g, b);
  const delta = max - min;
  if (delta === 0) return [0, 0];
  const lightness = (max + min) / 2;
  const saturation = delta / (1 - Math.abs(2 * lightness - 1));
  const hue = max === r ? ((g - b) / delta + 6) % 6 : max === g ? (b - r) / delta + 2 : (r - g) / delta + 4;
  return [Math.round(hue * 60), Math.round(saturation * 100)];
}

export function tagShades(hex: string | null | undefined): { light: TagShade; dark: TagShade } {
  const hs = hex ? hueAndSaturation(hex) : null;
  if (!hs) return NO_COLOUR;
  const [h, s] = hs;
  return {
    light: { fill: `hsl(${h}, ${Math.min(s, 85)}%, 88%)`, text: `hsl(${h}, ${Math.min(s, 60)}%, 26%)` },
    dark: { fill: `hsl(${h}, ${Math.min(s, 45)}%, 28%)`, text: `hsl(${h}, ${Math.min(s, 90)}%, 88%)` },
  };
}

export function tagColourFor(clusters: Cluster[], clusterId: string, tag: string): string | null {
  const colours = clusters.find(cluster => cluster.id === clusterId)?.tag_colours;
  return (colours && Object.hasOwn(colours, tag) && colours[tag]) || null;
}

// The colour every listed cluster agrees on, or null when any of them differs or has none.
export function agreedTagColour(clusters: Cluster[], clusterIds: Iterable<string>, tag: string): string | null {
  let agreed: string | null = null;
  for (const id of clusterIds) {
    const colour = tagColourFor(clusters, id, tag);
    if (!colour || (agreed && colour !== agreed)) return null;
    agreed = colour;
  }
  return agreed;
}

function toRGB(colour: string): [number, number, number] {
  if (colour.startsWith("#")) return [1, 3, 5].map(i => parseInt(colour.slice(i, i + 2), 16)) as [number, number, number];
  const [h, s, l] = (colour.match(/[\d.]+/g) ?? []).map(Number);
  const a = (s / 100) * Math.min(l / 100, 1 - l / 100);
  const channel = (n: number) => {
    const k = (n + h / 30) % 12;
    return Math.round(255 * (l / 100 - a * Math.max(-1, Math.min(k - 3, 9 - k, 1))));
  };
  return [channel(0), channel(8), channel(4)];
}

// WCAG relative-luminance contrast of two #rrggbb or hsl(H, S%, L%) colours.
export function contrastRatio(a: string, b: string): number {
  const luminance = (colour: string) => {
    const [r, g, b] = toRGB(colour).map(v => {
      const c = v / 255;
      return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

// A typed tag in the stored form (lowercase, 1-32 letters, digits or hyphens), or null when it cannot be one.
export function normaliseTag(raw: string): string | null {
  const tag = raw.trim().toLowerCase();
  return /^[a-z0-9-]{1,32}$/.test(tag) ? tag : null;
}

// Tags to offer while typing: every tag a cluster's VMs and apps use, plus tags it has a colour for.
export function tagSuggestions(vmTags: string[][], appTags: string[][], colours?: Record<string, string>): string[] {
  return [...new Set([...vmTags.flat(), ...appTags.flat(), ...Object.keys(colours ?? {})])].sort();
}
