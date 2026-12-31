// SPDX-License-Identifier: AGPL-3.0-only
// A cluster's crest, worked out from the cluster ID and its hosts, so it needs no stored setting and
// is the same on every Controller. One gem per host with the master in the centre, and one lit facet
// per running VM. cluster-card.test.mjs pins the rule: changing it changes every cluster's crest.

type Palette = { ground: string; raised: string; metal: string; ink: string; muted: string; gems: [string, string, string] };

export const PALETTES: Palette[] = [
  { ground: "#14215a", raised: "#22347d", metal: "#d9b36a", ink: "#f7f3e8", muted: "#b9c2e6", gems: ["#5c8bff", "#f2c14e", "#f4f1e6"] },
  { ground: "#10332a", raised: "#1b4a3d", metal: "#c9d3c8", ink: "#f3f6ee", muted: "#a9c7ba", gems: ["#3cc287", "#ecd67c", "#ee7c55"] },
  { ground: "#481320", raised: "#641f2f", metal: "#e2b48c", ink: "#fdf1e6", muted: "#deb4b1", gems: ["#ea5a73", "#f6d9b8", "#f0a03c"] },
  { ground: "#0e2630", raised: "#1a3c49", metal: "#b9c7cc", ink: "#f1f5f3", muted: "#a5bfc8", gems: ["#22bdb6", "#f3efe0", "#ff8a5c"] },
  { ground: "#341f49", raised: "#4a2f64", metal: "#d9bcdc", ink: "#f9f2fb", muted: "#cbb5da", gems: ["#cf79dd", "#ffb648", "#7fd8d4"] },
  { ground: "#1f2329", raised: "#30363f", metal: "#aab2bb", ink: "#f3f5f0", muted: "#b4bcc6", gems: ["#b5d94c", "#eef0e6", "#5aa9e6"] },
  { ground: "#482112", raised: "#663520", metal: "#e6c79c", ink: "#fff3e4", muted: "#e0bca4", gems: ["#ff8f45", "#fbe6c5", "#52b9aa"] },
  { ground: "#1b3045", raised: "#2a4662", metal: "#cfd8e0", ink: "#f2f7fb", muted: "#afc3d6", gems: ["#6cc4f5", "#ffd166", "#f78fa7"] },
];

function hash(text: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) h = Math.imul(h ^ text.charCodeAt(i), 0x01000193);
  h ^= h >>> 15;
  return Math.imul(h, 0x2c1b3c6d) >>> 0;
}

export const paletteFor = (clusterID: string) => PALETTES[hash(`wv${clusterID}`) % PALETTES.length];

export type Point = [number, number];
export type CrestHost = { id: string; running: number; fresh: boolean };
export type CrestShape = { points: Point[]; fill?: string; stroke?: string; width?: number; dash?: number };
// The shapes that arrive together when the crest is drawn in: the frame, a ring of the pattern, or one host.
export type CrestLayer = { key: string; shapes: CrestShape[] };

const SQRT3 = Math.sqrt(3);
const DIRECTIONS: Point[] = [[1, 0], [0, 1], [-1, 1], [-1, 0], [0, -1], [1, -1]];
const RING_ONE: Record<number, number[]> = { 1: [0], 2: [0, 3], 3: [0, 2, 4], 4: [0, 1, 3, 4], 5: [0, 1, 2, 3, 4], 6: [0, 1, 2, 3, 4, 5] };

// Cells of one ring of the hexagon grid, clockwise.
function ring(radius: number): Point[] {
  let [q, r]: Point = [0, -radius];
  const cells: Point[] = [];
  for (const [dq, dr] of DIRECTIONS) for (let i = 0; i < radius; i++) { cells.push([q, r]); q += dq; r += dr; }
  return cells;
}

const corner = (x: number, y: number, r: number, i: number, turn = 0): Point => {
  const angle = (Math.PI / 180) * (60 * i - 90 + turn);
  return [x + r * Math.cos(angle), y + r * Math.sin(angle)];
};
const hexagon = (x: number, y: number, r: number, turn = 0) => Array.from({ length: 6 }, (_, i) => corner(x, y, r, i, turn));
const middle = (a: Point, b: Point): Point => [(a[0] + b[0]) / 2, (a[1] + b[1]) / 2];

// Mixes a colour towards white, or towards black when the amount is negative.
function shade(hex: string, amount: number): string {
  const target = amount < 0 ? 0 : 255;
  return `#${[1, 3, 5].map((i) => {
    const channel = parseInt(hex.slice(i, i + 2), 16);
    return Math.round(channel + (target - channel) * Math.abs(amount)).toString(16).padStart(2, "0");
  }).join("")}`;
}

// Where each host sits: the first (the master) in the centre, the rest spread evenly outward.
export function hostCells(count: number, clusterID: string): Point[] {
  const cells: Point[] = [[0, 0]];
  const turn = hash(clusterID) % 6;
  let left = count - 1;
  for (let radius = 1; left > 0; radius++) {
    const spots = ring(radius);
    const take = Math.min(left, spots.length);
    const chosen = radius === 1
      ? RING_ONE[take].map((i) => (i + turn) % 6)
      : Array.from({ length: take }, (_, i) => Math.floor((i * spots.length) / take));
    chosen.forEach((i) => cells.push(spots[i]));
    left -= take;
  }
  return cells;
}

const reachOf = (cells: Point[]) => Math.max(2, ...cells.map(([q, r]) => Math.max(Math.abs(q), Math.abs(r), Math.abs(q + r))));

function gem(x: number, y: number, size: number, colour: string, running: number): CrestShape[] {
  const facets: { points: Point[]; light: number }[] = [];
  for (let i = 0; i < 6; i++) {
    const a = corner(x, y, size * 0.88, i), b = corner(x, y, size * 0.88, i + 1), c: Point = [x, y];
    const [ab, bc, ca] = [middle(a, b), middle(b, c), middle(c, a)];
    // Lit from the upper left, like a cut stone.
    const facing = Math.cos((Math.PI / 180) * (60 * i - 60 - 235));
    facets.push(
      { points: [c, ca, bc], light: facing * 0.16 + 0.12 },
      { points: [ab, bc, ca], light: facing * 0.3 },
      { points: [a, ab, ca], light: facing * 0.22 - 0.05 },
      { points: [ab, b, bc], light: facing * 0.22 + 0.05 },
    );
  }
  return facets.map(({ points, light }, i) => {
    // Inner facets light first and alternate round the gem, so a few VMs still make an even star.
    const side = Math.floor(i / 4);
    const lit = (i % 4) * 6 + (side % 2 ? 3 : 0) + Math.floor(side / 2) < running;
    return { points, fill: lit ? shade(colour, light + 0.12) : shade(colour, -0.42 + light * 0.5) };
  });
}

/** The crest in paint order, inside a -100..100 square. The first host is the master. */
export function crestLayers(clusterID: string, hosts: CrestHost[]): CrestLayer[] {
  const palette = paletteFor(clusterID);
  const seed = hash(`${clusterID}/pattern`);
  const cells = hostCells(hosts.length, clusterID);
  const reach = reachOf(cells);
  const size = 88 / (SQRT3 * (reach + 0.5) + 0.35);
  const at = ([q, r]: Point): Point => [size * SQRT3 * (q + r / 2), size * 1.5 * r];
  const layers: CrestLayer[] = [{ key: "frame", shapes: [
    { points: hexagon(0, 0, 98, 30), fill: palette.metal },
    { points: hexagon(0, 0, 94, 30), fill: shade(palette.ground, -0.25) },
    { points: hexagon(0, 0, 90.5, 30), fill: palette.ground, stroke: shade(palette.metal, -0.35), width: 0.8 },
  ] }];

  // The pattern behind the gems repeats in all six directions; the cluster ID picks its motifs.
  const taken = new Set(cells.map(String));
  for (let radius = 1; radius <= reach; radius++) {
    const shapes: CrestShape[] = [];
    ring(radius).forEach((cell, i) => {
      if (taken.has(String(cell))) return;
      const [x, y] = at(cell);
      const motif = (seed >>> (((radius - 1) * 5 + (i % radius) * 3) % 27)) % 5;
      shapes.push({ points: hexagon(x, y, size * 0.92), fill: motif % 2 ? palette.raised : shade(palette.ground, 0.05) });
      if (motif === 1 || motif === 4) shapes.push({ points: hexagon(x, y, size * 0.5), fill: palette.ground, stroke: palette.metal, width: 0.9 });
      if (motif === 2) for (let k = 0; k < 6; k += 2) shapes.push({ points: [[x, y], corner(x, y, size * 0.8, k), corner(x, y, size * 0.8, k + 1)], fill: palette.raised });
      if (motif === 3) shapes.push({ points: hexagon(x, y, size * 0.24, 30), fill: palette.metal });
    });
    layers.push({ key: `ring-${radius}`, shapes });
  }

  // The master goes last, so its rim sits on top of its neighbours.
  for (let i = hosts.length - 1; i >= 0; i--) {
    const { id, fresh, running } = hosts[i];
    const [x, y] = at(cells[i]);
    layers.push({ key: id, shapes: fresh
      ? [
        { points: hexagon(x, y, size * 0.98), fill: palette.metal },
        ...gem(x, y, size, palette.gems[i % 3], running),
        ...(i ? [] : [{ points: hexagon(x, y, size * 0.98), stroke: shade(palette.metal, 0.45), width: 1.6 }]),
      ]
      : [{ points: hexagon(x, y, size * 0.9), fill: shade(palette.ground, -0.35), stroke: palette.metal, width: 1, dash: 2.4 }] });
  }
  return layers;
}

/** The crest in text: a filled hexagon for each host, or an x while it is not reporting. */
export function crestText(clusterID: string, hosts: CrestHost[]): string[] {
  const cells = hostCells(hosts.length, clusterID);
  const reach = reachOf(cells);
  const byCell = new Map(cells.map((cell, i) => [String(cell), hosts[i]]));
  return Array.from({ length: reach * 2 + 1 }, (_, row) => {
    const r = row - reach;
    const first = Math.max(-reach, -reach - r);
    const glyphs = Array.from({ length: reach * 2 + 1 - Math.abs(r) }, (_, i) => {
      const host = byCell.get(String([first + i, r]));
      return host ? (host.fresh ? "⬢" : "x") : "⬡";
    });
    return " ".repeat(Math.abs(r)) + glyphs.join(" ");
  });
}
