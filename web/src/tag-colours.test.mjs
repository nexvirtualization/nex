// SPDX-License-Identifier: AGPL-3.0-only
// Tag colour model: preset palette, readable light/dark shades, and per-cluster colour lookups.
import assert from "node:assert/strict";
import { bundleTestModule } from "./test-helpers.mjs";

const { TAG_COLOUR_PRESETS, agreedTagColour, contrastRatio, normaliseTag, tagColourFor, tagShades, tagSuggestions } = await import(
  bundleTestModule(new URL("./tag-colours.ts", import.meta.url), "tag-colours")
);

function hslToHex(h, s, l) {
  s /= 100; l /= 100;
  const a = s * Math.min(l, 1 - l);
  const channel = n => {
    const k = (n + h / 30) % 12;
    return Math.round(255 * (l - a * Math.max(-1, Math.min(k - 3, 9 - k, 1))));
  };
  return "#" + [0, 8, 4].map(n => channel(n).toString(16).padStart(2, "0")).join("");
}

function minContrast(hex) {
  const { light, dark } = tagShades(hex);
  return Math.min(contrastRatio(light.text, light.fill), contrastRatio(dark.text, dark.fill));
}

assert.equal(TAG_COLOUR_PRESETS.length, 12);
assert.deepEqual(TAG_COLOUR_PRESETS.map(p => p.hex), [
  "#e5484d", "#f76b15", "#e5a00d", "#d4b106", "#7cb342", "#30a46c",
  "#12a594", "#05a2c2", "#3e63dd", "#5b5bd6", "#8e4ec6", "#d6409f",
]);

for (const preset of [...TAG_COLOUR_PRESETS, { name: "none", hex: null }, { name: "empty", hex: "" }]) {
  assert.ok(minContrast(preset.hex) >= 4.5, `${preset.name} reaches 4.5:1 in both themes`);
}
assert.deepEqual(tagShades(null).light, { fill: "#e6e8f0", text: "#3a4060" });
assert.deepEqual(tagShades("").dark, { fill: "#2a3050", text: "#d6dbf0" });

let sweepMin = Infinity;
for (let h = 0; h <= 350; h += 10) {
  for (const s of [20, 60, 100]) {
    for (const l of [10, 50, 95]) {
      const hex = hslToHex(h, s, l);
      const ratio = minContrast(hex);
      sweepMin = Math.min(sweepMin, ratio);
      assert.ok(ratio >= 4.5, `${hex} (h${h} s${s} l${l}) reaches 4.5:1, got ${ratio.toFixed(2)}`);
    }
  }
}
for (const hex of ["#000000", "#ffffff", "#808080"]) assert.ok(minContrast(hex) >= 4.5, `${hex} reaches 4.5:1`);
console.log(`sweep minimum contrast ${sweepMin.toFixed(2)}`);

assert.equal(contrastRatio("#000000", "#ffffff"), 21);

const clusters = [
  { id: "c1", name: "one", site_id: "s", master_host_id: "h1", tag_colours: { media: "#8e4ec6", prod: "#e5484d" } },
  { id: "c2", name: "two", site_id: "s", master_host_id: "h2", tag_colours: { media: "#8e4ec6" } },
  { id: "c3", name: "three", site_id: "s", master_host_id: "h3" },
];
assert.equal(tagColourFor(clusters, "c1", "media"), "#8e4ec6");
assert.equal(tagColourFor(clusters, "c1", "nope"), null);
assert.equal(tagColourFor(clusters, "c1", "constructor"), null);
assert.equal(tagColourFor(clusters, "c3", "media"), null);
assert.equal(tagColourFor(clusters, "missing", "media"), null);

assert.equal(agreedTagColour(clusters, ["c1", "c2"], "media"), "#8e4ec6");
assert.equal(agreedTagColour(clusters, ["c1", "c3"], "media"), null);
assert.equal(agreedTagColour(clusters, ["c1", "c2"], "prod"), null);
assert.equal(agreedTagColour(clusters, new Set(["c1"]), "prod"), "#e5484d");
assert.equal(agreedTagColour(clusters, [], "media"), null);

assert.equal(normaliseTag(" Arr "), "arr");
assert.equal(normaliseTag("web-01"), "web-01");
assert.equal(normaliseTag("bad tag"), null);
assert.equal(normaliseTag(""), null);
assert.equal(normaliseTag("a".repeat(32)), "a".repeat(32));
assert.equal(normaliseTag("a".repeat(33)), null);

assert.deepEqual(
  tagSuggestions([["prod", "db"], [], ["db"]], [["media", "prod"]], { backup: "#30a46c", media: "#8e4ec6" }),
  ["backup", "db", "media", "prod"],
);
assert.deepEqual(tagSuggestions([], []), []);

console.log("tag-colours tests passed");
