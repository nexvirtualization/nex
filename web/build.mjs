// SPDX-License-Identifier: AGPL-3.0-only
import { build, context } from "esbuild";
import { cp, mkdir, rm } from "node:fs/promises";
await rm("dist/chunks", { recursive: true, force: true });
await mkdir("dist", { recursive: true });
await cp("public", "dist", { recursive: true });
const demo = process.argv.includes("--demo");
const watch = process.argv.includes("--watch");
const shared = {
  define: {
    __NEX_DEMO__: String(demo),
    __NEX_DEV__: String(watch || process.argv.includes("--dev-fixtures")),
  },
  bundle: true,
  minify: true,
  outdir: "dist",
  entryNames: "[name]",
  target: "es2022",
  format: "esm",
  legalComments: "external",
  external: ["/nex-*.svg", "/fonts/*"],
};
const configs = [
  {
    ...shared,
    entryPoints: demo ? { app: "src/demo.ts" } : { app: "src/main.tsx" },
    splitting: true,
    chunkNames: "chunks/[name]-[hash]",
  },
  // Build local separately without splitting so esbuild tree-shakes Controller-only
  // icons and never emits a shared icon chunk or touches dist/chunks.
  ...(!demo
    ? [
        {
          ...shared,
          entryPoints: { local: "src/local.tsx" },
          splitting: false,
        },
      ]
    : []),
];
if (watch) {
  await Promise.all(configs.map(async (options) => (await context(options)).watch()));
} else {
  for (const options of configs) {
    await build(options);
  }
}
