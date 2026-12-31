// SPDX-License-Identifier: AGPL-3.0-only
// Secrets in an application's form: every generated value fits its format as Core checks it, the
// description matches Core's words, and typed values in the wrong form are caught.
// run with: node src/apps-secrets.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { bundleTestModule } from "./test-helpers.mjs";

const { generateSecret, describeSecret, secretFits } = await import(bundleTestModule(new URL("./apps-secrets.ts", import.meta.url), "apps-secrets"));

const shared = JSON.parse(readFileSync(new URL("../../internal/apps/testdata/secret_formats.json", import.meta.url), "utf8"));
assert.ok(shared.length > 0, "shared secret format table is loaded");
for (const c of shared) {
  assert.equal(describeSecret(c.format), c.description, `description drift for ${JSON.stringify(c.format)}`);
  for (const v of c.good) assert.equal(secretFits(c.format, v), true, `shared good value refused: ${JSON.stringify(c.format)} ${JSON.stringify(v)}`);
  for (const v of c.bad) assert.equal(secretFits(c.format, v), false, `shared bad value accepted: ${JSON.stringify(c.format)} ${JSON.stringify(v)}`);
}

const formats = [
  { format: "alnum", length: 24, min_length: 24 },
  { format: "alnum", length: 32, min_length: 32, max_length: 32 },
  { format: "hex", length: 64 },
  { format: "hex", length: 63 },
  { format: "password", length: 20, min_length: 12 },
  { format: "password", length: 8, min_length: 8 },
  { format: "base64", bytes: 32, prefix: "base64:" },
  { format: "base64", bytes: 17 },
  { format: "base64url", bytes: 32, prefix: "k4.local." },
  { format: "uuid" },
];
for (const f of formats) {
  const seen = new Set();
  for (let i = 0; i < 200; i++) {
    const v = generateSecret(f);
    assert.ok(secretFits(f, v), `${JSON.stringify(f)} generated ${v}, which does not fit`);
    seen.add(v);
  }
  assert.equal(seen.size, 200, `${f.format} values repeat`);
}
assert.match(generateSecret(), /^[A-Za-z0-9]{24}$/, "no format keeps 24 letters and digits");
assert.match(generateSecret({ format: "password", length: 24, min_length: 24 }), /^[A-Za-z0-9\-_.~+=!^]{24}$/, "only the shell- and URL-safe symbols");

// Core's words (internal/apps/secret.go SecretDescription).
assert.equal(describeSecret({ format: "hex", length: 64 }), "exactly 64 hexadecimal digits");
assert.equal(describeSecret({ format: "alnum", length: 32, min_length: 32, max_length: 32 }), "exactly 32 letters and digits");
assert.equal(describeSecret({ format: "alnum", length: 24, min_length: 16, max_length: 32 }), "16 to 32 letters and digits");
assert.equal(describeSecret({ format: "password", length: 20, min_length: 12 }), "at least 12 characters with an upper-case letter, a lower-case letter, a digit and a symbol");
assert.equal(describeSecret({ format: "base64", bytes: 32, prefix: "base64:" }), "32 bytes in base64, after \"base64:\"");
assert.equal(describeSecret({ format: "base64url", bytes: 32 }), "32 bytes in URL-safe base64");
assert.equal(describeSecret({ format: "uuid" }), "a UUID");

// Typed values Core refuses.
assert.equal(secretFits({ format: "hex", length: 64 }, "abc123abc123abc123abc123"), false);
assert.equal(secretFits({ format: "base64", bytes: 32, prefix: "base64:" }, btoaBytes(32)), false, "missing prefix");
assert.equal(secretFits({ format: "base64", bytes: 32 }, btoaBytes(31)), false, "wrong byte count");
assert.equal(secretFits({ format: "base64url", bytes: 16 }, "AAAAAAAAAAAAAAAAAAAA_w"), true);
assert.equal(secretFits({ format: "base64url", bytes: 16 }, "AAAAAAAAAAAAAAAAAAAA/w"), false, "standard alphabet in URL-safe base64");
assert.equal(secretFits({ format: "password", length: 20, min_length: 12 }, "abcdefgh123!"), false, "no upper-case letter");
assert.equal(secretFits({ format: "password", length: 20, min_length: 12 }, "Abcdefgh 123!"), false, "space");
assert.equal(secretFits({ format: "alnum", length: 32, min_length: 32, max_length: 32 }, "a".repeat(33)), false, "too long");
// Core decodes base64 strictly: non-zero padding bits and line breaks are refused on both sides.
assert.equal(secretFits({ format: "base64", bytes: 32 }, "A".repeat(42) + "B="), false, "non-zero padding bits");
assert.equal(secretFits({ format: "base64", bytes: 32 }, "A".repeat(42) + "A="), true);
assert.equal(secretFits({ format: "base64url", bytes: 16 }, "AAAAAAAAAAAAAAAAAAAA_x"), false, "non-zero padding bits, URL-safe");
assert.equal(secretFits({ format: "base64", bytes: 16 }, "AAAAAAAAAAAAAAAAAAAA\nAA=="), false, "line break");

function btoaBytes(n) {
  return Buffer.alloc(n, 7).toString("base64");
}
console.log("apps-secrets: ok");
