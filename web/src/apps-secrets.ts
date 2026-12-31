// SPDX-License-Identifier: AGPL-3.0-only
// Secrets in the form an application needs. Core reports the form on each password field
// (AppField.generate, from the package's generate: setting) and refuses a new or changed answer
// that does not match; these helpers generate values in it and describe it in Core's words.
import type { AppSecretFormat } from "./apps-model";

// Letters and digits that cannot be mistaken for each other when read aloud or copied by hand.
const letters = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const upper = letters.slice(0, 24), lower = letters.slice(24), digits = "23456789";
const alnum = letters + digits;
// Must match protocol.AppSecretSymbols: safe in shell, YAML, URLs and connection strings.
const symbols = "-_.~+=!^";

// randomIndex picks an index below n with no modulo bias.
function randomIndex(n: number): number {
  const limit = 256 - (256 % n);
  for (;;) {
    const [b] = crypto.getRandomValues(new Uint8Array(1));
    if (b < limit) return b % n;
  }
}
const pick = (chars: string, count: number) => Array.from({ length: count }, () => chars[randomIndex(chars.length)]).join("");
const randomBytes = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const base64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));

// generateSecret makes a random value in format f; with no format, 24 letters and digits.
export function generateSecret(f?: AppSecretFormat | null): string {
  if (!f) return pick(alnum, 24);
  const prefix = f.prefix ?? "";
  switch (f.format) {
    case "hex":
      return prefix + Array.from(randomBytes(Math.ceil((f.length ?? 64) / 2)), b => b.toString(16).padStart(2, "0")).join("").slice(0, f.length ?? 64);
    case "base64":
      return prefix + base64(randomBytes(f.bytes ?? 32));
    case "base64url":
      return prefix + base64(randomBytes(f.bytes ?? 32)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    case "uuid":
      return prefix + crypto.randomUUID();
    case "password": {
      // One of each required kind of character at random places, the rest from all of them.
      const chars = [...pick(upper + lower + digits + symbols, Math.max(f.length ?? 24, 4))];
      const places = [...chars.keys()];
      for (const kind of [upper, lower, digits, symbols]) {
        const at = places.splice(randomIndex(places.length), 1)[0];
        chars[at] = pick(kind, 1);
      }
      return prefix + chars.join("");
    }
    default:
      return prefix + pick(alnum, f.length ?? 24);
  }
}

// describeSecret says what a value in format f looks like, in Core's words.
export function describeSecret(f: AppSecretFormat): string {
  let d = "";
  if (f.format === "alnum" || f.format === "password") {
    const min = f.min_length ?? f.length ?? 24, max = f.max_length ?? 0;
    d = max === min ? `exactly ${min}` : max ? `${min} to ${max}` : `at least ${min}`;
    d += f.format === "alnum" ? " letters and digits" : " characters with an upper-case letter, a lower-case letter, a digit and a symbol";
  } else if (f.format === "hex") d = `exactly ${f.length} hexadecimal digits`;
  else if (f.format === "base64") d = `${f.bytes} bytes in base64`;
  else if (f.format === "base64url") d = `${f.bytes} bytes in URL-safe base64`;
  else if (f.format === "uuid") d = "a UUID";
  return f.prefix ? `${d}, after ${JSON.stringify(f.prefix)}` : d;
}

function decodedLength(text: string, urlSafe: boolean): number {
  const body = urlSafe ? text.replace(/=+$/, "") : text;
  if (urlSafe ? !/^[A-Za-z0-9_-]*$/.test(body) : !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(body)) return -1;
  if (urlSafe && body.length % 4 === 1) return -1;
  try {
    const standard = urlSafe ? body.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((body.length + 3) % 4) : body;
    const decoded = atob(standard);
    // Core decodes strictly: unused padding bits must be zero, so the value re-encodes to itself.
    const again = btoa(decoded);
    if ((urlSafe ? again.replace(/=+$/, "") : again) !== (urlSafe ? standard.replace(/=+$/, "") : standard)) return -1;
    return decoded.length;
  } catch {
    return -1;
  }
}

// secretFits reports whether value has format f, as Core checks it.
export function secretFits(f: AppSecretFormat, value: string): boolean {
  const prefix = f.prefix ?? "";
  if (!value.startsWith(prefix)) return false;
  const v = value.slice(prefix.length);
  const lengthFits = () => v.length >= (f.min_length ?? f.length ?? 24) && (!f.max_length || v.length <= f.max_length);
  switch (f.format) {
    case "alnum": return /^[A-Za-z0-9]*$/.test(v) && lengthFits();
    case "password": return /^[!-~]*$/.test(v) && /[A-Z]/.test(v) && /[a-z]/.test(v) && /[0-9]/.test(v) && /[^A-Za-z0-9]/.test(v) && lengthFits();
    case "hex": return v.length === f.length && /^[0-9A-Fa-f]*$/.test(v);
    case "base64": return decodedLength(v, false) === f.bytes;
    case "base64url": return decodedLength(v, true) === f.bytes;
    case "uuid": return /^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$/.test(v);
  }
  return true;
}
