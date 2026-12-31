// SPDX-License-Identifier: AGPL-3.0-only
import { parseDocument, stringify } from "yaml";

export type ComposeTone = "string" | "number" | "boolean" | "name" | "muted";
export type ComposePart = { text: string; tone: ComposeTone; chip?: "warning" | "neutral" };
export type ComposeTag = { label: string; tone: "info" | "success" | "warning" | "danger" | "neutral" };
export type ComposeRow = {
  id: string;
  key: string;
  keyTone?: ComposeTone;
  separator?: string;
  value?: ComposePart[];
  full?: string;
  tags: ComposeTag[];
  children: ComposeRow[];
  divider?: boolean;
};
type ComposePreview = {
  rows: ComposeRow[];
  services: number;
  volumes: number;
  networks: number;
};

type PathKey = string | number | { yaml: string };
type Path = PathKey[];
type Mapping = Map<unknown, unknown>;

const longID = /[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{16,}/gi;
const hostConstraint = /^\s*node\.labels\.nex\.host\s*==\s*([^\s]+)\s*$/;

export function shortenComposeValue(value: string): string {
  return value.replace(longID, (id) => `${id.slice(0, 6)}…${id.slice(-4)}`);
}

function displayText(value: string): string {
  return shortenComposeValue(value).replace(/\r\n?|\n/g, "\\n");
}

function isMap(value: unknown): value is Mapping {
  return value instanceof Map;
}

function mapKey(key: unknown): PathKey {
  return typeof key === "string" ? key : { yaml: stringify(key, { collectionStyle: "flow", lineWidth: 0 }).trim() };
}

function count(value: unknown): number {
  return isMap(value) ? value.size : Array.isArray(value) ? value.length : 0;
}

export function describeMount(value: string) {
  const [source, target, mode, ...extra] = value.split(":");
  if (!source || !target?.startsWith("/") || extra.length > 0) return null;
  const bind = source.startsWith("/") || source.startsWith(".");
  const readOnly = mode?.split(",").includes("ro") ?? false;
  return {
    source: bind ? source.replace(/\/+$/, "").split("/").at(-1) || source : source,
    target,
    tag: {
      label: `${bind ? "bind" : "named"} · ${readOnly ? "read-only" : "rw"}`,
      tone: readOnly ? "success" : "neutral",
    } satisfies ComposeTag,
  };
}

export function describeImage(value: string) {
  const at = value.indexOf("@");
  const digest = at < 0 ? "" : value.slice(at);
  const image = at < 0 ? value : value.slice(0, at);
  const colon = image.lastIndexOf(":");
  const tag = colon > image.lastIndexOf("/") ? image.slice(colon + 1) : "";
  return {
    repository: tag ? image.slice(0, colon) : image,
    tag,
    digest,
    unpinned: !digest && (!tag || tag === "latest"),
  };
}

const part = (text: string, tone: ComposeTone, chip?: ComposePart["chip"]): ComposePart =>
  ({ text: displayText(text), tone, chip });
const arrow = () => part(" → ", "muted");
const serviceField = (path: Path, key: string) =>
  path[0] === "services" && path.length === 3 && path[2] === key;
const isConstraint = (path: Path) =>
  path[0] === "services" && path[2] === "deploy" && path[3] === "placement" && path[4] === "constraints";

function describeRow(
  key: PathKey,
  value: unknown,
  path: Path,
  hostName: (id: string) => string | undefined,
): ComposeRow {
  const row: ComposeRow = { id: "", key: "", tags: [], children: [] };
  const mark = (label: string, tone: ComposeTag["tone"] = "neutral") => row.tags.push({ label, tone });
  const topResource = path[0] === "volumes" || path[0] === "networks";
  if (path.length === 1 && key === "services") {
    const n = count(value);
    mark(`${n} service${n === 1 ? "" : "s"}`, "info");
  }
  if (path.length === 1 && topResource) mark("top-level");
  if (path.length === 2 && path[0] === "services") mark("service", "info");
  if (serviceField(path, "volumes")) mark(`${count(value)} mounts`, "info");
  if (serviceField(path, "networks")) mark(`${count(value)} attached`, "info");
  if (isConstraint(path) && path.length === 5 &&
      Array.isArray(value) && value.some((item) => typeof item === "string" && hostConstraint.test(item))) {
    mark("pinned · no failover", "danger");
  }
  if ((topResource && path.length === 2) || path.at(-2) === "labels" ||
      (path.length === 4 && path[0] === "services" && path[2] === "networks")) row.keyTone = "name";

  if (topResource && path.length === 2 && isMap(value)) {
    const external = path[0] === "networks" && value.get("external") === true;
    const options = value.get("driver_opts");
    const encrypted = isMap(options) ? options.get("encrypted") : undefined;
    if (external) mark("external");
    if (path[0] === "networks" && (encrypted === true || encrypted === "true")) mark("encrypted", "success");

    const name = value.get("name");
    if (typeof name === "string" && value.size === (external ? 2 : 1)) {
      row.separator = " → ";
      row.value = [part(name, "name")];
      row.full = name;
      return row;
    }
  }

  if (path[0] === "services" && path.length === 4 && path[2] === "networks" && isMap(value)) {
    const aliases: unknown = value.get("aliases");
    if (value.size === 1 && Array.isArray(aliases) && aliases.length > 0 && aliases.every((alias) => typeof alias === "string")) {
      row.separator = "  alias  ";
      row.value = [part(aliases.join(", "), "name")];
      row.full = aliases.join(", ");
      return row;
    }
  }

  if (typeof value === "string") {
    row.full = value;
    if (path[0] === "services" && path.length === 4 && path[2] === "volumes" && typeof key === "number") {
      const mount = describeMount(value);
      if (mount) {
        row.value = [part(mount.source, "name"), arrow(), part(mount.target, "name")];
        row.tags.push(mount.tag);
        return row;
      }
    }
    if (serviceField(path, "image")) {
      const image = describeImage(value);
      row.value = [part(image.repository, "string")];
      if (image.tag) row.value.push(part(`:${image.tag}`, "string", "warning"));
      if (image.digest) row.value.push(part(image.digest, "name"));
      if (image.unpinned) mark("unpinned", "warning");
      return row;
    }
    if (serviceField(path, "user")) {
      const user = /^(\d+):(\d+)$/.exec(value);
      if (user) {
        row.value = [part(user[1], "number"), part(":", "muted"), part(user[2], "number"), part("uid · gid", "muted", "neutral")];
        return row;
      }
    }
    if (isConstraint(path) && path.length === 6) {
      const id = hostConstraint.exec(value)?.[1];
      if (id) {
        row.value = [part("node.labels.nex.host", "name"), part(" == ", "muted"), part(id, "name")];
        const host = hostName(id);
        if (host && host !== id) row.value.push(part(host, "muted", "neutral"));
        return row;
      }
    }
  }
  return row;
}

function buildRow(
  key: PathKey,
  value: unknown,
  path: Path,
  hostName: (id: string) => string | undefined,
  ancestors: Set<unknown>,
): ComposeRow {
  const id = JSON.stringify(path);
  // Preserve service and resource groups. Only flatten ordinary singleton mapping chains.
  let displayKey = key;
  while (typeof displayKey === "string" && displayKey && path.length >= 3 &&
         path[2] !== "networks" && path[2] !== "volumes" && path[2] !== "labels" &&
         isMap(value) && value.size === 1) {
    if (ancestors.has(value)) throw new Error("Circular YAML alias");
    const [[childKey, child]] = value;
    if (typeof childKey !== "string" || !childKey) break;
    if (child === value) throw new Error("Circular YAML alias");
    displayKey += `.${childKey}`;
    path = [...path, childKey];
    // A singleton alias chain can loop through multiple mappings.
    ancestors = new Set(ancestors).add(value);
    value = child;
  }
  const row = describeRow(key, value, path, hostName);
  row.id = id;
  const label = typeof displayKey === "string" ? displayKey || '""' :
    typeof displayKey === "number" ? "" : `[${displayKey.yaml}]`;
  row.key = displayText(label);
  if (row.key !== label) row.full = row.full === undefined ? label : `${label}: ${row.full}`;
  if (row.value) return row;

  if (isMap(value) || Array.isArray(value)) {
    if (ancestors.has(value)) throw new Error("Circular YAML alias");
    ancestors.add(value);
    const entries = isMap(value) ? Array.from(value, ([key, child]) => [mapKey(key), child] as const) : value.entries();
    for (const [childKey, child] of entries) {
      row.children.push(buildRow(childKey, child, [...path, childKey], hostName, ancestors));
    }
    ancestors.delete(value);
    if (!row.children.length) row.value = [part(isMap(value) ? "{}" : "[]", "muted")];
    return row;
  }

  const raw = value === null || value === undefined ? "null" : String(value);
  const type = typeof value;
  const named = typeof value === "string" &&
    (/^(?:\.?\.?\/)/.test(value) || topName(path) || path[2] === "networks" || path.at(-2) === "labels");
  row.value = [part(raw || '""', named ? "name" : type === "number" || type === "bigint" ? "number" :
    type === "boolean" ? "boolean" : type === "string" ? "string" : "muted")];
  row.full ??= raw;
  return row;
}

function topName(path: Path) {
  return (path[0] === "volumes" || path[0] === "networks") && path.length === 3 && path[2] === "name";
}

export function parseComposePreview(yaml: string, hostName: (id: string) => string | undefined = () => undefined): ComposePreview | null {
  try {
    const doc = parseDocument(yaml, { intAsBigInt: true, merge: true });
    if (doc.errors.length) return null;
    const root: unknown = doc.toJS({ mapAsMap: true, maxAliasCount: 100 });
    if (!isMap(root)) return null;
    const groupOrder = (key: unknown) => key === "services" ? 0 : key === "volumes" || key === "networks" ? 1 : 2;
    const entries = [...root].sort(([a], [b]) => groupOrder(a) - groupOrder(b));
    const rows = entries.map(([rawKey, value]) => {
      const key = mapKey(rawKey);
      return buildRow(key, value, [key], hostName, new Set([root]));
    });
    const resource = rows.find((row) => row.key === "volumes" || row.key === "networks");
    if (root.has("services") && resource) resource.divider = true;
    return { rows, services: count(root.get("services")), volumes: count(root.get("volumes")), networks: count(root.get("networks")) };
  } catch {
    return null;
  }
}
