// SPDX-License-Identifier: AGPL-3.0-only
// Hash routing and sidebar metadata for the Controller UI.
import type { DrawerKind, DrawerTarget, RouteId } from "./page-types";

export type ConsoleRoute = {
  kind: "vm" | "host" | "app";
  id: string;
  clusterID?: string;
};

export type ParsedRoute = {
  route: RouteId;
  params: URLSearchParams;
  drawer: DrawerTarget | null;
  console: ConsoleRoute | null;
  /** Non-null when a short object or task path was normalized to a canonical hash. */
  redirectTo: string | null;
};

const VALID_ROUTES = new Set<RouteId>([
  "overview",
  "workloads",
  "vms",
  "hosts",
  "storage",
  "networks",
  "backups",
  "apps",
  "activity",
  "settings",
]);

function safeDecode(part: string): string {
  try {
    return decodeURIComponent(part);
  } catch {
    return part;
  }
}

export function buildRouteHash(
  route: RouteId,
  params?: Record<string, string | undefined>,
  drawer?: DrawerTarget | null,
): string {
  const sp = new URLSearchParams();
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      if (v) sp.set(k, v);
    }
  }
  if (drawer) {
    sp.set("drawer", drawer.id);
    if (drawer.kind) sp.set("drawerKind", drawer.kind);
    if (drawer.clusterID) sp.set("drawerCluster", drawer.clusterID);
    sp.set("drawerTab", drawer.tab || "");
    sp.set("drawerSection", drawer.section || "");
  }
  const qs = sp.toString();
  const base = route === "overview" ? "/overview" : `/${route}`;
  return `#${base}${qs ? `?${qs}` : ""}`;
}

export function buildConsoleHash(kind: "vm" | "host" | "app", id: string, clusterID?: string): string {
  const sp = new URLSearchParams();
  if (clusterID) sp.set("cluster", clusterID);
  const qs = sp.toString();
  return `#/console/${encodeURIComponent(kind)}/${encodeURIComponent(id)}${qs ? `?${qs}` : ""}`;
}

function drawerFromParams(route: RouteId, params: URLSearchParams): DrawerTarget | null {
  const id = params.get("drawer") || "";
  if (!id) return null;
  const clusterID = params.get("drawerCluster") || params.get("cluster");
  const rawKind = params.get("drawerKind") as DrawerKind | null;
  const defaultKind: Record<RouteId, DrawerKind> = {
    overview: "cluster",
    workloads: "vm",
    vms: "vm",
    hosts: "host",
    storage: "storage",
    networks: "network",
    backups: "backup",
    apps: "app",
    activity: "cluster",
    settings: "site",
  };
  return {
    kind: rawKind || defaultKind[route],
    id,
    clusterID: clusterID && clusterID !== "*" ? clusterID : undefined,
    tab: (params.get("drawerTab") ?? params.get("tab")) || undefined,
    section: (params.get("drawerSection") ?? params.get("section")) || undefined,
  };
}

/**
 * Parse a location hash (with or without leading `#`) into a canonical route.
 */
export function parseControllerRoute(rawHash: string): ParsedRoute {
  const cleaned = rawHash.startsWith("#") ? rawHash.slice(1) : rawHash;
  const [rawPath = "/", rawQuery = ""] = cleaned.split("?");
  const params = new URLSearchParams(rawQuery);
  const parts = rawPath.split("/").filter(Boolean).map(safeDecode);

  if (parts.length === 0) {
    return { route: "overview", params, drawer: drawerFromParams("overview", params), console: null, redirectTo: null };
  }

  const [first, second, third, fourth] = parts;

  // Full-screen console routes
  if (first === "console" && second && third && (second === "vm" || second === "host" || second === "app")) {
    return {
      route: second === "vm" ? "vms" : second === "host" ? "hosts" : "apps",
      params,
      drawer: null,
      console: { kind: second, id: third, clusterID: params.get("cluster") || undefined },
      redirectTo: null,
    };
  }

  // Task links from the overview's attention list
  if (first === "tasks") {
    const redirectTo = buildRouteHash("activity", { tab: "tasks", item: second || undefined });
    const resolved = parseControllerRoute(redirectTo);
    return { ...resolved, redirectTo };
  }

  // Canonical routes (with optional direct object path like #/vms/:id)
  if (VALID_ROUTES.has(first as RouteId)) {
    const route = first as RouteId;
    if (second) {
      if ((route === "apps" || route === "workloads") && (second === "catalogue" || second === "updates")) {
        const redirectTo = buildRouteHash(route, { cluster: params.get("cluster") || undefined, tab: second === "updates" ? "runtime" : second });
        return { ...parseControllerRoute(redirectTo), redirectTo };
      }
      const kindMap: Partial<Record<RouteId, DrawerKind>> = {
        vms: "vm",
        hosts: "host",
        storage: "storage",
        networks: "network",
      };
      const drawerKind = kindMap[route];
      if (drawerKind) {
        const redirectTo = buildRouteHash(route, { cluster: params.get("cluster") || undefined }, {
          kind: drawerKind,
          id: second,
          tab: third || undefined,
          section: fourth || undefined,
        });
        return { ...parseControllerRoute(redirectTo), redirectTo };
      }
    }
    return {
      route,
      params,
      drawer: drawerFromParams(route, params),
      console: null,
      redirectTo: null,
    };
  }

  // Unknown path falls back cleanly to overview
  const redirectTo = buildRouteHash("overview");
  return { route: "overview", params: new URLSearchParams(), drawer: null, console: null, redirectTo };
}

export function canonicalControllerPath(path: string): string {
  return parseControllerRoute(path).redirectTo?.slice(1) ?? path;
}
