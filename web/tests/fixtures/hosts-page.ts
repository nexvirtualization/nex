// SPDX-License-Identifier: AGPL-3.0-only
// Made-up clusters for the Hosts & cluster page checks: ?scenario=hosts&case=<one of HostsCase>.
import type { Member, MembersReport, RolloutView } from "../../src/cluster-types";
import type { HAReport } from "../../src/ha-policy";
import type { Data } from "../../src/types";

export type HostsCase =
  | "many" // healthy master, full busy host, update and maintenance, silent host
  | "stale-apps" // the last empty application report could not be refreshed
  | "one" // one healthy host
  | "rollout" // a rolling update is running
  | "paused" // it stopped on an error
  | "denied" // an account that may only look
  | "all" // two clusters, none selected
  | "silent-master"
  | "unread"; // membership cannot be read, one host nearly full, one revoked

const GiB = 1024 ** 3;
const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString();
const svg = (body: string) => btoa(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">${body}</svg>`);
const LOGOS = {
  wiki: svg('<path fill="#1ba0e2" d="M4 8h24v16H4z"/><path fill="#fff" d="M8 12h16v2H8zm0 5h11v2H8z"/>'),
  photos: svg('<circle cx="16" cy="16" r="13" fill="#e8590c"/><circle cx="16" cy="16" r="6" fill="#ffe8cc"/>'),
  chat: svg('<path fill="#7048e8" d="M3 5h26v18H15l-7 6v-6H3z"/>'),
  notes: svg('<path fill="#141414" d="M6 3h15l5 5v21H6z"/>'),
};

const release = (n: number) => ({ label: `1.${n}.0`, sequence: 100 + n });

export function buildHostsFixture(kind: HostsCase) {
  const host = (n: number, cpu: number, memory: number, image: Record<string, unknown> = {}, extra: Record<string, unknown> = {}) => {
    const { inventory, ...rest } = extra as { inventory?: Record<string, unknown> };
    return {
      id: `n-${n}`, cluster_id: "c-1", hostname: `node${n}`, connection: "fresh", revoked: false, last_seen: ago(0),
      capabilities: ["vm-power-v1", "console-v1", "host-console-v1", "host-terminal-v1", "managed-vm-v1"],
      inventory: {
        observed_at: ago(0), uptime_seconds: 86400 * n, cpu_count: n === 1 ? 32 : 16, memory_bytes: (n === 1 ? 250 : 64) * GiB,
        os_version: `Nex Core ${(image.booted as { label: string } | undefined)?.label ?? "1.4.0"}`, agent_version: "1.4.0", virtualization: ["kvm"],
        nics: [{ name: "br0", kind: "bridge", addresses: [`192.0.2.${10 + n}/24`] }], disks: [],
        checks: [{ name: "libvirt", status: "healthy", freshness: "fresh" }],
        current_usage: { cpu_percent: cpu, memory_used_bytes: (memory / 100) * (n === 1 ? 250 : 64) * GiB, observed_at: ago(0), valid_until: ago(-60) },
        image: { controller: { status: "up_to_date", checked_at: ago(1) }, booted: { ...release(4), slot: "a" }, previous: release(3), channel: "stable", phase: "committed", rollback_floor: 1, state_format: 1, ...image },
        ...inventory,
      },
      ...rest,
    };
  };
  const one = kind === "one" || kind === "stale-apps";
  const silentMaster = kind === "silent-master";
  const silent = { connection: "stale", last_seen: ago(14) };
  const hosts = [
    host(1, 3, 4, one ? {} : { channel: "lab", base_url: "https://updates.example.com" }, silentMaster ? silent : {}),
    ...(one ? [] : [
      host(2, 61, kind === "unread" ? 96 : 86, { available: release(5) }),
      host(3, 23, 45, { phase: "staged", staged: release(5) }),
      host(4, 0, 0, {}, silentMaster ? {} : kind === "unread" ? { ...silent, revoked: true } : silent),
    ]),
    ...(kind === "all" ? [{ ...host(5, 12, 30), cluster_id: "c-2" }] : []),
  ];

  const vm = (name: string, n: number, os: string, state = "running") => ({
    id: `vm-${name}`, name, host_id: `n-${n}`, cluster_id: n === 5 ? "c-2" : "c-1", state,
    freshness: hosts.find(h => h.id === `n-${n}`)?.connection, role: "guest", detected_os: { os, os_id: os, observed_at: ago(5) },
  });
  const app = (name: keyof typeof LOGOS, n: number, state = "running") => ({
    application: {
      id: `app-${name}`, source: { kind: "custom" }, compose: "", logo: LOGOS[name], logo_type: "image/svg+xml",
      settings: { name, copies: 1 }, desired: state, revision: 1, created_at: ago(900), updated_at: ago(90), last_host_ids: [`n-${n}`],
    },
    state, running: state === "running" ? 1 : 0, wanted: 1, hosts: state === "running" ? [`n-${n}`] : [], copies: [],
  });
  const storage = (id: string, n: number, freeTiB: number, totalTiB: number, extra: Record<string, unknown> = {}) => ({
    id, name: id, cluster_id: n === 5 ? "c-2" : "c-1", host_id: `n-${n}`, kind: "local", status: "succeeded", generation: 1,
    access: { status: "healthy", observed_at: ago(0), readable: true, writable: true, available_bytes: freeTiB * 1024 * GiB, total_bytes: totalTiB * 1024 * GiB }, ...extra,
  });
  const sameDisk = { identity: { local: { filesystem_id: "fs-1" } } };

  const data = {
    sites: [{ id: "site-1", name: "Example site" }],
    clusters: [
      { id: "c-1", site_id: "site-1", name: "Example cluster", master_host_id: "n-1" },
      ...(kind === "all" ? [{ id: "c-2", site_id: "site-1", name: "Second cluster", master_host_id: "n-5" }] : []),
    ],
    hosts,
    vms: [
      vm("desktop", 1, "mswindows", "shut off"),
      ...(one ? [] : [
        vm("web", 2, "debian"), vm("build", 2, "rocky"), vm("test", 2, "ubuntu"), vm("cache", 2, "nixos"), vm("mail", 2, "alpine"),
        vm("queue", 2, "debian"), vm("old", 2, "ubuntu", "shut off"),
        vm("office", 3, "mswindows"), vm("proxy", 3, "debian"), vm("spare", 3, "ubuntu", "shut off"),
        vm("backup", 4, "ubuntu"),
      ]),
      ...(kind === "all" ? [vm("edge", 5, "debian")] : []),
    ],
    storage: [
      storage("local-1", 1, 7, 7.3, sameDisk), storage("media-1", 1, 7, 7.3, sameDisk),
      storage("share", 1, 40, 60, { kind: "nfs" }),
      ...(one ? [] : [storage("local-2", 2, 0.4, 1.8), storage("local-3", 3, 1.55, 1.8), storage("local-4", 4, 1, 1.8)]),
    ],
    networks: [], media: [], audit: [], operations: [],
  } as unknown as Data;

  const member = (h: { id: string; hostname: string; connection: string }, extra: Partial<Member> = {}) => ({
    host_id: h.id, name: h.hostname, role: h.id === "n-1" || h.id === "n-5" ? "master" : "member", status: "ready",
    connection: h.connection, maintenance: false, guests: { known: true, total: 0, running: 0 }, replica: h.id === "n-1" ? null : { state: "current" }, ...extra,
  });
  const members = (clusterID: string) => ({
    cluster_id: clusterID, cluster_name: "", master_host_id: clusterID === "c-1" ? "n-1" : "n-5",
    master_connection: silentMaster ? "stale" : "fresh", generation: 7, authoritative: !silentMaster,
    members: hosts.filter(h => h.cluster_id === clusterID).map(h => member(h, h.id === "n-3" ? { maintenance: true } : {})),
  }) as unknown as MembersReport;

  const paused = kind === "paused";
  const updates: RolloutView = {
    cluster_id: "c-1", connection: silentMaster ? "stale" : "fresh", supported: true,
    ...(kind === "rollout" || paused ? { rollout: {
      id: "r-1", cluster_id: "c-1", sequence: 105, running_vms: "evacuate", state: paused ? "paused" : "running", phase: "hosts",
      ...(paused ? { pause: { code: "health_failed", message: "node3 did not pass its health check on 1.5.0." } } : {}),
      hosts: [{ host_id: "n-2", stage: "done" }, { host_id: "n-3", stage: paused ? "confirm" : "drain" }, { host_id: "n-4", stage: "pending" }, { host_id: "n-1", stage: "pending" }],
      created_at: ago(20), updated_at: ago(1),
    } } : {}),
  };
  const ha = {
    cluster_id: "c-1", authoritative: true, connection: "fresh", ha: { enabled: true, policies: [] },
    approvals: one ? [] : [{ id: "a-1", vm_id: "vm-backup", action: "restart-elsewhere", reason: "node4 is not reporting.", created_at: ago(10) }],
  } as unknown as HAReport;

  const report = (clusterID: string, applications: unknown[]) => ({
    cluster_id: clusterID, connection: "fresh", supported: true, stale: silentMaster, generation: 1, managers: 1, orchestration: true,
    hosts: hosts.filter(h => h.cluster_id === clusterID).map(h => ({ host_id: h.id, enabled: true, node: "ready" })), applications,
  });
  const reports = {
    "c-1": report("c-1", [app("wiki", 1), app("photos", 1), app("chat", 1), app("notes", 1), ...(one ? [] : [app("wiki", 3, "stopped")].map(a => ({ ...a, application: { ...a.application, id: "app-old-wiki" } })))]),
    ...(kind === "all" ? { "c-2": report("c-2", []) } : {}),
  };

  if (kind === "stale-apps") {
    data.vms = [];
    reports["c-1"] = { ...report("c-1", []), stale: true };
  }

  return { data, reports, answer(path: string): unknown {
    const [, clusterID, endpoint] = /^clusters\/([^/]+)\/(members|updates|ha)$/.exec(path) ?? [];
    if (endpoint === "members" && kind === "unread") throw new Error("The cluster master did not answer.");
    return endpoint === "members" ? members(clusterID) : endpoint === "updates" ? (clusterID === "c-1" ? updates : { cluster_id: clusterID, connection: "fresh", supported: true }) : endpoint === "ha" ? ha : undefined;
  } };
}
