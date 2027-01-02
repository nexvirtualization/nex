// SPDX-License-Identifier: AGPL-3.0-only
// Headless Chromium checks both themes on desktop and mobile.
// Chromium comes from CHROME_BIN, the user's Playwright cache or PATH.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, "..");
const cacheDir = path.join(webDir, "node_modules", ".cache", "nex", "controller-browser-qa");
const writeScreenshots = process.argv.includes("--screenshots");
const screenshotDir = "/tmp/nex-controller-qa";
const composeFixtures = Object.fromEntries(["jellyfin", "miniflux"].map((name) => [
  name, readFileSync(path.join(__dirname, `fixtures/compose-preview-${name}.yaml`), "utf8"),
]));
const invalidCompose = "services: [unfinished";

const D3_NAV_ITEMS = [
  "Cluster overview",
  "Workloads",
  "Hosts & cluster",
  "Storage",
  "Networks",
  "Backups",
  "Activity & settings",
];

function discoverChromium() {
  const candidates = [];
  if (process.env.CHROME_BIN) candidates.push(process.env.CHROME_BIN);

  const pwDir = path.join(os.homedir(), ".cache", "ms-playwright");
  candidates.push(
    path.join(pwDir, "chromium-1234", "chrome-linux64", "chrome"),
    path.join(pwDir, "chromium-1200", "chrome-linux64", "chrome"),
  );
  if (existsSync(pwDir)) {
    const extra = readdirSync(pwDir)
      .filter(name => name.startsWith("chromium-"))
      .sort()
      .reverse()
      .map(name => path.join(pwDir, name, "chrome-linux64", "chrome"));
    candidates.push(...extra);
  }

  for (const candidate of candidates) {
    if (candidate && existsSync(candidate)) return candidate;
  }

  for (const bin of ["chromium", "google-chrome"]) {
    try {
      const resolved = execFileSync("which", [bin], { encoding: "utf8" }).trim();
      if (resolved && existsSync(resolved)) return resolved;
    } catch {
      // keep searching
    }
  }
  throw new Error(
    "No Chromium binary found. Set CHROME_BIN or install Playwright Chromium / chromium / google-chrome.",
  );
}

async function buildHarnessBundle() {
  mkdirSync(cacheDir, { recursive: true });
  const entryPath = path.join(cacheDir, "harness.tsx");
  const srcDir = path.join(webDir, "src");

  const rel = p => JSON.stringify(path.join(srcDir, p));
  const harnessSource = `// SPDX-License-Identifier: AGPL-3.0-only
import "@mantine/core/styles.css";
import "@mantine/charts/styles.css";
import ${rel("controller-ui/shell.css")};

import { useCallback, useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import { MantineProvider } from "@mantine/core";
import { createAgent } from "@ui-sdk/react/agent";
const overviewAgent = createAgent();
import { nexCssVariablesResolver, nexTheme } from ${rel("controller-ui/theme.ts")};
import { AppShellLayout } from ${rel("controller-ui/AppShellLayout.tsx")};
import { ControllerConsole } from ${rel("controller-ui/ControllerConsole.tsx")};
import { AppFilesPanel } from ${rel("controller-ui/pages/apps/AppInspectorDrawer.tsx")};
import { AppInstallModal } from ${rel("controller-ui/pages/apps/AppInstallModal.tsx")};
import { BackupPolicyModal } from ${rel("controller-ui/pages/backups/PolicyModal.tsx")};
import { CloneSnapshotModal, CreateVMModal } from ${rel("controller-ui/pages/vms/VMModals.tsx")};
import { watchHashRoute } from ${rel("app-files-model.ts")};
import { canonicalControllerPath } from ${rel("controller-ui/routes.ts")};
import { OverviewPage } from ${rel("controller-ui/pages/OverviewPage.tsx")};
import { ConfirmModal } from ${rel("controller-ui/ConfirmModal.tsx")};
import { EmptyOrStaleState } from ${rel("controller-ui/EmptyOrStaleState.tsx")};
import { LoginView } from ${rel("controller-ui/pages/AuthViews.tsx")};
import { buildScaleFixture } from ${rel("controller-ui/pages/workloads/scale-fixture.ts")};
import { appStack } from ${rel("apps-model.ts")};
import { buildHostsFixture, type HostsCase } from ${JSON.stringify(path.join(__dirname, "fixtures/hosts-page.ts"))};
import type { ShellContext } from ${rel("shell-types.ts")};
import type { Data, Session } from ${rel("types.ts")};

type Scenario = "overview" | "scoped" | "loading" | "empty" | "expired" | "stale" | "confirm" | "login" | "routing" | "move-recovery" | "move-preview" | "app-files" | "workloads" | "workloads-scoped" | "workloads-3host" | "workloads-scale" | "vm-disks" | "compose-preview" | "policy-editor" | "hosts" | "shared-network";

const nowIso = (minsAgo: number) => new Date(Date.now() - minsAgo * 60_000).toISOString();

const fullSession: Session = {
  username: "operator",
  csrf_token: "qa-csrf",
  credential: "session",
  full_access: true,
  access: [],
};

const scopedSession: Session = {
  username: "viewer",
  csrf_token: "qa-csrf",
  credential: "session",
  full_access: false,
  access: [{ scope: { global: true }, permissions: ["inventory.read", "config.read"] }],
};

function makeData(mode: Scenario, diskRevision = 0): Data {
  if (mode === "loading" || mode === "empty") {
    return {
      sites: [{ id: "site-1", name: "Primary Site" }],
      clusters: [],
      hosts: [],
      operations: [],
      audit: [],
      storage: [],
      networks: [],
      media: [],
      vms: [],
    };
  }

  if (mode === "workloads-scale") {
    const fx = buildScaleFixture();
    return {
      sites: [{ id: "scale-site-1", name: "Scale Lab" }],
      clusters: [fx.cluster],
      hosts: fx.hosts,
      operations: fx.operations,
      audit: [],
      storage: [],
      networks: [],
      media: [],
      vms: fx.vms,
    } as unknown as Data;
  }

  if (mode === "shared-network") {
    const params = new URLSearchParams(location.search);
    if (params.has("clone") || params.has("expires")) {
      const data = makeData("vm-disks", 2);
      const host_id = params.has("clone") ? "h-1" : "h-2";
      const observed_at = new Date(Date.now() - 57_000).toISOString();
      data.networks.unshift({
        id: "lan", name: "LAN", cluster_id: "c-1", host_id: "h-1", kind: "shared", status: "succeeded", generation: 1,
        bridges: [{ host_id, bridge: "br0" }],
        member_access: [{ network_id: "lan", host_id, generation: 1, bridge: "br0", observed_at,
          uplink_present: true, error: params.has("clone") ? "No link" : "" }],
      });
      data.vms[1].spec.nics = [{ network_id: "lan" }, { network_id: "net-1" }];
      return data;
    }
    const base = makeData("workloads");
    const nic = (name: string, kind: string, extra = {}) => ({ name, kind, mac: "", addresses: [], state: "up", ...extra });
    const hosts = Array.from({ length: 24 }, (_, i) => ({
      ...base.hosts[0], id: "h-" + (i + 1), hostname: "node" + (i + 1), connection: i === 3 ? "stale" : "fresh",
      inventory: { ...base.hosts[0].inventory, nics: [
        nic("eno1", "physical", { master: "br0" }), nic("br0", "bridge", { addresses: ["192.0.2." + (i + 10) + "/24"] }),
        ...(i === 1 ? [nic("eno2", "physical", { master: "br1" }), nic("br1", "bridge")] : []),
      ] },
    }));
    if (params.has("inventoryOnly")) {
      return { ...base, hosts, networks: [{ id: "net-lan", name: "LAN", cluster_id: "c-1", host_id: "h-1", kind: "shared", status: "succeeded" }] } as Data;
    }
    return { ...base, hosts, networks: [{
      id: "net-lan", name: "LAN", cluster_id: "c-1", host_id: "h-1", kind: "shared", status: "succeeded", source: "br1", generation: 4,
      bridges: [{ host_id: "h-2", bridge: "br1" }, { host_id: "h-4", bridge: "br0" }], member_access: [],
    }] } as unknown as Data;
  }

  if (mode === "workloads-3host") {
    const GiB = 1024 ** 3;
    const caps = ["vm-power-v1", "console-v1", "managed-vm-v1", "vm-update-v1", "vm-tags-v1", "app-usage-v1", "app-console-v1"];
    return {
      sites: [{ id: "site-1", name: "Lab Site" }],
      clusters: [{ id: "c-3", site_id: "site-1", name: "home-cluster", master_host_id: "n-1" }],
      hosts: [
        {
          id: "n-1", cluster_id: "c-3", hostname: "node1", connection: "fresh", revoked: false, capabilities: caps,
          inventory: { observed_at: nowIso(0), hostname: "node1", cpu_model: "EPYC", cpu_count: 32, memory_bytes: 250.3 * GiB, virtualization: ["kvm"], os_version: "Nex", agent_version: "0.9", nics: [], disks: [], checks: [], current_usage: { cpu_percent: 2.4, memory_used_bytes: 4.6 * GiB, observed_at: nowIso(0), valid_until: nowIso(-2) } },
        },
        {
          id: "n-2", cluster_id: "c-3", hostname: "node2", connection: "fresh", revoked: false, capabilities: caps,
          inventory: { observed_at: nowIso(0), hostname: "node2", cpu_model: "EPYC", cpu_count: 16, memory_bytes: 64 * GiB, virtualization: ["kvm"], os_version: "Nex", agent_version: "0.9", nics: [], disks: [], checks: [], current_usage: { cpu_percent: 18.2, memory_used_bytes: 57.2 * GiB, observed_at: nowIso(0), valid_until: nowIso(-2) } },
        },
        {
          id: "n-3", cluster_id: "c-3", hostname: "node3", connection: "fresh", revoked: false, capabilities: caps,
          inventory: { observed_at: nowIso(0), hostname: "node3", cpu_model: "EPYC", cpu_count: 16, memory_bytes: 64 * GiB, virtualization: ["kvm"], os_version: "Nex", agent_version: "0.9", nics: [], disks: [], checks: [], current_usage: { cpu_percent: 1.1, memory_used_bytes: 3.2 * GiB, observed_at: nowIso(0), valid_until: nowIso(-2) } },
        },
      ],
      vms: [
        {
          id: "vm-3-1", name: "router-vm", host_id: "n-1", cluster_id: "c-3", state: "running", freshness: "fresh", status: "succeeded", role: "guest", protected: false,
          spec: { revision: 1, description: "", guest_os: "debian", cpu: { count: 4, sockets: 1, cores: 4, threads: 1, model: "host" }, memory: { mode: "dedicated", size_mib: 8192 }, disks: [], nics: [], boot: { firmware: "uefi", machine: "q35", media_boot_order: 0 }, media_id: "", start_after_create: true, autostart: true, tags: ["infra", "prod"] },
          guest: { agent: "ready", clipboard: "none", resize: false, addresses: [{ interface: "eth0", address: "198.51.100.10" }] },
          usage: { cpu_percent: 49, memory_assigned_bytes: 6.1 * GiB, memory_maximum_bytes: 8 * GiB },
        },
        {
          id: "vm-3-2", name: "build-box", host_id: "n-1", cluster_id: "c-3", state: "shut off", freshness: "fresh", status: "succeeded", role: "guest", protected: false,
          spec: { revision: 1, description: "", guest_os: "debian", cpu: { count: 2, sockets: 1, cores: 2, threads: 1, model: "host" }, memory: { mode: "dedicated", size_mib: 4096 }, disks: [], nics: [], boot: { firmware: "uefi", machine: "q35", media_boot_order: 0 }, media_id: "", start_after_create: false, autostart: false, tags: [] },
        },
      ],
      storage: [], networks: [], media: [], audit: [], operations: [],
    } as unknown as Data;
  }

  const recovering = mode === "move-recovery" || mode === "move-preview";
  const host1 = {
    id: "h-1",
    cluster_id: "c-1",
    hostname: "nex-node-01",
    connection: "fresh" as const,
    revoked: false,
    capabilities: ["vm-power-v1", "console-v1", "host-console-v1", "host-terminal-v1", "managed-vm-v1", "cluster-vm-migrate-v1", "cluster-vm-migrate-attest-v1", ...(recovering ? ["cluster-vm-migrate-disks-v1", "cluster-vm-move-preflight-v1"] : []),
      ...(mode === "vm-disks" ? ["vm-update-v1", "vm-disk-attach-v1", "vm-zero-disk-v1"] : [])],
    inventory: {
      agent_version: "0.9.0",
      cpu_count: 16,
      memory_bytes: 64 * 1024 ** 3,
      current_usage: { cpu_percent: 32, memory_used_bytes: 28 * 1024 ** 3, observed_at: nowIso(0), valid_until: nowIso(mode === "expired" ? 1 : -2) },
      checks: [{ name: "libvirt", status: "healthy", freshness: "fresh" }],
      observed_at: nowIso(0),
    },
  };
  const host2 = {
    id: "h-2",
    cluster_id: "c-1",
    hostname: "nex-node-02",
    connection: mode === "stale" || mode === "routing" || mode === "move-recovery" ? ("stale" as const) : ("fresh" as const),
    revoked: false,
    capabilities: ["vm-power-v1", "console-v1", "managed-vm-v1"],
    inventory: {
      agent_version: "0.9.0",
      cpu_count: 16,
      memory_bytes: 64 * 1024 ** 3,
      current_usage: { cpu_percent: 48, memory_used_bytes: 34 * 1024 ** 3, observed_at: nowIso(0), valid_until: nowIso(mode === "expired" ? 1 : -2) },
      checks: [{ name: "libvirt", status: "healthy", freshness: mode === "stale" ? "stale" : "fresh" }],
      observed_at: nowIso(mode === "stale" ? 12 : 0),
    },
  };

  return {
    sites: [{ id: "site-1", name: "Primary Site" }],
    clusters: [
      { id: "c-1", site_id: "site-1", name: "prod-cluster", master_host_id: "h-1" },
      ...(mode === "routing" ? [{ id: "c-2", site_id: "site-1", name: "other-cluster", master_host_id: "h-3" }] : []),
    ],
    hosts: [host1, host2, ...(recovering ? [{ ...host2, id: "h-3", hostname: "nex-node-03" }] : [])],
    vms: [
      {
        id: "vm-1", name: "web-prod-01", host_id: recovering ? "h-2" : "h-1", cluster_id: "c-1", state: "running", freshness: "fresh",
        detected_os: { os: "Microsoft Windows 11 Pro", os_id: "mswindows", observed_at: "2026-12-01T00:00:00Z" },
        pending_migration: mode === "routing"
          ? { operation_id: "move-1", source_host_id: "h-1", target_host_id: "h-2", live: true, stage: "migrating" }
          : recovering ? { operation_id: "move-2", source_host_id: "h-2", target_host_id: "h-3", live: true, stage: "migrating" } : undefined,
      },
      { id: "vm-2", name: "api-prod-02", host_id: recovering ? "h-2" : "h-1", cluster_id: "c-1", state: "shut off", freshness: "fresh",
        ...(mode === "vm-disks" ? { spec: {
          name: "api-prod-02", revision: diskRevision, guest_os: "linux",
          cpu: { count: 2, model: "host-model" }, memory: { size_mib: 2048, mode: "maximum" },
          boot: { firmware: "bios", machine: "q35", media_boot_order: diskRevision === 0 ? 0 : 1 },
          nics: [], disks: diskRevision === 1 ? [] : [
            { storage_id: "st-1", name: diskRevision === 0 ? "system" : "api-prod-02-disk1", size_gib: 8, bus: "virtio", thin: true, boot_order: diskRevision === 0 ? 1 : 0 },
          ],
        } } : {}),
      },
      {
        id: "vm-3",
        name: "db-prod-01",
        host_id: "h-2",
        cluster_id: "c-1",
        state: "running",
        freshness: mode === "stale" ? "stale" : "fresh",
      },
      {
        id: "vm-4",
        name: "worker-prod-01",
        host_id: "h-2",
        cluster_id: "c-1",
        state: "running",
        freshness: mode === "stale" ? "stale" : "fresh",
      },
    ],
    storage: [
      {
        id: "st-1",
        name: "nvme-pool",
        cluster_id: "c-1",
        host_id: mode === "stale" ? "h-2" : "h-1",
        kind: "zfs",
        status: "succeeded",
        generation: 1,
        ...(mode === "vm-disks" ? { capabilities: { vm_disk: true, thin: true } } : {}),
        access: { status: "healthy", readable: true, writable: true, total_bytes: 4 * 1024 ** 4, available_bytes: 2 * 1024 ** 4 },
      },
    ],
    networks: [
      { id: "net-1", name: "prod-vlan10", cluster_id: "c-1", host_id: "h-1", kind: "vlan", status: "succeeded" },
    ],
    media: [],
    audit: [],
    operations: [
      {
        id: "op-1",
        kind: "backup-run",
        host_id: "h-1",
        vm_id: "vm-1",
        status: "succeeded",
        actor: "alpha-backup",
        created_at: nowIso(10),
        updated_at: nowIso(8),
      },
      {
        id: "op-2",
        kind: "vm-migrate",
        host_id: "h-2",
        vm_id: "vm-3",
        status: "running",
        actor: "operator",
        created_at: nowIso(5),
        updated_at: nowIso(1),
      },
      {
        id: "op-3",
        kind: "vm-snapshot",
        host_id: "h-1",
        vm_id: "vm-2",
        status: "succeeded",
        actor: "scheduler",
        created_at: nowIso(25),
        updated_at: nowIso(20),
      },
    ],
  } as unknown as Data;
}

function makeStatsResponse(hostID: string) {
  const base = hostID === "h-1" ? 30 : 45;
  const start = new Date(Date.now() - 10 * 60_000).toISOString();
  return {
    object: "host",
    id: hostID,
    host_id: hostID,
    range: "10m",
    step_seconds: 60,
    start,
    series: [
      { key: "cpu.total", group: "cpu", label: "CPU", unit: "%", values: [base - 8, base - 5, base - 3, base - 4, base, base + 2, base + 5, base + 3, base + 6, base + 4] },
      { key: "memory.used", group: "memory", label: "Memory used", unit: "B", values: [24, 25, 26, 26, 27, 28, 29, 28, 30, 29].map(g => g * 1024 ** 3) },
      { key: "memory.total", group: "memory", label: "Memory total", unit: "B", values: Array(10).fill(64 * 1024 ** 3) },
    ],
  };
}

// The policy editor over simulated workloads: ?hosts=1 is one small host, otherwise 120 hosts and over 500 workloads.
function PolicyEditor({ small, edit }: { small: boolean; edit: boolean }) {
  const fixture = useMemo(() => {
    const fx = buildScaleFixture();
    const count = small ? 1 : 120;
    const GiB = 1024 ** 3;
    const vms = Array.from({ length: small ? 4 : 480 }, (_, i) => ({
      ...fx.vms[i % fx.vms.length], id: "vm-" + i, name: "guest-" + i, host_id: "scale-host-" + (i % count + 1), freshness: "fresh",
      usage: { disk_used_bytes: (i % 9 + 1) * GiB }, pending_migration: null,
    }));
    const applications = Array.from({ length: small ? 2 : 60 }, (_, i) => {
      const from = fx.appsReport.applications[i % fx.appsReport.applications.length];
      const host = "scale-host-" + (i % count + 1);
      return { ...from, state: "running", running: 1, hosts: [host], copies: [], events: [],
        application: { ...from.application, id: "app-" + i, settings: { ...from.application.settings, name: "service-" + i } } };
    });
    const policy = {
      id: "nightly", schedule_id: "sched", cluster_id: fx.cluster.id, name: "Nightly", enabled: true, paused: false, repository_id: "vault", capture_mode: "auto",
      time_zone: "Australia/Sydney", rule: { frequency: "daily", hour: 2, minute: 0 }, vm_ids: ["vm-1", "vm-2", "vm-gone"], retention: { keep_latest: 7 },
      limits: { max_concurrent: 8 }, revision: 4,
      apps: [{ app_id: "app-0", folders: { config: true, media: false }, capture_mode: "crash" }, { app_id: "app-1", folders: { config: false }, capture_mode: "stopped" }],
    };
    return {
      data: { sites: [], clusters: [fx.cluster], hosts: fx.hosts.slice(0, count).map(h => ({ ...h, connection: "fresh" })), vms, operations: [], audit: [], storage: [], networks: [], media: [] } as unknown as Data,
      cluster: fx.cluster, report: { ...fx.appsReport, applications } as never, policy: policy as never,
      policies: [policy, { ...policy, id: "weekly", name: "Weekly archive", vm_ids: ["vm-3"], apps: [] }] as never,
    };
  }, [small]);
  const [moved, setMoved] = useState(false);
  const data = useMemo(() => !moved ? fixture.data
    : { ...fixture.data, vms: fixture.data.vms.map(v => v.id === "vm-0" ? { ...v, host_id: "scale-host-2" } : v) }, [fixture, moved]);
  useEffect(() => { Object.assign(window, { movePolicyVM: () => setMoved(true) }); }, []);
  const api = useCallback(async (path: string, method?: string, body?: unknown) => {
    if (path.includes("/app-2/") && (window as { failFolders?: boolean }).failFolders) throw new Error("Core unreachable");
    if (path.endsWith("/backup-folders")) return [
      { variable: "config", label: "Configuration", storage: "host", host_id: "scale-host-1", size: 2 * 1024 ** 3 },
      { variable: "media", label: "Media", storage: "share", storage_name: "media-share", path: "films", size: 0, size_unknown: true },
    ];
    Object.assign(window, { lastPolicySave: { path, method, body } });
    return { operation: { id: "op" } };
  }, []);
  return <BackupPolicyModal opened onClose={() => {}} api={api as never} cluster={fixture.cluster} data={data}
    repos={[{ id: "vault", cluster_id: fixture.cluster.id, name: "Demo vault", kind: "nfs", source: { server: "backup.example.test", export: "/vault" }, health: { status: "online" } }]}
    policies={fixture.policies} editing={edit ? fixture.policy : null} appReport={fixture.report} busy={false} unavailable={false} onNotify={() => {}} onSaved={async () => {}} />;
}

function Harness() {
  const params = new URLSearchParams(window.location.search);
  const initialScheme = params.get("scheme") === "dark" ? "dark" : "light";
  const initialScenario = (params.get("scenario") as Scenario) || "overview";
  const composeApp = params.get("app") === "miniflux" ? "miniflux" : "jellyfin";
  const [composeOpen, setComposeOpen] = useState(false);

  const [scheme, setScheme] = useState<"light" | "dark">(initialScheme);
  const [scenario, setScenario] = useState<Scenario>(initialScenario);
  const [searchQuery, setSearchQuery] = useState("");
  const [confirmedCount, setConfirmedCount] = useState(0);
  const [diskRevision, setDiskRevision] = useState(0);
  const [createOpen, setCreateOpen] = useState(params.get("create") === "1");
  const [hash, setHash] = useState(location.hash);
  useEffect(() => watchHashRoute(setHash, canonicalControllerPath), []);

  useEffect(() => {
    (window as unknown as Record<string, unknown>).__NEX_QA__ = {
      setScenario: (next: Scenario) => setScenario(next),
      setScheme: (next: "light" | "dark") => setScheme(next),
      getConfirmedCount: () => confirmedCount,
      overviewSnapshot: () => overviewAgent.snapshot(),
      actOnOverview: (ref: string, action: string, args?: unknown[]) => overviewAgent.act({ steps: [{ ref, action, args }] }),
    };
  }, [confirmedCount]);

  const scaleFixture = useMemo(
    () => (scenario === "workloads-scale" ? buildScaleFixture() : null),
    [scenario],
  );
  const hostsFixture = useMemo(
    () => (scenario === "hosts" ? buildHostsFixture((params.get("case") as HostsCase) || "many") : null),
    [scenario],
  );
  const [imageChange, setImageChange] = useState<"lost" | "changed">();
  useEffect(() => {
    if (hostsFixture) Object.assign(window, { changeImageReport: setImageChange });
  }, [hostsFixture]);
  const data = useMemo(() => {
    if (hostsFixture && imageChange) {
      const hosts = hostsFixture.data.hosts.map(h => h.id === "n-1"
        ? { ...h, inventory: { ...h.inventory, image: imageChange === "lost" ? undefined : { ...h.inventory.image, base_url: "https://other.example.com" } } }
        : h);
      return { ...hostsFixture.data, hosts };
    }
    if (hostsFixture) return hostsFixture.data;
    if (scaleFixture) {
      return {
        sites: [{ id: "scale-site-1", name: "Scale Lab" }],
        clusters: [scaleFixture.cluster],
        hosts: scaleFixture.hosts,
        operations: scaleFixture.operations,
        audit: [],
        storage: [],
        networks: [],
        media: [],
        vms: scaleFixture.vms,
      } as unknown as Data;
    }
    return makeData(scenario, diskRevision);
  }, [scenario, diskRevision, scaleFixture, hostsFixture, imageChange]);
  const session = params.has("inventoryOnly")
    ? { ...scopedSession, access: [{ scope: { global: true }, permissions: ["inventory.read"] }] }
    : scenario === "scoped" || scenario === "workloads-scoped" || params.get("case") === "denied" ? scopedSession : fullSession;

  const mockApi = useCallback(async <T,>(path: string, method?: string, body?: unknown): Promise<T> => {
    const log = window as Window & { qaRequests?: string[] };
    (log.qaRequests ??= []).push((method || "GET") + " " + path);
    if (hostsFixture) {
      if (method === "POST") {
        const qa = window as Window & { lastHostsRequest?: unknown; failHostsRequest?: string; heldHostsAnswer?: Promise<void> };
        qa.lastHostsRequest = { path, body };
        const failure = qa.failHostsRequest;
        qa.failHostsRequest = undefined;
        await qa.heldHostsAnswer;
        if (failure) throw new Error(failure);
        return { operation: { id: "op-1", status: "queued" } } as T;
      }
      const answer = hostsFixture.answer(path);
      if (answer) return answer as T;
    }
    if (initialScenario === "compose-preview" && path === "clusters/c-1/apps/describe") {
      return {
        name: composeApp === "jellyfin" ? "Jellyfin" : "Miniflux",
        services: [composeApp], fields: [], storage_targets: [], hosts: [
          { id: "22222222-2222-4222-8222-222222222222", name: "node1", enabled: true },
        ],
        rendered: params.get("invalid") === "1" ? ${JSON.stringify(invalidCompose)} : ${JSON.stringify(composeFixtures)}[composeApp],
      } as T;
    }
    if (initialScenario === "shared-network" && (path.startsWith("networks") || path.endsWith("/clone")) && method) {
      const qa = window as Window & { networkRequests?: unknown[] };
      (qa.networkRequests ??= []).push({ path, method, body });
      if (method === "PATCH" && qa.networkRequests.length === 1) throw new Error("Nex Core did not answer.");
      return { id: "net-op", status: "queued" } as T;
    }
    if (initialScenario === "vm-disks" && path === "hosts?id=h-1&include=inventory") {
      return makeData("vm-disks").hosts as T;
    }
    if (initialScenario === "vm-disks" && path === "clusters/c-1/members") {
      return { authoritative: true, members: [{ host_id: "h-1", maintenance: false }] } as T;
    }
    if (initialScenario === "vm-disks" && method === "POST") {
      if (path === "vms") {
        Object.assign(window, { createRequest: body });
        return { vm_id: "vm-new", operation: { id: "create-task" } } as T;
      }
      if (path === "vms/vm-2/disks/detach") {
        Object.assign(window, { detachRequest: body, reportDetached: () => setDiskRevision(1) });
        return { detached_id: "0123456789abcdef", operation: { id: "detach-task", status: "queued" } } as T;
      }
      if (path === "storage/st-1/files") {
        return { detached_disks: [
          { id: "0123456789abcdef", size_gib: 8, identity: "detached-version", attachable: true },
          { id: "1234567890abc123", size_gib: 8, identity: "second-disk", attachable: true },
          { id: "2345678901abcdef", size_gib: 50, identity: "larger-disk", attachable: true },
        ] } as T;
      }
      if (path === "vms/vm-2/disks/attach") {
        Object.assign(window, { attachRequest: body });
        setDiskRevision(2);
        return {} as T;
      }
    }
    if (path === "clusters/c-1/apps/app-1/files") {
      const request = body as { operation: string; path?: string };
      if (request.operation === "volumes") return { volumes: ["settings"] } as T;
      if (request.operation === "list") return { entries: request.path === "destination"
        ? [{ name: "config.txt", type: "file", identity: "destination-version" }]
        : [{ name: "config.txt", type: "file", identity: "source-version" },
           { name: "destination", type: "directory", identity: "dir-version" }],
      } as T;
      Object.assign(window, { lastFileRequest: body });
      return {} as T;
    }
    if ((path === "vms/vm-1/migrate" || path === "vms/vm-2/migrate") && method === "POST") {
      Object.assign(window, { lastMigrateRequest: body });
      return { operation: { id: "confirmation-1" } } as T;
    }
    if (path === "vms/vm-2/migrate-preflight") {
      return { vm_id: "vm-2", targets: [{
        vm_id: "vm-2", target_host_id: "h-1", live: false,
        ...(initialScenario === "move-recovery" ? { unchecked: true, blocker: "Source did not answer" } : {}),
      }] } as T;
    }
    if (path === "vms/vm-2/migrate-preview") {
      const windowState = window as Window & { holdPreview?: boolean };
      if (windowState.holdPreview) await new Promise(resolve => Object.assign(window, { releasePreview: resolve }));
      throw new Error("Core preview did not complete");
    }
    if (/^vms\\/vm-1\\/stats/.test(path)) {
      // As when realtime has just been switched on: two minutes of samples, only the last few taken.
      const recent = (values: number[]) => [...Array(110).fill(null), ...values];
      const steady = (gib: number) => recent(Array(10).fill(gib * 1024 ** 3));
      return {
        object: "vm", id: "vm-1", range: "live", step_seconds: 1, start: new Date(Date.now() - 120_000).toISOString(),
        series: [
          { key: "cpu.total", group: "cpu", label: "CPU", unit: "percent", values: recent([28, 26, 16, 14, 26, 38, 30, 21, 19, 24]) },
          { key: "memory.assigned", group: "memory", label: "Assigned", unit: "bytes", values: steady(16) },
          { key: "memory.host", group: "memory", label: "Host resident", unit: "bytes", values: steady(16.3) },
          { key: "disk.read", group: "disk", label: "Read", unit: "bytes_per_second", values: recent(Array(10).fill(14 * 1024 ** 2)) },
          { key: "net.rx", group: "network", label: "Received", unit: "bytes_per_second", values: recent(Array(10).fill(60)) },
        ],
      } as unknown as T;
    }
    const match = path.match(/^hosts\\/([^/]+)\\/stats/);
    if (match) {
      const flags = window as Window & { nextOverviewHistory?: Promise<void>; nextLiveHistory?: Promise<void> };
      if (path.endsWith("?range=24h")) await flags.nextOverviewHistory;
      if (path.endsWith("?range=10m")) await flags.nextLiveHistory;
      const history = makeStatsResponse(decodeURIComponent(match[1]));
      if (initialScenario === "expired") history.start = nowIso(30);
      return history as unknown as T;
    }
    if (path.endsWith("/protection-summary")) {
      if (initialScenario === "workloads-scale" && scaleFixture) {
        return scaleFixture.protection as unknown as T;
      }
      if (initialScenario === "workloads-3host") {
        return {
          cluster_id: "c-3",
          vms: { "vm-3-1": { result: "succeeded" } },
          apps: { "11111111-2222-4333-8444-555555555555": { result: "succeeded" } },
        } as unknown as T;
      }
      return { cluster_id: "c-1", vms: { "vm-1": { result: "succeeded" }, "vm-2": { result: "failed" } }, apps: {} } as unknown as T;
    }
    if (path.match(/^hosts\\/([^/]+)\\/apps\\/usage$/)) {
      const hid = decodeURIComponent(path.split("/")[1]);
      if (initialScenario === "workloads-scale" && scaleFixture) {
        const u = scaleFixture.appsUsage[hid];
        return (u && "usage" in u ? u.usage : { host_id: hid, observed_at: nowIso(0), containers: [], volumes: [] }) as unknown as T;
      }
      if (initialScenario === "workloads-3host") {
        const GiB = 1024 ** 3;
        if (hid === "n-1") {
          return {
            host_id: "n-1",
            observed_at: nowIso(0),
            containers: [
              { stack: appStack("11111111-2222-4333-8444-555555555555"), service: "jellyfin", cpu_percent: 4.3, memory_used_bytes: 1.8 * GiB, net_rx_bytes_per_second: 1200, net_tx_bytes_per_second: 4500 },
              { stack: appStack("22222222-3333-4444-8555-666666666666"), service: "enshrouded", cpu_percent: 22.0, memory_used_bytes: 4.2 * GiB, net_rx_bytes_per_second: 800, net_tx_bytes_per_second: 900 },
            ],
            volumes: [],
          } as unknown as T;
        }
        return { host_id: hid, observed_at: nowIso(0), containers: [], volumes: [] } as unknown as T;
      }
    }
    if (path.endsWith("/members")) return { authoritative: false, members: [] } as unknown as T;
    if (/\\/backup-(catalog|runs)(\\?|$)/.test(path)) return { items: [], generation: "fixture", total: 0 } as unknown as T;
    if (path.includes("/backup-workloads?")) return { items: [], offset: 0, total: 0, counts: { all: 0, failed: 0, unprotected: 0, never_tested: 0, paused: 0 }, cluster: { workloads: 0, points: 0 }, observed_at: nowIso(0) } as unknown as T;
    if (path.includes("/backup-activity?")) return { from: nowIso(1440), to: nowIso(0), now: nowIso(0), workloads: 0, slots: [] } as unknown as T;
    if (path.endsWith("/backup-repositories")) {
      const cluster_id = path.split("/")[1];
      if (cluster_id === "c-2") await (window as Window & { nextRepositoryRead?: Promise<void> }).nextRepositoryRead;
      if (method === "POST") {
        Object.assign(window, { lastRepositoryRequest: body });
        return { operation: { id: (body as { request_id: string }).request_id } } as T;
      }
      return [
        { id: "shared-vault", cluster_id, name: "Demo vault", kind: "nfs", source: "backup.example.test:/vault" },
        ...(cluster_id === "c-1" ? [{ id: "drive", cluster_id, name: "Demo drive", kind: "gdrive",
          gdrive_source: { account_id: "1", account_email: "backups@example.com", folder_id: "f1", folder_name: "Nex Backups" },
          health: { status: "offline", code: "sign_in", error: "Google sign-in has ended. Sign in again." } }] : []),
      ] as unknown as T;
    }
    if (path.includes("/backup-sign-ins")) {
      const qa = window as Window & { signIns?: unknown[] };
      if (method === "POST") (qa.signIns ??= []).push({ path, body });
      const source = { account_id: "2", account_email: "sam@example.com", folder_id: "f2", folder_name: "Nex Backups" };
      return { request_id: "r", repository_id: "x", ...(path.endsWith("/complete")
        ? { status: "done", source, receipt: "made-up-receipt" }
        : { status: "pending", sign_in_url: "about:blank?state=state-1&client_id=123-a.apps.googleusercontent.com" }) } as unknown as T;
    }
    if (path === "bonds") return [] as T;
    if (path === "hosts/h-1/network") {
      if (method === "POST") {
        Object.assign(window, { lastNetworkStageRequest: body });
        return { operation: { id: "net-stage-1", status: "succeeded" } } as T;
      }
      return {
        host_id: "h-1",
        hostname: "nex-node-01",
        connection: "fresh",
        supported: true,
        state: "none",
        nics: [
          { name: "nex0", mac: "02:00:00:00:00:00", kind: "physical", state: "down" },
          { name: "nex1", mac: "02:00:00:00:00:01", kind: "physical", state: "up" },
          { name: "nex2", mac: "02:00:00:00:00:02", kind: "physical", state: "up", master: "br0" },
          { name: "br0", mac: "02:00:00:00:00:02", kind: "bridge", state: "up", addresses: ["192.0.2.165/24"] },
        ],
        management_network: {
          revision: 3,
          stage: "none",
          observed_gateway: "192.0.2.1",
          current: {
            interfaces: [
              { name: "nex0", mac: "02:00:00:00:00:00", mode: "disabled" },
              { name: "nex1", mac: "02:00:00:00:00:01", mode: "disabled" },
              { name: "nex2", mac: "02:00:00:00:00:02", mode: "dhcp", management: true },
            ],
            dns: ["192.0.2.53"],
          },
        },
      } as T;
    }
    if (/\\/(backup-policies|snapshot-policies)$/.test(path)) return [] as T;
    return {} as T;
  }, [initialScenario, hostsFixture]);

  const ctx: ShellContext = useMemo(
    () => ({
      data,
      api: mockApi,
      reload: async () => {},
      session,
      upload: null,
      startIsoUpload: async () => ({} as never),
      onCancelUpload: () => {},
      access: session,
      busy: false,
      unavailable: false,
      loading: scenario === "loading",
      onNotice: () => {},
      openHostConsole: async (id: string) => {
        const list = ((window as unknown as { qaHostConsoles?: { id: string }[] }).qaHostConsoles ??= []);
        list.push({ id });
        throw new Error("Simulated terminal unavailable");
      },
      apps: {
        reports: hostsFixture ? hostsFixture.reports : scenario === "routing" ? {} : scenario === "workloads-scale" && scaleFixture ? {
          [scaleFixture.cluster.id]: scaleFixture.appsReport,
        } : scenario === "workloads-3host" ? {
          "c-3": {
            cluster_id: "c-3",
            connection: "fresh",
            supported: true,
            stale: false,
            generation: 1,
            managers: 1,
            orchestration: true,
            hosts: [
              { host_id: "n-1", enabled: true, node: "ready", manager: true },
              { host_id: "n-2", enabled: true, node: "ready" },
              { host_id: "n-3", enabled: true, node: "ready" },
            ],
            applications: [
              {
                application: {
                  id: "11111111-2222-4333-8444-555555555555",
                  source: { kind: "catalogue", catalogue_id: "official", app_id: "jellyfin" },
                  compose: "",
                  settings: { name: "Jellyfin", copies: 1, tags: ["media"] },
                  desired: "running",
                  revision: 1,
                  created_at: nowIso(120),
                  updated_at: nowIso(20),
                },
                state: "running",
                running: 1,
                wanted: 1,
                hosts: ["n-1"],
                copies: [{ task: "t-jf", service: "jellyfin", host_id: "n-1", health: "healthy", network: { primary_address: "198.51.100.105", addresses: [{ network: "lan", address: "198.51.100.105" }] } }],
              },
              {
                application: {
                  id: "22222222-3333-4444-8555-666666666666",
                  source: { kind: "custom" },
                  compose: "",
                  settings: { name: "Enshrouded", copies: 1, tags: ["gaming"] },
                  desired: "running",
                  revision: 1,
                  created_at: nowIso(90),
                  updated_at: nowIso(1),
                },
                state: "degraded",
                running: 0,
                wanted: 1,
                hosts: ["n-1"],
                copies: [{ task: "t-en", service: "enshrouded", host_id: "n-1", network: { primary_address: "198.51.100.106", addresses: [{ network: "lan", address: "198.51.100.106" }] } }],
                events: [{ at: new Date(Date.now() - 30_000).toISOString(), kind: "exited", host_id: "n-2" }],
              },
            ],
          },
        } : {
          "c-1": {
            cluster_id: "c-1",
            connection: "fresh",
            supported: true,
            stale: false,
            generation: 1,
            managers: 1,
            orchestration: true,
            hosts: [
              { host_id: "h-1", enabled: true, node: "ready", manager: true },
              { host_id: "h-2", enabled: true, node: "ready" },
            ],
            applications: [
              {
                application: {
                  id: "app-1",
                  source: { kind: "catalogue", catalogue_id: "official", app_id: "immich" },
                  compose: "",
                  settings: { name: "Immich", copies: 1 },
                  desired: "running",
                  revision: 1,
                  created_at: nowIso(60),
                  updated_at: nowIso(10),
                },
                state: "running",
                running: 1,
                wanted: 1,
                hosts: ["h-1"],
                copies: [{ task: "t-1", service: "server", host_id: "h-1", health: "healthy" }],
                web: [{ host_id: "h-1", url: "https://immich.example.test/" }],
              },
              {
                application: {
                  id: "app-2",
                  source: { kind: "catalogue", catalogue_id: "official", app_id: "jellyfin" },
                  compose: "",
                  settings: { name: "Jellyfin", copies: 1 },
                  desired: "running",
                  revision: 1,
                  created_at: nowIso(120),
                  updated_at: nowIso(20),
                },
                state: "running",
                running: 1,
                wanted: 1,
                hosts: ["h-2"],
                copies: [{ task: "t-2", service: "jellyfin", host_id: "h-2", health: "healthy" }],
              },
            ],
          },
        },
        catalogues: {
          "c-1": {
            sources: [{ id: "official", name: "Nex Official", official: true, verified_at: nowIso(12) }],
            sets: [
              {
                catalogue_id: "official",
                id: "media-stack",
                name: "Home Media Stack",
                summary: "Stream movies, TV, and family photos from one shared media library.",
                app_ids: ["jellyfin", "immich"],
                folders: [{ id: "media", label: "Media library", apps: { jellyfin: "MEDIA_DIR", immich: "UPLOAD_DIR" } }],
              },
            ],
            entries: [
              {
                catalogue_id: "official",
                app_id: "immich",
                name: "Immich",
                summary: "High-performance self-hosted photo and video management solution.",
                category: "media",
                version: "1.124.2",
                license: "AGPL-3.0",
                digest: "sha256:immich",
              },
              {
                catalogue_id: "official",
                app_id: "jellyfin",
                name: "Jellyfin",
                summary: "Free software media system to organize and stream movies, TV, and music.",
                category: "media",
                version: "10.10.3",
                license: "GPL-2.0",
                digest: "sha256:jellyfin",
              },
              {
                catalogue_id: "official",
                app_id: "adguard-home",
                name: "AdGuard Home",
                summary: "Network-wide DNS ad and tracker blocker with per-client rules.",
                category: "networking",
                version: "0.107.55",
                license: "GPL-3.0",
                digest: "sha256:adguard",
              },
              {
                catalogue_id: "official",
                app_id: "vaultwarden",
                name: "Vaultwarden",
                summary: "Lightweight Bitwarden-compatible password manager server.",
                category: "security",
                version: "1.32.7",
                license: "GPL-3.0",
                digest: "sha256:vaultwarden",
              },
              {
                catalogue_id: "official",
                app_id: "uptime-kuma",
                name: "Uptime Kuma",
                summary: "Self-hosted service status monitor with HTTP, TCP, and DNS checks.",
                category: "monitoring",
                version: "1.23.16",
                license: "MIT",
                digest: "sha256:uptime",
              },
              {
                catalogue_id: "official",
                app_id: "forgejo",
                name: "Forgejo",
                summary: "Self-hosted lightweight Git forge with pull requests and CI runners.",
                category: "developer",
                version: "10.0.1",
                license: "GPL-3.0",
                digest: "sha256:forgejo",
              },
              {
                catalogue_id: "official",
                app_id: "paperless-ngx",
                name: "Paperless-ngx",
                summary: "Document management system with OCR indexing and full-text search.",
                category: "productivity",
                version: "2.13.5",
                license: "GPL-3.0",
                digest: "sha256:paperless",
              },
              {
                catalogue_id: "official",
                app_id: "homepage",
                name: "Homepage",
                summary: "Fast application dashboard with service status and quick bookmarks.",
                category: "productivity",
                version: "0.9.13",
                license: "GPL-3.0",
                digest: "sha256:homepage",
              },
            ],
          },
        },
        errors: {},
        catalogueErrors: {},
        dialog: null,
        setDialog: () => {},
        find: () => undefined,
        refresh: async () => {
          const pending = (window as unknown as { nextAppsRefresh?: Promise<void> }).nextAppsRefresh;
          if (pending) await pending;
        },
        loadCatalogue: async () => {},
        soon: () => {},
      } as unknown as ShellContext["apps"],
      dismissedTasks: [],
      ensureFullHosts: async () => {},
      sseVersion: 0,
      media: {
        controls: () => ({ drives: [], options: [], busy: false, note: "" }),
        install: () => ({ busy: false, note: "", onEject: () => {} }),
      },
      search: "",
      dialogs: {
        createSite: () => {},
        addHost: () => {},
        deleteSite: () => {},
        moveCluster: () => {},
        removeCluster: () => {},
        recheckStorage: () => {},
        refreshHost: () => {},
        reenrollHost: () => {},
        revokeHost: () => {},
        removeHost: () => {},
        maintenanceHost: () => {},
        powerHost: () => {},
        createVM: () => {},
      },
      vmOps: { snapshot: async () => ({}) },
    }),
    [data, mockApi, session, scenario],
  );

  return (
    <MantineProvider
      theme={nexTheme}
      cssVariablesResolver={nexCssVariablesResolver}
      forceColorScheme={scheme}
    >
      {scenario === "shared-network" && params.has("clone") ? (
        <CloneSnapshotModal opened ctx={ctx} vm={data.vms[1]} onClose={() => {}}
          snap={params.get("clone") === "vm" ? null : { id: "s-1", name: "Saved", created_at: nowIso(5),
            spec_revision: params.get("clone") === "snapshot" ? 2 : params.get("clone") === "older" ? 1 : undefined }} />
      ) : scenario === "vm-disks" && params.get("create") === "1" ? (
        <CreateVMModal opened={createOpen} onClose={() => setCreateOpen(false)} ctx={ctx} defaultClusterID="c-1" />
      ) : scenario === "policy-editor" ? (
        <PolicyEditor small={params.get("hosts") === "1"} edit={params.get("edit") === "1"} />
      ) : scenario === "compose-preview" ? (
        <>
          <button onClick={() => setComposeOpen(true)}>Install catalogue app</button>
          <AppInstallModal opened={composeOpen} ctx={ctx} availableClusters={data.clusters} onClose={() => setComposeOpen(false)} onNotify={() => {}}
            mode={composeOpen ? { kind: "install", clusterID: "c-1", entry: {
              catalogue_id: "official", app_id: composeApp, name: composeApp === "jellyfin" ? "Jellyfin" : "Miniflux",
            } as never } : null} />
        </>
      ) : scenario === "app-files" ? (
        <AppFilesPanel api={mockApi} clusterID="c-1" app={{
          application: { id: "app-1", revision: 1, settings: { name: "Example app", copies: 1 } },
        } as never} form={null} stale={false} canRead canWrite />
      ) : scenario === "login" ? (
        <LoginView
          demo={false}
          busy={false}
          error=""
          onSignIn={async () => {}}
        />
      ) : (scenario === "routing" || scenario === "move-recovery" || scenario === "move-preview" || scenario === "workloads" || scenario === "workloads-scoped" || scenario === "workloads-3host" || scenario === "workloads-scale" || scenario === "vm-disks" || scenario === "hosts" || scenario === "shared-network") ? (
        <ControllerConsole ctx={ctx} session={session} hash={hash} permissions={[]}
          colorScheme={scheme} onToggleTheme={() => {}} onSignOut={() => {}} runningTasks={0}
          conditionsFor={() => []} onDismissCondition={() => {}} onClearConditions={() => {}}
          error="" actionError="" onDismissActionError={() => {}} notice="" noticeOp="" onDismissNotice={() => {}}
          onRetry={() => {}} onAction={async (run) => run()} managementForm={null} managementTargetID=""
          onCloseManagement={() => {}}
          openVMConsole={async () => ""} />
      ) : (
        <>
          <AppShellLayout
            ctx={ctx}
            session={session}
            route="overview"
            clusterID="c-1"
            onSelectCluster={() => {}}
            searchQuery={searchQuery}
            onSearchChange={setSearchQuery}
            onNavigate={() => {}}
            onToggleTheme={() => setScheme(s => (s === "dark" ? "light" : "dark"))}
            onOpenAccount={() => {}}
            runningTasks={1}
            conditions={[]}
            error=""
            actionError=""
            onDismissActionError={() => {}}
            notice=""
            noticeOp=""
            onDismissNotice={() => {}}
            onRetry={() => {}}
          >
            {scenario === "loading" ? (
              <EmptyOrStaleState
                variant="loading"
                title="Loading cluster inventory"
                description="Connecting to Nex Controller to read live host, storage, and workload status."
              />
            ) : (
              <OverviewPage
                ctx={ctx}
                clusterID="c-1"
                onSelectCluster={() => {}}
                searchQuery={searchQuery}
                onSearchChange={setSearchQuery}
                route="overview"
                routeParams={new URLSearchParams()}
                onNavigate={() => {}}
                onNotify={() => {}}
                onOpenConsole={() => {}}
                drawerTarget={null}
                onOpenDrawer={() => {}}
                conditions={scenario === "overview" ? [{
                  tone: "warn", title: "Host needs a check", detail: "Check the Core host.",
                  href: "#/hosts/h-1",
                }] : []}
                onDismissCondition={() => {}}
                onClearConditions={() => {}}
              />
            )}
          </AppShellLayout>

          <ConfirmModal
            opened={scenario === "confirm"}
            onClose={() => setScenario("overview")}
            onConfirm={() => {
              setConfirmedCount(c => c + 1);
            }}
            title="Delete virtual machine"
            description="This permanently removes the VM definition and its attached disks."
            targetName="web-prod-01"
            targetNoun="VM"
            confirmLabel="Delete VM"
          />
        </>
      )}
    </MantineProvider>
  );
}

createRoot(document.getElementById("root")!).render(<Harness />);
`;

  writeFileSync(entryPath, harnessSource);
  await build({
    entryPoints: [entryPath],
    bundle: true,
    // Match web/build.mjs so the interaction timings measure production React.
    minify: true,
    format: "esm",
    jsx: "automatic",
    target: "es2022",
    define: { __NEX_DEMO__: "false", __NEX_DEV__: "false" },
    // The Controller serves its self-hosted fonts at /fonts, as web/build.mjs leaves them external.
    external: ["/fonts/*"],
    outdir: cacheDir,
    entryNames: "bundle",
    nodePaths: [path.join(webDir, "node_modules")],
  });

  return {
    js: readFileSync(path.join(cacheDir, "bundle.js")),
    css: readFileSync(path.join(cacheDir, "bundle.css")),
  };
}

function startStaticServer({ js, css }) {
  const html = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Nex Controller QA</title>
    <link rel="stylesheet" href="/bundle.css" />
  </head>
  <body>
    <div id="root"></div>
    <script type="module" src="/bundle.js"></script>
  </body>
</html>`;

  const server = http.createServer((req, res) => {
    const pathname = new URL(req.url || "/", "http://127.0.0.1").pathname;
    if (pathname === "/" || pathname === "/index.html") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(html);
      return;
    }
    if (pathname === "/bundle.js") {
      res.writeHead(200, { "Content-Type": "text/javascript; charset=utf-8" });
      res.end(js);
      return;
    }
    if (pathname === "/bundle.css") {
      res.writeHead(200, { "Content-Type": "text/css; charset=utf-8" });
      res.end(css);
      return;
    }
    const logo = /^\/((?:guest-os|google)\/[\w.-]+\.(svg|png))$/.exec(pathname);
    if (logo && existsSync(path.join(__dirname, "../public", logo[1]))) {
      res.writeHead(200, { "Content-Type": logo[2] === "svg" ? "image/svg+xml" : "image/png" });
      res.end(readFileSync(path.join(__dirname, "../public", logo[1])));
      return;
    }
    res.writeHead(404);
    res.end("not found");
  });

  return new Promise(resolve => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, baseURL: `http://127.0.0.1:${addr.port}` });
    });
  });
}

class CDPClient {
  constructor(wsURL) {
    this.ws = new WebSocket(wsURL);
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
    this.ready = new Promise((resolve, reject) => {
      this.ws.addEventListener("open", resolve, { once: true });
      this.ws.addEventListener("error", reject, { once: true });
    });
    this.ws.addEventListener("message", event => {
      const msg = JSON.parse(String(event.data));
      if (msg.id !== undefined) {
        const entry = this.pending.get(msg.id);
        if (!entry) return;
        this.pending.delete(msg.id);
        if (msg.error) entry.reject(new Error(`${entry.method}: ${msg.error.message}`));
        else entry.resolve(msg.result);
      } else if (msg.method) {
        const handlers = this.listeners.get(msg.method);
        if (handlers) handlers.forEach(fn => fn(msg.params));
      }
    });
  }

  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(fn);
  }

  async send(method, params = {}) {
    await this.ready;
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject, method });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async eval(expression) {
    const res = await this.send("Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise: true,
    });
    if (res.exceptionDetails) {
      throw new Error(
        `Page eval exception: ${res.exceptionDetails.exception?.description || res.exceptionDetails.text}`,
      );
    }
    return res.result?.value;
  }

  async waitFor(predicateExpr, label, timeoutMs = 12000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      try {
        const ok = await this.eval(`Boolean(${predicateExpr})`);
        if (ok) return;
      } catch (err) {
        if (!/Execution context was destroyed|Cannot find context|Inspected target navigated/i.test(String(err))) {
          throw err;
        }
      }
      await new Promise(r => setTimeout(r, 60));
    }
    throw new Error(`Timed out waiting for: ${label}`);
  }

  close() {
    try {
      this.ws.close();
    } catch {
      // ignore
    }
  }
}

async function launchBrowser(chromeBin) {
  const shortTmp = existsSync("/tmp") ? "/tmp" : os.tmpdir();
  const userDataDir = mkdtempSync(path.join(shortTmp, "nex-qa-"));
  const proc = spawn(
    chromeBin,
    [
      "--headless=new",
      "--no-sandbox",
      "--disable-gpu",
      "--disable-dev-shm-usage",
      "--disable-extensions",
      "--remote-debugging-port=0",
      `--user-data-dir=${userDataDir}`,
      "about:blank",
    ],
    {
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, TMPDIR: shortTmp },
    },
  );

  const wsBrowserURL = await new Promise((resolve, reject) => {
    let stderr = "";
    const timer = setTimeout(() => {
      reject(new Error(`Timed out waiting for Chromium DevTools endpoint.\n${stderr}`));
    }, 15_000);
    proc.stderr.on("data", chunk => {
      stderr += chunk.toString("utf8");
      const match = stderr.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (match) {
        clearTimeout(timer);
        resolve(match[1]);
      }
    });
    proc.on("exit", code => {
      clearTimeout(timer);
      reject(new Error(`Chromium exited prematurely (code ${code}).\n${stderr}`));
    });
  });

  const debugPort = new URL(wsBrowserURL).port;
  let pageTarget;
  for (let attempt = 0; attempt < 40 && !pageTarget; attempt++) {
    const response = await fetch(`http://127.0.0.1:${debugPort}/json/list`);
    const targets = await response.json();
    pageTarget = targets.find(target => target.type === "page" && target.webSocketDebuggerUrl);
    if (!pageTarget) await new Promise(resolve => setTimeout(resolve, 50));
  }
  assert.ok(pageTarget, "Chromium exposes a page DevTools target");

  const cdp = new CDPClient(pageTarget.webSocketDebuggerUrl);
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  await cdp.send("DOM.enable");

  const cleanup = async () => {
    try {
      await cdp.send("Browser.close");
    } catch {
      // ignore if already closing
    }
    cdp.close();
    if (proc.exitCode === null && !proc.killed) {
      proc.kill("SIGTERM");
      await new Promise(resolve => {
        const t = setTimeout(() => {
          try {
            proc.kill("SIGKILL");
          } catch {
            // ignore
          }
          resolve();
        }, 3000);
        proc.once("exit", () => {
          clearTimeout(t);
          resolve();
        });
      });
    }
    try {
      rmSync(userDataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    } catch {
      // ignore lingering Chromium profile lock on exit
    }
  };

  return { cdp, cleanup };
}

async function runCombination(cdp, baseURL, { name, scheme, width, height, mobile }) {
  const pageErrors = [];
  const onException = params => {
    pageErrors.push(
      params.exceptionDetails?.exception?.description ||
        params.exceptionDetails?.text ||
        "Uncaught page exception",
    );
  };
  cdp.listeners.set("Runtime.exceptionThrown", [onException]);

  await cdp.send("Emulation.setDeviceMetricsOverride", {
    width,
    height,
    deviceScaleFactor: 1,
    mobile,
  });

  await cdp.send("Page.navigate", { url: `${baseURL}/?scheme=${scheme}&scenario=overview` });
  await cdp.waitFor('document.querySelector(".nex-shell") && window.__NEX_QA__', `${name}: shell mounted`);
  await cdp.waitFor(
    'document.documentElement.getAttribute("data-mantine-color-scheme") === ' + JSON.stringify(scheme),
    `${name}: color scheme attribute`,
  );
  await cdp.waitFor(
    'document.body.innerText.includes("Latest recorded backup results")',
    `${name}: backup card describes run results`,
  );
  const overviewText = await cdp.eval("document.body.innerText");
  assert.match(overviewText, /1\/2 succeeded/, `${name}: count successful backup runs`);
  assert.doesNotMatch(overviewText, /workloads verified/, `${name}: a run result does not verify restore`);
  // Allow Recharts / ResizeObserver one frame to settle.
  await new Promise(r => setTimeout(r, 250));

  // Theme colors, horizontal overflow and chart rendering
  const layout = await cdp.eval(`(() => {
    const schemeAttr = document.documentElement.getAttribute("data-mantine-color-scheme");
    const bodyStyle = getComputedStyle(document.body);
    const sidebar = document.querySelector(".nex-sidebar");
    const sidebarDisplay = sidebar ? getComputedStyle(sidebar).display : "missing";
    const areaCurves = Array.from(document.querySelectorAll(".recharts-area-curve"))
      .map(el => el.getAttribute("d") || "")
      .filter(d => d.length > 20);
    const searchInput = document.querySelector('input[aria-label="Search console"]');
    const searchRect = searchInput ? searchInput.getBoundingClientRect() : { width: 0 };
    return {
      schemeAttr,
      bodyBg: bodyStyle.backgroundColor,
      bodyColor: bodyStyle.color,
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
      sidebarDisplay,
      areaCurveCount: areaCurves.length,
      searchWidth: Math.round(searchRect.width),
    };
  })()`);

  assert.equal(layout.schemeAttr, scheme, `${name}: data-mantine-color-scheme === ${scheme}`);
  const expectedBg = scheme === "dark" ? "rgb(17, 20, 34)" : "rgb(244, 246, 252)";
  const expectedFg = scheme === "dark" ? "rgb(230, 235, 250)" : "rgb(30, 36, 54)";
  assert.equal(layout.bodyBg, expectedBg, `${name}: body background ${expectedBg}`);
  assert.equal(layout.bodyColor, expectedFg, `${name}: body text ${expectedFg}`);
  assert.ok(
    layout.scrollWidth <= layout.innerWidth + 2,
    `${name}: zero horizontal overflow (scrollWidth=${layout.scrollWidth}, innerWidth=${layout.innerWidth})`,
  );
  assert.ok(
    layout.areaCurveCount >= 2,
    `${name}: ClusterTelemetryChart paints CPU & Memory SVG curves (got ${layout.areaCurveCount})`,
  );
  assert.ok(
    layout.searchWidth >= 140,
    `${name}: topbar search input has comfortable width (got ${layout.searchWidth}px)`,
  );

  // Capture live Overview screenshot before switching scenarios.
  if (writeScreenshots) {
    mkdirSync(screenshotDir, { recursive: true });
    const shot = await cdp.send("Page.captureScreenshot", { format: "png" });
    writeFileSync(path.join(screenshotDir, `${name}.png`), Buffer.from(shot.data, "base64"));
  }

  const keyboardCharts = '.overview-page .recharts-surface[tabindex="0"]';
  assert.equal(await cdp.eval(`document.querySelectorAll('${keyboardCharts}').length`), 2, `${name}: telemetry and host utilization accept keyboard focus`);
  if (!mobile) {
    const chart = `document.querySelector('${keyboardCharts}')`;
    const tooltip = 'document.querySelector(".overview-telemetry .recharts-tooltip-wrapper")';
    await cdp.eval(chart + ".focus()");
    const advance = async () => {
      await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "ArrowRight", code: "ArrowRight", windowsVirtualKeyCode: 39 });
      await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "ArrowRight", code: "ArrowRight", windowsVirtualKeyCode: 39 });
    };
    await advance();
    await cdp.waitFor(tooltip + '?.innerText.includes("CPU")', `${name}: arrow key reads a chart value`);
    const value = await cdp.eval(tooltip + ".innerText");
    await advance();
    await cdp.waitFor(tooltip + '?.innerText !== ' + JSON.stringify(value), `${name}: arrow key reads the next chart value`);
  }

  const snapshot = await cdp.eval(
    'window.__NEX_QA__.overviewSnapshot().filter(entry => !entry.offPage && entry.component !== "more")',
  );
  assert.ok(snapshot.every(entry => entry.label), `${name}: SDK controls have accessible names`);
  const rangeGroup = snapshot.find(entry => entry.label === "Telemetry timeframe");
  assert.ok(rangeGroup?.items?.some(item => item.value === "24h"), `${name}: agent can discover chart ranges`);
  const attention = snapshot.find(entry => entry.label.startsWith("Needs attention"));
  assert.ok(attention, `${name}: agent can discover attention panel`);
  const refresh = snapshot.find(entry => entry.label === "Refresh inventory and telemetry");
  assert.ok(refresh, `${name}: agent can discover refresh`);
  const opened = await cdp.eval(`window.__NEX_QA__.actOnOverview(${JSON.stringify(attention.ref)}, "setOpen", [true])`);
  assert.ok(opened.ok, opened.error?.message);
  await cdp.waitFor('document.body.innerText.includes("Check the Core host.")', `${name}: opened attention details`);
  const closed = await cdp.eval(`window.__NEX_QA__.actOnOverview(${JSON.stringify(attention.ref)}, "setOpen", [false])`);
  assert.ok(closed.ok, closed.error?.message);

  await cdp.eval('window.nextOverviewHistory = new Promise(resolve => { window.releaseOverviewHistory = resolve; }); true');
  const historical = rangeGroup.items.find(item => item.value === "24h");
  const selected = await cdp.eval(`window.__NEX_QA__.actOnOverview(${JSON.stringify(rangeGroup.ref)}, "setValue", [${JSON.stringify(historical.label)}])`);
  assert.ok(selected.ok, selected.error?.message);
  await cdp.waitFor(
    'document.body.innerText.includes("Loading host telemetry") && !document.querySelector(".recharts-area-curve")',
    `${name}: pending historical range does not render live samples`,
  );
  await cdp.eval("window.releaseOverviewHistory()");
  await cdp.waitFor('document.querySelector(\'[role="radio"][data-checked]\')?.textContent === "24h"', `${name}: selected historical range`);
  await cdp.eval('document.querySelector(\'[role="radio"][data-checked]\').focus()');
  await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "ArrowLeft", code: "ArrowLeft", windowsVirtualKeyCode: 37 });
  await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "ArrowLeft", code: "ArrowLeft", windowsVirtualKeyCode: 37 });
  await cdp.waitFor('document.querySelector(\'[role="radio"][data-checked]\')?.textContent === "10m"', `${name}: keyboard switches to live range`);
  const refreshed = await cdp.eval(`window.__NEX_QA__.actOnOverview(${JSON.stringify(refresh.ref)}, "press")`);
  assert.ok(refreshed.ok, refreshed.error?.message);

  // Full access gives the mobile drawer and desktop sidebar the same seven items.
  if (mobile) {
    assert.equal(layout.sidebarDisplay, "none", `${name}: desktop .nex-sidebar hidden on mobile`);
    await cdp.eval('document.querySelector(\'button[aria-label="Open navigation menu"]\').click()');
    await cdp.waitFor(
      'document.querySelectorAll(".nex-sidebar-drawer .nex-nav-item").length === 7',
      `${name}: mobile drawer nav items`,
    );
    const drawerLabels = await cdp.eval(
      'Array.from(document.querySelectorAll(".nex-sidebar-drawer .nex-nav-item span:first-of-type")).map(el => el.textContent.trim())',
    );
    assert.deepEqual(drawerLabels, D3_NAV_ITEMS, `${name}: mobile drawer lists all 7 items`);
    await cdp.eval('document.querySelector(".nex-sidebar-drawer .nex-nav-item").click()');
    await cdp.waitFor('!document.querySelector(".nex-sidebar-drawer")', `${name}: mobile drawer closed`);
  } else {
    assert.notEqual(layout.sidebarDisplay, "none", `${name}: desktop .nex-sidebar visible`);
    const desktopLabels = await cdp.eval(
      'Array.from(document.querySelectorAll(".nex-sidebar .nex-nav-item span:first-of-type")).map(el => el.textContent.trim())',
    );
    assert.deepEqual(desktopLabels, D3_NAV_ITEMS, `${name}: desktop sidebar lists all 7 items`);
  }

  // VM-only access keeps Workloads visible but hides Backups and app tabs.
  await cdp.eval('window.__NEX_QA__.setScenario("scoped")');
  await cdp.waitFor(
    'document.querySelectorAll(".nex-sidebar .nex-nav-item").length === 6',
    `${name}: scoped sidebar hides Backups`,
  );
  const scopedLabels = await cdp.eval(
    'Array.from(document.querySelectorAll(".nex-sidebar .nex-nav-item span:first-of-type")).map(el => el.textContent.trim())',
  );
  assert.ok(scopedLabels.includes("Workloads"), `${name}: Workloads stays visible for VMs`);
  assert.ok(!scopedLabels.includes("Backups"), `${name}: Backups hidden when unauthorized`);

  // Return to overview for keyboard search check.
  await cdp.eval('window.__NEX_QA__.setScenario("overview")');
  await cdp.waitFor(
    'document.querySelectorAll(".nex-sidebar .nex-nav-item").length === 7',
    `${name}: restored full overview`,
  );

  // Global search shortcuts and task filtering
  await cdp.eval("(document.activeElement && document.activeElement.blur())");
  await cdp.send("Input.dispatchKeyEvent", {
    type: "keyDown",
    key: "/",
    code: "Slash",
    windowsVirtualKeyCode: 191,
    nativeVirtualKeyCode: 191,
  });
  await cdp.send("Input.dispatchKeyEvent", {
    type: "keyUp",
    key: "/",
    code: "Slash",
    windowsVirtualKeyCode: 191,
    nativeVirtualKeyCode: 191,
  });
  const focusedLabel = await cdp.eval('document.activeElement?.getAttribute("aria-label")');
  assert.equal(focusedLabel, "Search console", `${name}: '/' focuses global search input`);

  const initialTaskRows = await cdp.eval(
    'document.querySelectorAll(".overview-tasks > li").length',
  );
  assert.equal(initialTaskRows, 3, `${name}: 3 recent tasks before search`);

  await cdp.send("Input.insertText", { text: "alpha-backup" });
  await cdp.waitFor(
    'document.querySelectorAll(".overview-tasks > li").length === 1',
    `${name}: typing in search filters recent tasks`,
  );

  await cdp.send("Input.dispatchKeyEvent", {
    type: "keyDown",
    key: "Escape",
    code: "Escape",
    windowsVirtualKeyCode: 27,
    nativeVirtualKeyCode: 27,
  });
  await cdp.send("Input.dispatchKeyEvent", {
    type: "keyUp",
    key: "Escape",
    code: "Escape",
    windowsVirtualKeyCode: 27,
    nativeVirtualKeyCode: 27,
  });
  await cdp.waitFor(
    'document.querySelector(\'input[aria-label="Search console"]\').value === "" && document.activeElement?.getAttribute("aria-label") !== "Search console"',
    `${name}: Escape clears and blurs search input`,
  );
  await cdp.waitFor(
    'document.querySelectorAll(".overview-tasks > li").length === 3',
    `${name}: tasks restored after Escape`,
  );

  await cdp.eval('window.__NEX_QA__.setScenario("loading")');
  await cdp.waitFor(
    'document.body.innerText.includes("Loading cluster inventory")',
    `${name}: loading state rendered`,
  );

  await cdp.eval('window.__NEX_QA__.setScenario("empty")');
  await cdp.waitFor(
    'document.body.innerText.includes("No Nex Core hosts enrolled yet")',
    `${name}: empty state rendered`,
  );

  // VMs on an unreachable host count as unknown. Their power state may have changed.
  await cdp.eval('window.__NEX_QA__.setScenario("stale")');
  await cdp.waitFor(
    'document.body.innerText.includes("1 host is not reporting")',
    `${name}: stale-host banner rendered`,
  );
  const staleText = await cdp.eval("document.body.innerText");
  assert.match(staleText, /2 unknown/i, `${name}: stale-host KPI reports Unknown VM count`);
  assert.match(staleText, /never assumed stopped/i, `${name}: stale-host honesty copy present`);

  const storageReading = await cdp.eval('document.querySelector(".overview-metric:last-child strong").textContent');
  assert.equal(storageReading, "0 / 1", `${name}: storage from a stale owner is excluded from healthy pools`);

  // Destructive actions require an exact target match.
  await cdp.eval('window.__NEX_QA__.setScenario("confirm")');
  await cdp.waitFor(
    'document.querySelector(\'input[aria-label="Type web-prod-01 to confirm"]\')',
    `${name}: ConfirmModal opened`,
  );
  const submitDisabled = () =>
    cdp.eval(`(() => {
      const btn = Array.from(document.querySelectorAll('form button[type="submit"]')).find(b => b.textContent.includes("Delete VM"));
      return btn ? btn.disabled : null;
    })()`);

  assert.equal(await submitDisabled(), true, `${name}: ConfirmModal confirm button initially disabled`);

  const setConfirmInput = async value => {
    await cdp.eval(`(() => {
      const el = document.querySelector('input[aria-label="Type web-prod-01 to confirm"]');
      el.focus();
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
      setter.call(el, ${JSON.stringify(value)});
      el.dispatchEvent(new Event("input", { bubbles: true }));
    })()`);
    await new Promise(r => setTimeout(r, 40));
  };

  await setConfirmInput("Web-Prod-01");
  assert.equal(await submitDisabled(), true, `${name}: wrong case keeps ConfirmModal disabled`);

  await setConfirmInput("web-prod-01 ");
  assert.equal(await submitDisabled(), true, `${name}: trailing space keeps ConfirmModal disabled`);

  await setConfirmInput("web-prod-01");
  assert.equal(await submitDisabled(), false, `${name}: exact target match enables ConfirmModal`);

  await cdp.eval(`(() => {
    const btn = Array.from(document.querySelectorAll('form button[type="submit"]')).find(b => b.textContent.includes("Delete VM"));
    btn.click();
  })()`);
  await cdp.waitFor("window.__NEX_QA__.getConfirmedCount() === 1", `${name}: confirm handler fired`);

  // Sign-in must fit in both themes.
  await cdp.eval('window.__NEX_QA__.setScenario("login")');
  await cdp.waitFor(
    'document.body.innerText.includes("Connect to Nex Controller") && document.querySelector(\'input[name="username"]\')',
    `${name}: LoginView rendered`,
  );
  const loginOverflow = await cdp.eval(
    "document.documentElement.scrollWidth <= window.innerWidth + 2",
  );
  assert.equal(loginOverflow, true, `${name}: LoginView has zero horizontal overflow`);

  assert.deepEqual(pageErrors, [], `${name}: zero uncaught page errors`);
  console.log(`controller-browser.mjs [${name} ${width}x${height} ${scheme}]: ok`);
}

async function runOverviewExpiry(cdp, baseURL) {
  await cdp.send("Page.navigate", { url: baseURL + "/?scenario=expired" });
  const statsCount = '(window.qaRequests ?? []).filter(r => r.endsWith("/stats?range=10m")).length';
  await cdp.waitFor(statsCount + " >= 2", "expired case requested live history");
  await cdp.waitFor(
    'document.querySelector(".overview-metric:nth-child(3) strong")?.textContent === "Unknown" && document.body.innerText.includes("2 hosts have no current readings") && document.body.innerText.includes("No samples in this timeframe.")',
    "expired inventory and old history leave current readings unknown",
  );

  await cdp.eval(`(() => {
    window.nextLiveHistory = new Promise(resolve => { window.releaseLiveHistory = resolve; });
    const interval = window.setInterval.bind(window);
    window.setInterval = (handler, delay, ...args) => interval(handler, delay === 10000 ? 40 : delay, ...args);
    document.querySelector(".overview-refresh").click();
  })()`);
  await cdp.waitFor(statsCount + " >= 4", "refresh started the controlled slow request");
  await cdp.eval("new Promise(resolve => setTimeout(resolve, 160))");
  assert.equal(await cdp.eval(statsCount), 4, "live polling waits for the in-flight batch");
  await cdp.eval("window.releaseLiveHistory()");
  await cdp.waitFor(statsCount + " >= 6", "polling resumes after the slow batch");
}

async function runRoutes(cdp, baseURL) {
  const pageErrors = [];
  cdp.listeners.set("Runtime.exceptionThrown", [params => {
    pageErrors.push(params.exceptionDetails?.exception?.description || params.exceptionDetails?.text);
  }]);
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
  await cdp.send("Page.navigate", { url: `${baseURL}/?scenario=routing#/apps/updates?cluster=c-1` });
  const selectedTab = label => `Array.from(document.querySelectorAll('[role=tab][aria-selected=true]')).some(tab => tab.textContent.trim().startsWith(${JSON.stringify(label)}))`;
  await cdp.waitFor(selectedTab("Updates & Runtime"), "application updates link selects runtime");

  const navigate = hash => cdp.eval(`location.hash = ${JSON.stringify(hash)}`);
  await navigate("#/hosts?cluster=c-1&drawer=c-1&drawerKind=cluster&drawerCluster=c-1&drawerTab=ha&drawerSection=ha");
  await cdp.waitFor(selectedTab("HA"), "cluster link selects HA");
  await navigate("#/backups?cluster=c-1&flow=create-policy");
  await cdp.waitFor('document.querySelector("[role=dialog]")?.innerText.includes("New backup policy")', "backup link opens the policy form");
  await navigate("#/activity?cluster=c-1&tab=tasks");
  await cdp.waitFor(selectedTab("Live tasks"), "activity selected before switching scope");
  assert.equal(await cdp.eval('window.qaRequests.some(request => request.endsWith("/recovery/discover"))'), false,
    "opening Tasks must not scan storage from the hidden Recovery panel");
  const originalPreference = await cdp.eval('localStorage.getItem("nex.controller.cluster")');

  const pickOtherCluster = async () => {
    await cdp.eval(`Array.from(document.querySelectorAll('header button')).find(button => button.textContent.includes('prod-cluster')).click()`);
    await cdp.waitFor('Array.from(document.querySelectorAll("[role=menuitem]")).some(item => item.querySelector(".nex-scope-item-name")?.textContent === "other-cluster")', "cluster picker opened");
    await cdp.eval(`Array.from(document.querySelectorAll('[role=menuitem]')).find(item => item.querySelector(".nex-scope-item-name")?.textContent === "other-cluster").click()`);
  };
  await cdp.eval(`addEventListener('nex:before-file-route-change', event => {
    window.scopeVetoed = true;
    event.preventDefault();
  }, { once: true })`);
  await pickOtherCluster();
  await cdp.waitFor('window.scopeVetoed && location.hash.includes("cluster=c-1")', "veto returns to the previous scope URL");
  assert.equal(await cdp.eval('localStorage.getItem("nex.controller.cluster")'), originalPreference);
  await pickOtherCluster();
  await cdp.waitFor('location.hash.includes("cluster=c-2") && localStorage.getItem("nex.controller.cluster") === "c-2"', "accepted scope persisted");
  assert.equal(await cdp.eval(selectedTab("Live tasks")), true);

  await navigate("#/apps/updates?cluster=c-1");
  await cdp.waitFor('location.hash === "#/apps?cluster=c-1&tab=runtime"', "short path normalized in place");
  await cdp.eval(`addEventListener('nex:before-file-route-change', event => {
    window.backVetoed = true;
    event.preventDefault();
  }, { once: true }); history.back()`);
  await cdp.waitFor('window.backVetoed && location.hash === "#/apps?cluster=c-1&tab=runtime"', "vetoed Back restores the canonical history entry");
  assert.equal(await cdp.eval(selectedTab("Updates & Runtime")), true);

  const earlierIndex = await cdp.eval("history.state.nexRouteIndex");
  await navigate("#/apps/updates?cluster=c-1");
  await cdp.waitFor(`location.hash === "#/apps?cluster=c-1&tab=runtime" && history.state.nexRouteIndex > ${earlierIndex}`, "second entry normalized to the same hash");
  await cdp.eval("history.back()");
  await cdp.waitFor(`history.state.nexRouteIndex === ${earlierIndex}`, "Back reaches the earlier entry for the same hash");
  await cdp.eval(`window.vetoCount = 0;
    window.vetoRoute = event => { window.vetoCount++; event.preventDefault(); };
    addEventListener('nex:before-file-route-change', window.vetoRoute);
    history.back();`);
  await cdp.waitFor(`window.vetoCount > 0 && history.state.nexRouteIndex === ${earlierIndex}`, "vetoed Back restores the exact entry after a same-hash traversal");
  assert.equal(await cdp.eval("window.vetoCount"), 1, "a rejected traversal prompts once across both browser events");
  await cdp.eval("removeEventListener('nex:before-file-route-change', window.vetoRoute)");

  await navigate("#/backups?cluster=c-1&tab=repositories");
  const forget = `Array.from(document.querySelectorAll('button')).find(button => button.textContent.trim() === 'Forget')`;
  await cdp.waitFor(forget + "?.checkVisibility()", "original cluster repository available");
  await cdp.eval(forget + ".click()");
  const forgetDialog = `document.querySelector('[role=dialog]')?.innerText.includes('Forget repository Demo vault')`;
  await cdp.waitFor(forgetDialog, "forget dialog displays the original repository");
  await cdp.eval(`(() => { window.nextRepositoryRead = new Promise(resolve => { window.completeRepositoryRead = resolve; }); })()`);
  await navigate("#/backups?cluster=c-2&tab=repositories");
  await cdp.waitFor('document.querySelector("header").innerText.includes("other-cluster") && !(' + forgetDialog + ')', "cluster switch closes the old confirmation");
  assert.equal(await cdp.eval(`Boolean(${forget}?.checkVisibility())`), false, "old row must be absent while new repositories load");
  await cdp.eval("window.completeRepositoryRead()");
  await cdp.waitFor(forget + "?.checkVisibility()", "same repository ID appears in the new cluster only after loading");

  await runGoogleDrive(cdp, navigate);

  await navigate("#/vms?cluster=c-1");
  const openMenu = `document.querySelector('button[aria-label="Actions for web-prod-01"]')`;
  await cdp.waitFor(`${openMenu} && !${openMenu}.disabled`, "interrupted move action menu is available");
  await cdp.eval(`${openMenu}.click()`);
  const moveItem = `Array.from(document.querySelectorAll('[role=menuitem]')).find(item => item.textContent.trim().startsWith('Migrate to '))`;
  await cdp.waitFor(`${moveItem} && !${moveItem}.disabled`, "interrupted move action is available");
  await cdp.eval(`${moveItem}.click()`);
  const confirmation = `Array.from(document.querySelectorAll('[role=dialog] label')).find(label => label.textContent.startsWith('I confirm'))`;
  await cdp.waitFor(`${confirmation}?.textContent.includes('nex-node-02 is powered off')`, "confirmation names the silent destination");
  const submit = `Array.from(document.querySelectorAll('[role=dialog] button')).find(button => button.textContent.trim() === 'Confirm powered off')`;
  assert.equal(await cdp.eval(`${submit}.disabled`), true);
  await cdp.eval(`${confirmation}.click()`);
  await cdp.waitFor(`${submit} && !${submit}.disabled`, "review enables the confirmation");
  await cdp.eval(`${submit}.click()`);
  await cdp.waitFor("window.lastMigrateRequest", "confirmation submitted to the Controller API");
  const { request_id, ...request } = await cdp.eval("window.lastMigrateRequest");
  assert.ok(request_id);
  assert.deepEqual(request, { target_host_id: "h-2", confirm_powered_off: { operation_id: "move-1", host_ids: ["h-2"] } });
  await navigate("#/vms?cluster=*");
  const inspect = 'Array.from(document.querySelectorAll("button.wl-workload-name")).find(b => b.textContent.trim() === "web-prod-01")';
  await cdp.waitFor(inspect, "VM visible in All clusters");
  await cdp.eval(inspect + ".click()");
  await cdp.waitFor('location.hash.includes("drawerCluster=c-1") && document.querySelector("[role=dialog]")?.innerText.includes("web-prod-01")', "VM inspector tracks its cluster separately");
  assert.equal(await cdp.eval('new URLSearchParams(location.hash.split("?")[1]).get("cluster")'), "*");
  assert.equal(await cdp.eval('window.qaRequests.some(request => request.startsWith("GET vms/vm-1/snapshots"))'), false,
    "opening the VM Summary must not fetch hidden snapshots");
  await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
  await cdp.waitFor('location.hash.includes("cluster=*") && !location.hash.includes("drawer=")', "closing inspector restores All clusters");
  assert.deepEqual(pageErrors, []);
  console.log("controller-browser.mjs: legacy workflows, guarded navigation, backup cluster scope and migration confirmation passed");
}

// The whole Google Drive wizard, with an empty frame standing in for Google's window.
async function runGoogleDrive(cdp, navigate) {
  const heading = text => cdp.waitFor(`document.querySelector("#gd-title")?.innerText === ${JSON.stringify(text)}`, `Google Drive wizard: ${text}`);
  const button = text => `Array.from(document.querySelectorAll('button, a.gw-next')).find(b => b.checkVisibility() && b.innerText.trim().startsWith(${JSON.stringify(text)}))`;
  const press = async text => {
    await cdp.waitFor(`${button(text)} && !${button(text)}.disabled`, `button ${text}`);
    await cdp.eval(`${button(text)}.click()`);
  };
  // Google's own icon, loaded, decorative, and never faded by anything around it.
  const icon = (where, file) => cdp.waitFor(`(() => { const img = document.querySelector(${JSON.stringify(where)})?.querySelector('img[src="/google/${file}.png"]');
    if (!img?.complete || !img.naturalWidth || img.alt !== "") return false;
    for (let e = img; e && !e.matches(".gd-main, [role=dialog], main"); e = e.parentElement) { const s = getComputedStyle(e); if (s.opacity !== "1" || s.filter !== "none") return false; }
    return true; })()`, `Google's icon in ${where}`);
  await navigate("#/backups?cluster=c-1&tab=repositories");
  await cdp.waitFor('document.querySelector("table[aria-label=\\"Backup repositories\\"]")?.innerText.includes("Google sign-in has ended. Sign in again.")', "a repository's problem is text in its row");
  assert.match(await cdp.eval('document.querySelector("table[aria-label=\\"Backup repositories\\"]").innerText'), /Google Drive[^]*backups@example\.com \/ Nex Backups/);

  await cdp.eval(`window.open = () => window.googleFrame.contentWindow; window.googleFrame = document.body.appendChild(document.createElement("iframe")); void 0`);
  // A sign-in that waits can be cancelled from the notice.
  await press("Sign in again");
  await heading("Sign in again.");
  await icon(".gd-google", "google-g");
  await icon(".gd-link", "google-drive");
  await press("Sign in with Google");
  await heading("Approve Nex at Google.");
  await cdp.eval('document.querySelector(".gd-shell button[aria-label=Close]").click()');
  await cdp.waitFor('!document.querySelector("#gd-title") && document.body.innerText.includes("Google sign-in waiting")', "the notice shows the sign-in");
  await icon(".gd-name:has(+ #gd-continue)", "google-drive");
  await icon('table[aria-label="Backup repositories"]', "google-drive");
  await cdp.waitFor('document.activeElement?.id === "gd-continue"', "focus returns to the waiting notice");
  await cdp.eval(`${button("Cancel")}.focus()`);
  await press("Cancel");
  await cdp.waitFor('!document.body.innerText.includes("Google sign-in waiting") && window.signIns.at(-1).path.endsWith("/cancel")', "Cancel ends the sign-in on the cluster master");
  assert.equal(await cdp.eval("document.activeElement?.id"), "gd-again-drive", "cancel returns focus to the repository");
  assert.equal(await cdp.eval("sessionStorage.length"), 0, "nothing of it is left");
  await cdp.eval("window.signIns = []; void 0");

  await press("Add repository");
  await icon(".gd-kind:last-child", "google-drive");
  await press("Google Drive");
  await heading("Whose Google account?");
  await press("My own");
  await heading("Make your Google app.");
  // The master can go offline during setup, leaving Add repository disabled.
  await cdp.eval('document.querySelector(".gd-shell button[aria-label=Close]").click()');
  await cdp.waitFor('document.activeElement?.id === "gd-continue"', "the setup notice has focus");
  await cdp.eval(`document.querySelector("#gd-add").disabled = true; ${button("Cancel")}.focus()`);
  await press("Cancel");
  await cdp.waitFor('document.activeElement?.id === "gd-repositories"', "the heading receives focus when Add is disabled");
  await cdp.eval('document.querySelector("#gd-add").disabled = false');
  await press("Add repository");
  await press("Google Drive");
  await press("My own");
  await heading("Make your Google app.");
  assert.equal(await cdp.eval(`${button("Copy and open Google")}.href`), "https://console.cloud.google.com/auth/overview/personal?clientType=web");
  await press("I already have the file");
  await heading("Give Nex the file.");
  const give = file => cdp.eval(`(() => { const files = new DataTransfer(); files.items.add(new File([${JSON.stringify(JSON.stringify(file))}], "client_secret_made-up.json"));
    const input = document.querySelector(".gd-drop input"); input.files = files.files; input.dispatchEvent(new Event("change", { bubbles: true })); })()`);
  await give({ installed: {} });
  await cdp.waitFor('document.querySelector(".gd-fix [role=alert]")?.innerText === "This app is the wrong type. Make a new one and choose Web application."', "a wrong file says what to do");
  await give({ web: { client_id: "123-wrong.apps.googleusercontent.com", client_secret: "wrong-secret", redirect_uris: ["https://nexvirtualization.com/google/"] } });
  await heading("Sign in with Google.");
  await press("Sign in with Google");
  await heading("Approve Nex at Google.");
  await cdp.eval('document.querySelector(".gd-shell .gw-back").click()');
  await heading("Give Nex the file.");
  const [wrong, cancel] = await cdp.eval("window.signIns");
  assert.equal(cancel.path, `clusters/c-1/backup-sign-ins/${wrong.body.request_id}/cancel`);
  await cdp.eval("window.signIns = []; void 0");
  await give({ web: { client_id: "123-a.apps.googleusercontent.com", client_secret: "made-up-secret", redirect_uris: ["https://nexvirtualization.com/google/"] } });
  await heading("Sign in with Google.");
  await press("Sign in with Google");
  await heading("Approve Nex at Google.");
  assert.equal(await cdp.eval('JSON.stringify({ ...sessionStorage }).includes("made-up-secret")'), false, "the secret is never stored");

  await cdp.eval('document.querySelector(".gd-shell button[aria-label=Close]").click()');
  await cdp.waitFor('!document.querySelector("#gd-title") && document.body.innerText.includes("Google sign-in waiting")', "a closed sign-in stays on the Repositories tab");
  await cdp.waitFor('document.activeElement?.innerText === "Continue"', "closing gives the keyboard back to the notice");
  await press("Sign in again");
  await heading("Finish the other one first?");
  await press("Continue it");
  await heading("Approve Nex at Google.");
  await cdp.eval('document.querySelector(".gd-shell button[aria-label=Close]").click()');
  await press("Continue");
  await heading("Approve Nex at Google.");
  await cdp.eval(`dispatchEvent(new MessageEvent("message", { origin: "https://nexvirtualization.com", source: window.googleFrame.contentWindow, data: { type: "nex-google-return", state: "state-1", code: "made-up-code" } })); void 0`);
  await heading("Almost there.");
  await cdp.waitFor("window.lastRepositoryRequest", "the finished sign-in registers the repository");
  const [start, complete] = await cdp.eval("window.signIns");
  assert.notEqual(start.body.request_id, wrong.body.request_id);
  assert.equal(start.body.client_id, "123-a.apps.googleusercontent.com");
  assert.deepEqual(complete.body, { state: "state-1", code: "made-up-code" });
  const registered = await cdp.eval("window.lastRepositoryRequest");
  assert.deepEqual([registered.request_id, registered.id, registered.kind, registered.credential_ref, registered.credential_request_id],
    [start.body.registration_request_id, start.body.repository_id, "gdrive", "made-up-receipt", start.body.request_id]);
  await cdp.eval('document.querySelector(".gd-shell button[aria-label=Close]").click(); window.googleFrame.remove()');
  await cdp.waitFor('!document.querySelector("#gd-title") && document.body.innerText.includes("Connecting Google Drive")', "the notice follows the registration");
  assert.equal(await cdp.eval(`Boolean(${button("Cancel")})`), false, "a registration on its way cannot be cancelled");
  await cdp.eval("sessionStorage.clear()");
}

async function runMoveRecovery(cdp, baseURL) {
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
  await cdp.send("Page.navigate", { url: baseURL + "/?scenario=move-recovery#/vms?cluster=c-1" });
  const openMove = async (name, targetHint) => {
    const menuBtn = 'document.querySelector(' + JSON.stringify('button[aria-label="Actions for ' + name + '"]') + ')';
    await cdp.waitFor(menuBtn + ' && !' + menuBtn + '.disabled', 'actions menu available for ' + name);
    await cdp.eval(menuBtn + '.click()');
    // Only this VM's own menu: the one used before stays in the page for a moment while it closes.
    const items = 'Array.from(document.getElementById(' + menuBtn + '.getAttribute("aria-controls"))?.querySelectorAll("[role=menuitem]") ?? [])';
    const moveItem = targetHint
      ? items + '.find(item => item.textContent.trim() === ' + JSON.stringify('Migrate to ' + targetHint) + ')'
      : items + '.find(item => item.textContent.trim().startsWith("Migrate to "))';
    await cdp.waitFor(moveItem + ' && !' + moveItem + '.disabled', 'move available for ' + name);
    await cdp.eval(moveItem + '.click()');
  };
  const hostConfirmation = name => 'Array.from(document.querySelectorAll("[role=dialog] label")).find(label => label.textContent.startsWith("I confirm " + ' + JSON.stringify(name) + ' + " is powered off"))';
  const action = name => 'Array.from(document.querySelectorAll("[role=dialog] button")).find(button => button.textContent.trim() === ' + JSON.stringify(name) + ')';
  await openMove("api-prod-02", "nex-node-01");
  const target = 'Array.from(document.querySelectorAll("[role=dialog] [role=button]")).find(card => card.textContent.includes("nex-node-01"))';
  await cdp.waitFor(target + '?.tabIndex === 0', 'target selectable while source cannot answer preflight');
  await cdp.eval(target + '.click()');
  await cdp.eval(hostConfirmation("nex-node-02") + '.click()');
  await cdp.waitFor(action("Move to host") + '?.disabled === false', 'relocation admitted after exact source confirmation');
  await cdp.eval(action("Move to host") + '.click()');
  await cdp.waitFor('window.lastMigrateRequest?.source_powered_off', 'relocation submits exact source confirmation');
  await cdp.waitFor('!document.querySelector("[role=dialog]")', 'relocation closed');
  await openMove("web-prod-01");
  await cdp.waitFor(hostConfirmation("nex-node-03"), 'each silent host is named separately');
  await cdp.eval(hostConfirmation("nex-node-03") + '.click()');
  await cdp.waitFor(action("Confirm powered off") + '?.disabled === false', 'single host confirmation is accepted');
  await cdp.eval(action("Confirm powered off") + '.click()');
  await cdp.waitFor('window.lastMigrateRequest?.confirm_powered_off', 'interrupted confirmation submitted');
  assert.deepEqual(await cdp.eval('window.lastMigrateRequest.confirm_powered_off'), { operation_id: "move-2", host_ids: ["h-3"] });

  await cdp.eval('location.hash = "#/hosts/h-1/monitor?cluster=c-1"');
  const liveCount = 'window.qaRequests.filter(request => request === "GET hosts/h-1/stats?range=live").length';
  const realtime = 'Array.from(document.querySelectorAll("[role=dialog] label")).find(label => label.textContent === "Show realtime stats (1-second samples)")';
  await cdp.waitFor(realtime, "host Monitor offers opt-in realtime");
  assert.equal(await cdp.eval(liveCount), 0);
  await cdp.eval(realtime + '.click()');
  await cdp.waitFor(liveCount + ' >= 2', "realtime requests one-second samples while selected");
  await cdp.eval('location.hash = "#/hosts?cluster=c-1"');
  await cdp.waitFor('!document.querySelector("[role=dialog]")', "closing the host inspector");
  const closedCount = await cdp.eval(liveCount);
  await cdp.eval('new Promise(resolve => setTimeout(resolve, 1200))');
  assert.equal(await cdp.eval(liveCount), closedCount, "closing the inspector stops realtime requests");
}

async function runMovePreview(cdp, baseURL) {
  await cdp.send("Page.navigate", { url: baseURL + "/?scenario=move-preview#/vms?cluster=c-1" });
  const menuBtn = 'document.querySelector(\'button[aria-label="Actions for api-prod-02"]\')';
  const button = name => 'Array.from(document.querySelectorAll("[role=dialog] button")).find(button => button.textContent.trim() === ' + JSON.stringify(name) + ')';
  await cdp.waitFor(menuBtn + "?.disabled === false", "ordinary move menu available");
  await cdp.eval(menuBtn + ".click()");
  const moveItem = 'Array.from(document.querySelectorAll("[role=menuitem]")).find(item => item.textContent.trim() === "Migrate to nex-node-01")';
  await cdp.waitFor(moveItem + " && !" + moveItem + ".disabled", "ordinary move available");
  await cdp.eval(moveItem + ".click()");
  const target = 'Array.from(document.querySelectorAll("[role=dialog] [role=button]")).find(card => card.textContent.includes("nex-node-01"))';
  await cdp.waitFor(target + "?.tabIndex === 0", "destination passed ordinary preflight");
  await cdp.eval(target + ".click()");
  await cdp.waitFor('document.querySelector("[role=dialog]")?.innerText.includes("Core preview did not complete")', "preview refusal displayed");
  assert.equal(await cdp.eval(button("Migrate VM") + ".disabled"), true, "a supported ordinary move requires a successful preview");

  await cdp.eval("window.holdPreview = true");
  await cdp.eval(button("Recheck targets") + ".click()");
  await cdp.waitFor("window.releasePreview", "ordinary retry is still in flight");
  await cdp.eval('window.__NEX_QA__.setScenario("move-recovery")');
  const confirmation = 'Array.from(document.querySelectorAll("[role=dialog] label")).find(label => label.textContent.startsWith("I confirm nex-node-02 is powered off"))';
  await cdp.waitFor(confirmation, "power-off confirmation replaces the ordinary preview");
  await cdp.eval(confirmation + ".click()");
  await cdp.waitFor(button("Move to host") + "?.disabled === false", "abandoned preview does not block recovery");
  await cdp.eval(button("Move to host") + ".click()");
  await cdp.waitFor("window.lastMigrateRequest?.source_powered_off", "confirmed recovery submitted");
  await cdp.eval("window.releasePreview()");
}

async function runAppFiles(cdp, baseURL) {
  await cdp.send("Page.navigate", { url: baseURL + "/?scenario=app-files" });
  const select = 'document.querySelector("input[aria-label=\\"Select config.txt\\"]")';
  const button = name => 'Array.from(document.querySelectorAll("button")).find(button => button.textContent.trim() === ' + JSON.stringify(name) + ')';
  await cdp.waitFor(select, "application files loaded");
  await cdp.eval(select + ".click()");
  await cdp.eval(button("Copy") + ".click()");
  await cdp.eval(button("destination") + ".click()");
  await cdp.waitFor(button("Paste (1)") + "?.disabled === false", "destination allows copying");
  await cdp.eval(button("Paste (1)") + ".click()");
  const field = 'document.querySelector(\'input[aria-label="Type destination/config.txt to confirm"]\')';
  await cdp.waitFor(field, "overwrite confirmation identifies the destination");
  assert.equal(await cdp.eval(button("Replace file") + ".disabled"), true);
  assert.equal(await cdp.eval("Boolean(window.lastFileRequest)"), false);
  await cdp.eval(field + ".focus()");
  await cdp.send("Input.insertText", { text: "destination/config.txt" });
  await cdp.waitFor(button("Replace file") + "?.disabled === false", "exact destination enables overwrite");
  await cdp.eval(button("Replace file") + ".click()");
  await cdp.waitFor("window.lastFileRequest", "confirmed transfer submitted");
  assert.deepEqual(await cdp.eval("window.lastFileRequest"), {
    volume: "settings", expected_revision: 1, operation: "copy", path: "config.txt",
    destination: "destination/config.txt", identity: "source-version", overwrite: true,
    destination_identity: "destination-version",
  });
}

async function runWorkloads(cdp, baseURL) {
  const pageErrors = [];
  cdp.listeners.set("Runtime.exceptionThrown", [params => {
    pageErrors.push(params.exceptionDetails?.exception?.description || params.exceptionDetails?.text);
  }]);
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
  const navigateClean = async (url) => {
    await cdp.eval("localStorage.clear()");
    await cdp.send("Page.navigate", { url });
  };
  await navigateClean(`${baseURL}/?scenario=workloads#/workloads?cluster=c-1`);
  await cdp.waitFor(
    'new URLSearchParams(location.search).get("scenario") === "workloads" && document.querySelectorAll(".wl-group-row").length === 2 && document.querySelectorAll(".wl-workload-row").length >= 4',
    "dense workloads list renders host group rows and nested workload rows",
  );
  const initialText = await cdp.eval("document.body.innerText");
  assert.ok(initialText.includes("web-prod-01"), "workloads shows VM nested under host");
  assert.ok(initialText.includes("Immich"), "workloads shows App nested under host");
  assert.ok(initialText.includes("App catalogue"), "full-access shows App catalogue tab");
  // A VM row shows its guest's OS logo, and a VM with no known OS keeps the generic icon.
  const vmIcons = await cdp.eval(`(() => {
    const row = name => Array.from(document.querySelectorAll(".wl-workload-row")).find(r => r.querySelector(".wl-workload-name")?.textContent.trim() === name);
    return {
      windows: row("web-prod-01")?.querySelector(".wl-address-logo")?.getAttribute("src"),
      unknown: Boolean(row("api-prod-02")?.querySelector(".wl-address-icon svg")),
    };
  })()`);
  assert.equal(vmIcons.windows, "/guest-os/windows.svg", "a Windows VM row shows the Windows logo");
  assert.ok(vmIcons.unknown, "a VM with no known OS shows the generic VM icon");
  assert.ok(initialText.includes("Updates & Runtime"), "full-access shows Updates & Runtime tab");

  // Collapse first host group via plus/minus toggle and verify its workload rows collapse cleanly.
  const initialRowsCount = await cdp.eval('document.querySelectorAll(".wl-workload-row").length');
  await cdp.eval('document.querySelector(".wl-group-row .wl-toggle-btn").click()');
  await cdp.waitFor(
    `document.querySelectorAll(".wl-workload-row").length < ${initialRowsCount} && document.querySelectorAll('.wl-group-row[data-open="true"]').length === 1`,
    "host group collapses its workload rows",
  );
  // Expand back.
  await cdp.eval('document.querySelector(".wl-group-row .wl-toggle-btn").click()');
  await cdp.waitFor(
    `document.querySelectorAll(".wl-workload-row").length === ${initialRowsCount} && document.querySelectorAll('.wl-group-row[data-open="true"]').length === 2`,
    "host group re-expands its workload rows",
  );

  // Cascading host checkbox selects all workloads on host 1 and opens selection action line.
  await cdp.eval('document.querySelector(\'input[aria-label="Select all workloads on nex-node-01"]\').click()');
  await cdp.waitFor(
    'document.body.innerText.includes("selected:") && document.querySelectorAll(\'.wl-workload-row[data-selected="true"]\').length >= 2',
    "cascading host checkbox selects child workloads and opens selection action line",
  );

  // Switch to App catalogue tab and verify compact tiles, category rail, view toggle, and Browser Back.
  await cdp.eval('Array.from(document.querySelectorAll(\'[role="tab"]\')).find(t => t.textContent.includes("App catalogue")).click()');
  await cdp.waitFor(
    'location.hash.includes("tab=catalogue") && document.querySelectorAll(".cat-tile").length === 8',
    "switching to App catalogue renders compact multi-column tiles",
  );
  const catGridMetrics = await cdp.eval(`(() => {
    const tiles = Array.from(document.querySelectorAll(".cat-tile")).map(el => el.getBoundingClientRect());
    const firstRowCount = tiles.filter(r => Math.abs(r.top - tiles[0].top) < 6).length;
    const maxTileWidth = Math.max(...tiles.map(r => r.width));
    return {
      firstRowCount,
      maxTileWidth: Math.round(maxTileWidth),
      setsCount: document.querySelectorAll(".cat-set-tile").length,
      pillCount: document.querySelectorAll(".cat-pill").length,
    };
  })()`);
  assert.ok(catGridMetrics.firstRowCount >= 4, `expected >= 4 compact tiles per row at 1440px, got ${catGridMetrics.firstRowCount}`);
  assert.ok(catGridMetrics.maxTileWidth <= 320, `expected compact tile width <= 320px at 1440px, got ${catGridMetrics.maxTileWidth}`);
  assert.equal(catGridMetrics.setsCount, 1, "App sets tray renders curated set tile");
  assert.ok(catGridMetrics.pillCount >= 5, "category pill rail renders All + category chips");

  if (writeScreenshots) {
    mkdirSync(screenshotDir, { recursive: true });
    const lightCatShot = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
    writeFileSync(path.join(screenshotDir, "catalogue-desktop-light.png"), Buffer.from(lightCatShot.data, "base64"));
    await cdp.eval('document.documentElement.setAttribute("data-mantine-color-scheme", "dark")');
    await new Promise(r => setTimeout(r, 80));
    const darkCatShot = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
    writeFileSync(path.join(screenshotDir, "catalogue-desktop-dark.png"), Buffer.from(darkCatShot.data, "base64"));
    await cdp.eval('document.documentElement.setAttribute("data-mantine-color-scheme", "light")');
    await new Promise(r => setTimeout(r, 50));
  }

  // Toggle between Tiles and Dense List view and filter by category pill.
  await cdp.eval('document.querySelector(\'button[aria-label="List view"]\').click()');
  await cdp.waitFor(
    'document.querySelectorAll(".cat-list-row").length === 8',
    "switching catalogue to dense list view renders all rows",
  );
  await cdp.eval('Array.from(document.querySelectorAll(".cat-pill")).find(b => b.textContent.includes("Media")).click()');
  await cdp.waitFor(
    'document.querySelectorAll(".cat-list-row").length === 2',
    "category pill filters catalogue entries",
  );
  await cdp.eval('document.querySelector(\'button[aria-label="Tile view"]\').click()');
  await cdp.waitFor(
    'document.querySelectorAll(".cat-tile").length === 2',
    "switching back to tile view preserves active filter",
  );
  await cdp.eval('Array.from(document.querySelectorAll(".cat-pill")).find(b => b.textContent.startsWith("All")).click()');
  await cdp.waitFor(
    'document.querySelectorAll(".cat-tile").length === 8',
    "All category pill restores full catalogue grid",
  );

  // Verify catalogue has zero horizontal overflow on 400x800 mobile viewport.
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: 400, height: 800, deviceScaleFactor: 1, mobile: true });
  await new Promise(r => setTimeout(r, 80));
  const catMobileOverflow = await cdp.eval("document.documentElement.scrollWidth <= window.innerWidth + 2");
  assert.equal(catMobileOverflow, true, "App catalogue mobile 400px has zero horizontal overflow");
  if (writeScreenshots) {
    const mobileCatShot = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
    writeFileSync(path.join(screenshotDir, "catalogue-mobile-light.png"), Buffer.from(mobileCatShot.data, "base64"));
  }
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });

  await cdp.eval("history.back()");
  await cdp.waitFor(
    '!location.hash.includes("tab=catalogue") && document.querySelectorAll(".wl-group-row").length === 2',
    "Browser Back from App catalogue restores By host view",
  );

  // Verify Custom app button is reachable for full-access operators.
  assert.ok(
    await cdp.eval('Array.from(document.querySelectorAll("button")).some(b => b.textContent.trim() === "Custom app")'),
    "Custom app button is reachable in Workloads",
  );

  // Verify zero horizontal overflow on 400x800 mobile viewport.
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: 400, height: 800, deviceScaleFactor: 1, mobile: true });
  await new Promise(r => setTimeout(r, 80));
  const mobileOverflow = await cdp.eval("document.documentElement.scrollWidth <= window.innerWidth + 2");
  assert.equal(mobileOverflow, true, "Workloads mobile 400px has zero horizontal overflow");
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });

  // 3-host cluster scenario: node1 (master), node2, node3 with Enshrouded and Jellyfin
  await navigateClean(`${baseURL}/?scenario=workloads-3host#/workloads?cluster=c-3`);
  await cdp.waitFor(
    'new URLSearchParams(location.search).get("scenario") === "workloads-3host" && document.querySelectorAll(".wl-group-row").length === 3 && document.body.innerText.includes("Enshrouded") && document.body.innerText.includes("Jellyfin")',
    "3-host cluster renders node1, node2, node3 with Enshrouded and Jellyfin",
  );
  const text3 = await cdp.eval("document.body.innerText");
  assert.ok(text3.includes("198.51.100.105"), "Jellyfin shows copies[0].network.primary_address");
  assert.ok(text3.includes("198.51.100.106"), "Enshrouded shows copies[0].network.primary_address");
  assert.ok(text3.includes("Moving / restarting"), "Enshrouded recent event (<120s) shows yellow Moving / restarting");
  assert.ok(text3.includes("no backup"), "Enshrouded without backup policy shows orange · no backup");
  assert.ok(text3.includes("No workloads on node2"), "Expanded empty host node2 shows empty row with free RAM & create link");

  const stickyCheck = await cdp.eval(`(() => {
    const colHeader = document.querySelector(".wl-col-header");
    const groupRow = document.querySelector(".wl-group-row");
    const firstRow = document.querySelector(".wl-workload-row");
    return {
      colPos: getComputedStyle(colHeader).position,
      groupPos: getComputedStyle(groupRow).position,
      groupBottom: Math.round(groupRow.getBoundingClientRect().bottom),
      firstRowTop: Math.round(firstRow.getBoundingClientRect().top),
    };
  })()`);
  assert.equal(stickyCheck.colPos, "sticky", "column header uses position: sticky");
  assert.equal(stickyCheck.groupPos, "sticky", "group row uses position: sticky");
  assert.ok(stickyCheck.firstRowTop >= stickyCheck.groupBottom - 2, "group row never overlaps its first workload");

  if (writeScreenshots) {
    mkdirSync(screenshotDir, { recursive: true });
    const light3 = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
    writeFileSync(path.join(screenshotDir, "workloads-3host-light.png"), Buffer.from(light3.data, "base64"));
    await cdp.eval('document.documentElement.setAttribute("data-mantine-color-scheme", "dark")');
    await new Promise(r => setTimeout(r, 80));
    const dark3 = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
    writeFileSync(path.join(screenshotDir, "workloads-3host-dark.png"), Buffer.from(dark3.data, "base64"));
    await cdp.eval('document.documentElement.setAttribute("data-mantine-color-scheme", "light")');
    await new Promise(r => setTimeout(r, 50));
  }

  // Group by tag + Untagged last + host link jumps back to Group by host
  await cdp.eval('Array.from(document.querySelectorAll("button.wl-text-control")).find(b => b.textContent.includes("Group:")).click()');
  await cdp.waitFor('Array.from(document.querySelectorAll("[role=menuitem]")).some(el => el.textContent.includes("Group by tag"))', "group menu opens");
  await cdp.eval('Array.from(document.querySelectorAll("[role=menuitem]")).find(el => el.textContent.includes("Group by tag")).click()');
  await cdp.waitFor(
    'document.querySelector(".wl-col-header").textContent.includes("Host") && Array.from(document.querySelectorAll(".wl-group-name-btn")).at(-1).textContent.trim() === "Untagged"',
    "Group by tag changes column 7 header to Host and places Untagged last",
  );
  // Click host link on a workload row to jump back to Group by host
  await cdp.eval('document.querySelector(".wl-host-jump-btn").click()');
  await cdp.waitFor(
    'document.querySelector(".wl-col-header").textContent.includes("Details") && document.querySelectorAll(".wl-group-row").length === 3',
    "Clicking host link in tag view jumps back to Group by host",
  );

  // 120-host scale scenario: default collapsed, auto hide-empty, filtering + <mark>, sorting, progressive scroll
  await navigateClean(`${baseURL}/?scenario=workloads-scale#/workloads?cluster=scale-cluster-1`);
  await cdp.waitFor(
    'new URLSearchParams(location.search).get("scenario") === "workloads-scale" && document.querySelectorAll(".wl-group-row").length === 36 && document.querySelectorAll(".wl-workload-row").length === 0 && document.body.innerText.includes("84 empty hosts hidden")',
    "120-host cluster starts collapsed and hides 84 empty hosts by default",
    15000,
  );
  const scaleFooter = await cdp.eval('document.querySelector(".wl-footer").innerText');
  assert.ok(scaleFooter.includes("large cluster: hosts start collapsed"), "footer shows large cluster note");

  if (writeScreenshots) {
    const lightScale = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
    writeFileSync(path.join(screenshotDir, "workloads-scale-light.png"), Buffer.from(lightScale.data, "base64"));
    await cdp.eval('document.documentElement.setAttribute("data-mantine-color-scheme", "dark")');
    await new Promise(r => setTimeout(r, 80));
    const darkScale = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
    writeFileSync(path.join(screenshotDir, "workloads-scale-dark.png"), Buffer.from(darkScale.data, "base64"));
    await cdp.eval('document.documentElement.setAttribute("data-mantine-color-scheme", "light")');
    await new Promise(r => setTimeout(r, 50));
  }

  // Click "show them" to reveal empty hosts -> progressively renders first 40 groups (not all 120 at once)
  await cdp.eval('Array.from(document.querySelectorAll(".wl-note-row button")).find(b => b.textContent.includes("show them")).click()');
  await cdp.waitFor(
    'document.querySelectorAll(".wl-group-row").length === 40',
    "showing all 120 hosts progressively renders initial 40-group batch",
  );
  // Filter by "Jellyfin" -> auto-expands matching host, highlights with <mark>, shows filter note
  await cdp.eval(`(() => {
    const input = document.querySelector(".wl-filter-input");
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    setter.call(input, "Jellyfin");
    input.dispatchEvent(new Event("input", { bubbles: true }));
  })()`);
  await cdp.waitFor(
    'document.querySelectorAll(".wl-group-row").length === 1 && document.querySelectorAll("mark.wl-mark").length >= 1 && document.body.innerText.includes("matching workload")',
    "filter box auto-expands matching group, highlights with <mark>, and shows filter summary note",
  );
  // Clear filter restores collapsed state
  await cdp.eval('document.querySelector(".wl-filter-clear").click()');
  await cdp.waitFor(
    'document.querySelectorAll(".wl-workload-row").length === 0',
    "clearing filter restores collapsed host state",
  );

  // Scoped user without app.read sees VMs in Workloads, but zero App rows and zero App tabs.
  await navigateClean(`${baseURL}/?scenario=workloads-scoped#/workloads?cluster=c-1`);
  await cdp.waitFor(
    'new URLSearchParams(location.search).get("scenario") === "workloads-scoped" && document.querySelectorAll(".wl-group-row").length === 2 && document.body.innerText.includes("web-prod-01")',
    "scoped workloads renders VMs under hosts",
  );
  const scopedText = await cdp.eval("document.body.innerText");
  assert.ok(!scopedText.includes("Immich"), "scoped user without app.read does not see Apps");
  assert.ok(!scopedText.includes("App catalogue"), "scoped user without app.read does not see App catalogue tab");
  assert.ok(!scopedText.includes("Updates & Runtime"), "scoped user without app.read does not see Updates & Runtime tab");
  assert.deepEqual(pageErrors, [], "workloads scenario has zero uncaught errors");
  console.log("controller-browser.mjs: dense workloads list, 3-host cluster, 120-host scale & RBAC passed");
}

async function runHostDrawerCleanup(cdp, baseURL) {
  const pageErrors = [];
  cdp.listeners.set("Runtime.exceptionThrown", [params => {
    pageErrors.push(params.exceptionDetails?.exception?.description || params.exceptionDetails?.text);
  }]);
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
  await cdp.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "no-preference" }] });
  await cdp.send("Page.navigate", { url: `${baseURL}/?scenario=workloads#/hosts/h-1/network?cluster=c-1` });
  await cdp.waitFor(
    'Boolean(document.querySelector(".mgmt-net-table .mgmt-net-row"))',
    "Host Inspector Networking & Bonds renders the Management network smart table",
  );

  // Tab order and overflow controls
  const tabInfo = await cdp.eval(`(() => {
    const list = document.querySelector(".host-drawer-tabs-list");
    const tabs = Array.from(list.querySelectorAll('[role="tab"]')).map(el => el.textContent.trim());
    const style = getComputedStyle(list);
    return {
      tabs,
      scrollbarWidth: style.scrollbarWidth,
      overflowX: style.overflowX,
      scrollWidth: list.scrollWidth,
      clientWidth: list.clientWidth,
      fade: list.getAttribute("data-fade"),
      leftBtn: Boolean(document.querySelector('button[aria-label="Scroll tabs left"]')),
      rightBtn: Boolean(document.querySelector('button[aria-label="Scroll tabs right"]')),
      leftTabIndex: document.querySelector('button[aria-label="Scroll tabs left"]')?.getAttribute("tabindex"),
      rightTabIndex: document.querySelector('button[aria-label="Scroll tabs right"]')?.getAttribute("tabindex"),
    };
  })()`);
  assert.deepEqual(tabInfo.tabs, [
    "Summary & Hardware",
    "Console",
    "Monitor",
    "Networking & Bonds",
    "Updates",
    "Cluster & Maintenance",
  ], "Host Inspector tab order places Console immediately before Monitor");
  assert.equal(tabInfo.scrollbarWidth, "none", "tab list hides native scrollbar");
  assert.equal(tabInfo.overflowX, "auto", "tab list stays horizontally scrollable");
  if (tabInfo.scrollWidth > tabInfo.clientWidth + 1) {
    assert.ok(tabInfo.fade !== "none", "overflowing tab list applies edge fade");
    assert.ok(tabInfo.leftBtn || tabInfo.rightBtn, "overflowing tab list shows scroll arrow(s)");
    if (tabInfo.leftBtn) assert.equal(tabInfo.leftTabIndex, "-1");
    if (tabInfo.rightBtn) assert.equal(tabInfo.rightTabIndex, "-1");
  }

  // Table layout and editable fields
  const initialTable = await cdp.eval(`(() => {
    const card = document.querySelector(".mgmt-net-card");
    const table = card.querySelector(".mgmt-net-table");
    const textInputs = Array.from(card.querySelectorAll('input[type="text"], input:not([type])'));
    const disabledInputs = textInputs.filter(el => el.disabled).length;
    const labels = Array.from(card.querySelectorAll(".mantine-InputWrapper-label, .mgmt-field-label")).map(el => ({
      text: el.textContent.trim(),
      fontSize: parseFloat(getComputedStyle(el).fontSize),
      fontWeight: Number(getComputedStyle(el).fontWeight),
    }));
    const nex2IP = card.querySelector('input[aria-label="IPv4 address and prefix for nex2"]');
    const nex2Gw = card.querySelector('input[aria-label="Gateway for nex2"]');
    const nex0IP = card.querySelector('input[aria-label="IPv4 address and prefix for nex0"]');
    const dnsInput = card.querySelector(".mgmt-dns-input .mantine-TagsInput-input");
    const rollbackInput = card.querySelector(".mgmt-rollback-input .mantine-NumberInput-input");
    const dnsRect = dnsInput.getBoundingClientRect();
    const rbRect = rollbackInput.getBoundingClientRect();
    const stageBtn = card.querySelector('button[type="submit"]');
    return {
      overflow: table.scrollWidth > table.clientWidth + 1,
      disabledInputs,
      labels,
      nex2IPPlaceholder: nex2IP.placeholder,
      nex2GwPlaceholder: nex2Gw.placeholder,
      nex0IPPlaceholder: nex0IP.placeholder,
      topDelta: Math.abs(dnsRect.top - rbRect.top),
      heightDelta: Math.abs(dnsRect.height - rbRect.height),
      stageDisabled: stageBtn.disabled,
      footerText: card.querySelector(".mgmt-footer-status").textContent.trim(),
    };
  })()`);
  assert.equal(initialTable.overflow, false, "Management network table has no horizontal scrolling");
  assert.equal(initialTable.disabledInputs, 0, "no text inputs are disabled in Management network card");
  for (const lbl of initialTable.labels) {
    assert.equal(lbl.fontSize, 12, `label "${lbl.text}" uses 12px scale`);
    assert.equal(lbl.fontWeight, 600, `label "${lbl.text}" uses weight 600`);
  }
  assert.equal(initialTable.nex2IPPlaceholder, "192.0.2.165/24 (DHCP)");
  assert.equal(initialTable.nex2GwPlaceholder, "192.0.2.1");
  assert.equal(initialTable.nex0IPPlaceholder, "type to set static");
  assert.ok(initialTable.topDelta <= 1, `DNS and Rollback inputs align at top (${initialTable.topDelta}px)`);
  assert.ok(initialTable.heightDelta <= 1, `DNS and Rollback inputs share height (${initialTable.heightDelta}px)`);
  assert.equal(initialTable.stageDisabled, true, "Stage button disabled when there are no changes");
  assert.equal(initialTable.footerText, "No changes");

  // Helper to set a React-controlled input value via native setter
  const typeValue = async (selector, value) => {
    await cdp.eval(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      el.focus();
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
      setter.call(el, ${JSON.stringify(value)});
      el.dispatchEvent(new Event("input", { bubbles: true }));
    })()`);
  };

  // Typing selects Static. Undo restores DHCP and clears the fields.
  await typeValue('input[aria-label="IPv4 address and prefix for nex2"]', "10.0.5.10/24");
  await cdp.waitFor(
    'document.querySelector(".mgmt-auto-chip")?.textContent.includes("Switched to Static")',
    "typing in DHCP row auto-switches to Static and shows Undo chip",
  );
  const autoInfo = await cdp.eval(`(() => {
    const gw = document.querySelector('input[aria-label="Gateway for nex2"]');
    const pill = document.querySelector('button[aria-label^="Mode for nex2"]');
    const stageBtn = document.querySelector('.mgmt-net-card button[type="submit"]');
    return { gwPlaceholder: gw.placeholder, mode: pill.getAttribute("data-mode"), stageDisabled: stageBtn.disabled };
  })()`);
  assert.equal(autoInfo.mode, "static");
  assert.equal(autoInfo.gwPlaceholder, "10.0.5.1 ⇥", "empty static gateway suggests network+1");
  assert.equal(autoInfo.stageDisabled, false, "valid pending change enables Stage button");

  // Tab in empty Gateway accepts the suggestion
  await cdp.eval(`(() => {
    const gw = document.querySelector('input[aria-label="Gateway for nex2"]');
    gw.focus();
    gw.dispatchEvent(new KeyboardEvent("keydown", { key: "Tab", code: "Tab", bubbles: true, cancelable: true }));
  })()`);
  assert.equal(await cdp.eval('document.querySelector(\'input[aria-label="Gateway for nex2"]\').value'), "10.0.5.1");

  // Out-of-subnet gateway shows exact error linked via aria-describedby and keeps row controls aligned
  await typeValue('input[aria-label="Gateway for nex2"]', "10.0.6.1");
  await cdp.waitFor(
    'document.querySelector(".mgmt-field-error")?.textContent === "Not inside 10.0.5.0/24"',
    "out-of-subnet gateway displays computed subnet error",
  );
  const alignment = await cdp.eval(`(() => {
    const gw = document.querySelector('input[aria-label="Gateway for nex2"]');
    const ip = document.querySelector('input[aria-label="IPv4 address and prefix for nex2"]');
    const row = gw.closest(".mgmt-net-row");
    const pill = row.querySelector(".mgmt-mode-pill");
    const more = row.querySelector(".mgmt-more-btn");
    const errId = gw.getAttribute("aria-describedby");
    const errEl = errId ? document.getElementById(errId) : null;
    const center = el => { const r = el.getBoundingClientRect(); return r.top + r.height / 2; };
    const ipHead = document.querySelectorAll(".mgmt-net-head-cell")[3].getBoundingClientRect().left;
    return {
      errLinked: errEl?.textContent === "Not inside 10.0.5.0/24",
      ipGwDelta: Math.abs(center(ip) - center(gw)),
      ipPillDelta: Math.abs(center(ip) - center(pill)),
      ipMoreDelta: Math.abs(center(ip) - center(more)),
      headerAlignDelta: Math.abs(ipHead - ip.getBoundingClientRect().left),
      stageDisabled: document.querySelector('.mgmt-net-card button[type="submit"]').disabled,
    };
  })()`);
  assert.equal(alignment.errLinked, true, "error is linked via aria-describedby");
  assert.ok(alignment.ipGwDelta <= 1, `IPv4 and Gateway stay aligned with error (${alignment.ipGwDelta}px)`);
  assert.ok(alignment.ipPillDelta <= 1.5, `Mode pill stays centered with inputs (${alignment.ipPillDelta}px)`);
  assert.ok(alignment.ipMoreDelta <= 1.5, `More button stays centered with inputs (${alignment.ipMoreDelta}px)`);
  assert.ok(alignment.headerAlignDelta <= 1, `Header aligns with input left edge (${alignment.headerAlignDelta}px)`);
  assert.equal(alignment.stageDisabled, true, "Stage button disabled while error exists");

  // Click Undo -> restores DHCP, clears fields, pending count returns to No changes
  await cdp.eval('document.querySelector(".mgmt-auto-undo").click()');
  await cdp.waitFor(
    'document.querySelector(\'button[aria-label^="Mode for nex2"]\')?.getAttribute("data-mode") === "dhcp"',
    "Undo restores previous mode",
  );
  assert.equal(await cdp.eval('document.querySelector(".mgmt-footer-status").textContent.trim()'), "No changes");

  // Expander opens VLAN + IPv6 inputs and validates VLAN range
  await cdp.eval('document.querySelector(\'button[aria-label="VLAN and IPv6 options for nex2"]\').click()');
  await cdp.waitFor(
    'Boolean(document.querySelector(\'input[aria-label="VLAN tag for nex2"]\'))',
    "expander renders VLAN and IPv6 inputs",
  );
  await typeValue('input[aria-label="VLAN tag for nex2"]', "5000");
  await cdp.waitFor(
    'document.querySelector(".mgmt-expander-error")?.textContent === "VLAN must be 1–4094"',
    "VLAN validation catches out-of-range tag",
  );

  // DNS TagsInput: whitespace-only blur creates no pill; invalid entry turns pill red with aria-describedby
  await cdp.eval(`(() => {
    const input = document.querySelector('input[aria-label="DNS servers"]');
    input.focus();
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    setter.call(input, "   ");
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.blur();
  })()`);
  await new Promise(r => setTimeout(r, 40));
  assert.equal(await cdp.eval('document.querySelectorAll(".mgmt-dns-input .mantine-TagsInput-pill").length'), 1, "whitespace blur adds no blank DNS chip");

  await cdp.eval(`(() => {
    const input = document.querySelector('input[aria-label="DNS servers"]');
    input.focus();
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    setter.call(input, "999.1.1.1");
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", code: "Enter", bubbles: true, cancelable: true }));
  })()`);
  await cdp.waitFor(
    'Boolean(document.querySelector(\'.mgmt-dns-input .mantine-TagsInput-pill[data-invalid="true"]\'))',
    "invalid DNS chip is marked red",
  );
  const dnsCheck = await cdp.eval(`(() => {
    const input = document.querySelector('input[aria-label="DNS servers"]');
    const describedBy = input.getAttribute("aria-describedby") || "";
    const describedText = describedBy.split(/\\s+/).map(id => document.getElementById(id)?.textContent || "").join(" ");
    const helper = document.querySelector(".mgmt-dns-input .mantine-InputWrapper-description")?.textContent || "";
    return { describedBy, describedText, helper };
  })()`);
  assert.ok(dnsCheck.describedText.includes("999.1.1.1 is not a valid IPv4 address"), `DNS aria-describedby links to error: ${JSON.stringify(dnsCheck)}`);
  assert.ok(dnsCheck.helper.includes("Up to 8 IPv4 addresses · 2 of 8"), `DNS helper shows chip count: ${dnsCheck.helper}`);

  // Rollback window steppers + out-of-range error linked via aria-describedby
  await cdp.eval('document.querySelector(\'button[aria-label="Increase rollback window"]\').click()');
  assert.equal(await cdp.eval('document.querySelector(\'input[aria-label="Rollback window in minutes"]\').value'), "11");
  await typeValue('input[aria-label="Rollback window in minutes"]', "1");
  await cdp.waitFor(
    'Boolean(document.querySelector(".mgmt-rollback-input .mantine-InputWrapper-error"))',
    "out-of-range rollback window shows error",
  );
  const rollbackCheck = await cdp.eval(`(() => {
    const input = document.querySelector('input[aria-label="Rollback window in minutes"]');
    const describedBy = input.getAttribute("aria-describedby") || "";
    const describedText = describedBy.split(/\\s+/).map(id => document.getElementById(id)?.textContent || "").join(" ");
    return { describedBy, describedText };
  })()`);
  assert.ok(rollbackCheck.describedText.includes("between 2 and 30"), `Rollback aria-describedby links to error: ${JSON.stringify(rollbackCheck)}`);

  // Reset restores all fields and returns footer to No changes
  await cdp.eval('document.querySelector(".mgmt-reset-link").click()');
  await cdp.waitFor(
    'document.querySelector(".mgmt-footer-status")?.textContent.trim() === "No changes"',
    "Reset restores running config",
  );
  assert.equal(await cdp.eval('document.querySelector(\'input[aria-label="Rollback window in minutes"]\').value'), "10");

  // Dark mode renders cleanly without runtime errors
  await cdp.send("Page.navigate", { url: `${baseURL}/?scenario=workloads&scheme=dark#/hosts/h-1/network?cluster=c-1` });
  await cdp.waitFor(
    'Boolean(document.querySelector(".mgmt-net-card .mgmt-net-row"))',
    "Management network smart table renders in dark mode",
  );
  assert.deepEqual(pageErrors, [], "Host drawer cleanup scenario has zero uncaught errors");
  console.log("controller-browser.mjs: Host Inspector tab bar & Management network smart table passed");
}

async function runClusterCard(cdp, baseURL) {
  const pageErrors = [];
  cdp.listeners.set("Runtime.exceptionThrown", [params => {
    pageErrors.push(params.exceptionDetails?.exception?.description || params.exceptionDetails?.text);
  }]);
  await cdp.send("Browser.grantPermissions", { origin: baseURL, permissions: ["clipboardReadWrite", "clipboardSanitizedWrite"] });
  await cdp.send("Emulation.setFocusEmulationEnabled", { enabled: true });
  const card = '(document.querySelector(".cluster-card")?.innerText ?? "").replace(/\\s+/g, " ")';
  const button = (label) => `Array.from(document.querySelectorAll(".cluster-card button, .cluster-share button")).find(b => b.textContent.trim() === "${label}")`;
  const format = (label) => `Array.from(document.querySelectorAll(".cluster-share label")).find(l => l.textContent.trim() === "${label}").click()`;
  for (const [scheme, width] of [["light", 1440], ["dark", 1440], ["light", 400], ["dark", 400]]) {
    await cdp.send("Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: width < 500 });
    await cdp.send("Page.navigate", { url: `${baseURL}/?scenario=overview&scheme=${scheme}` });
    await cdp.waitFor(`${card}.includes("prod-cluster")`, "the overview shows the cluster card");
    const text = await cdp.eval(card);
    for (const part of ["All hosts online", "nex-node-01, nex-node-02", "CPUs Unknown", "32 threads, 128 GiB memory", "4.0 TiB", "3 VMs, 2 apps", "Uptime Unknown", "1 Windows"])
      assert.ok(text.includes(part), `the card says "${part}": ${text}`);
    await cdp.eval(`${button("Share")}.focus(); ${button("Share")}.click()`);
    await cdp.waitFor('document.querySelector(".cluster-share canvas")', "Share draws the card");
    const colours = await cdp.eval(`(() => {
      const canvas = document.querySelector(".cluster-share canvas");
      const { data } = canvas.getContext("2d").getImageData(0, 0, canvas.width, canvas.height);
      const seen = new Set();
      for (let i = 0; i < data.length; i += 4 * 997) seen.add(data.slice(i, i + 3).join());
      return seen.size;
    })()`);
    assert.ok(colours > 10, `the picture is painted (${colours} colours)`);
    assert.ok(await cdp.eval("document.documentElement.scrollWidth <= window.innerWidth"), `${width}px has no sideways scroll`);
    if (writeScreenshots) {
      await new Promise(r => setTimeout(r, 1200));
      const shot = await cdp.send("Page.captureScreenshot", { format: "png" });
      writeFileSync(path.join(screenshotDir, `cluster-share-${scheme}-${width}.png`), Buffer.from(shot.data, "base64"));
    }
  }

  // The words on the picture, read as they are drawn.
  await cdp.eval(`(() => {
    const fillText = CanvasRenderingContext2D.prototype.fillText;
    window.drawn = [];
    CanvasRenderingContext2D.prototype.fillText = function (text, x, y, width) {
      window.drawn.push({ text, y });
      return fillText.call(this, text, x, y, width);
    };
  })()`);
  const names = 'document.querySelector(".cluster-share input[role=switch]").click()';
  await cdp.eval(names);
  await cdp.waitFor('window.drawn.some(({ text }) => text.includes("nex-node-01"))', "host names are drawn when asked for");
  await cdp.eval(`window.drawn = []; ${names}`);
  await cdp.waitFor('window.drawn.some(({ text }) => text === "prod-cluster")', "the picture is drawn again");
  await new Promise(r => setTimeout(r, 200));
  const drawn = await cdp.eval("window.drawn");
  assert.ok(drawn.every(({ text, y }) => !text.includes("nex-node") && y < 620), `no host name is on the picture: ${JSON.stringify(drawn)}`);

  await cdp.eval(`${button("Copy")}.click()`);
  await cdp.waitFor('document.querySelector(".cluster-share [role=status]").textContent === "Copied."', "the picture is copied");
  assert.deepEqual(await cdp.eval("navigator.clipboard.read().then(items => items[0].types)"), ["image/png"]);

  await cdp.eval(format("Sticker"));
  await cdp.waitFor('document.querySelector(".cluster-share canvas").width === 2000', "the sticker is drawn");
  assert.equal(await cdp.eval('document.querySelector(".cluster-share canvas").getContext("2d").getImageData(2, 2, 1, 1).data[3]'), 0, "the sticker has no background");
  await cdp.eval(`(() => {
    HTMLAnchorElement.prototype.click = function () {
      fetch(this.href).then(r => r.blob()).then(blob => { window.saved = { name: this.download, type: blob.type, size: blob.size }; });
    };
    ${button("Download")}.click();
  })()`);
  await cdp.waitFor("window.saved", "the sticker is downloaded");
  const saved = await cdp.eval("window.saved");
  assert.deepEqual([saved.name, saved.type, saved.size > 1000], ["prod-cluster-sticker.png", "image/png", true]);

  await cdp.eval(format("Text"));
  await cdp.waitFor('document.querySelector(".cluster-share pre")', "the text version is shown");
  assert.doesNotMatch(await cdp.eval('document.querySelector(".cluster-share pre").textContent'), /nex-node/, "host names are left out");
  await cdp.eval('document.querySelector(".cluster-share input[role=switch]").click()');
  await cdp.waitFor('document.querySelector(".cluster-share pre").textContent.includes("nex-node-01")', "host names are added when asked for");
  await cdp.eval(`${button("Copy")}.click()`);
  await cdp.waitFor('document.querySelector(".cluster-share [role=status]").textContent === "Copied."', "the text is copied");
  assert.equal(await cdp.eval("navigator.clipboard.readText()"), await cdp.eval('document.querySelector(".cluster-share pre").textContent'));
  await cdp.eval('navigator.clipboard.writeText = () => Promise.reject(new Error("blocked")); true');
  await cdp.eval(`${button("Copy")}.click()`);
  await cdp.waitFor('document.querySelector(".cluster-share [role=status]").textContent.includes("Select the text instead")', "a blocked copy says what to do");
  await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
  await cdp.waitFor(`!document.querySelector(".cluster-share") && document.activeElement === ${button("Share")}`, "Escape closes Share and returns focus to its button");
  await cdp.eval(`${button("Share")}.click()`);
  await cdp.waitFor('document.querySelector(".cluster-share input[role=switch]")', "Share opens again");
  assert.equal(await cdp.eval('document.querySelector(".cluster-share input[role=switch]").checked'), false, "host names are off again");

  await cdp.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
  await cdp.send("Page.navigate", { url: `${baseURL}/?scenario=stale` });
  await cdp.waitFor(`${card}.includes("A host is not reporting")`, "the card says a host is not reporting");
  assert.match(await cdp.eval(card), /1 VM, 2 apps, 2 VMs unknown/, "VMs on a silent host are unknown, not running");
  assert.equal(await cdp.eval('document.querySelectorAll(".cluster-crest polygon[stroke-dasharray]").length'), 1, "the silent host is an empty seat");
  assert.equal(await cdp.eval('getComputedStyle(document.querySelector(".cluster-crest g")).animationName'), "none", "reduced motion draws the crest at once");
  await cdp.send("Emulation.setEmulatedMedia", { features: [] });
  assert.deepEqual(pageErrors, [], "the cluster card has zero uncaught errors");
  console.log("controller-browser.mjs: Cluster card and Share passed");
}

async function runConsoleTelemetry(cdp, baseURL) {
  const pageErrors = [];
  cdp.listeners.set("Runtime.exceptionThrown", [params => {
    pageErrors.push(params.exceptionDetails?.exception?.description || params.exceptionDetails?.text);
  }]);
  for (const [scheme, width] of [["dark", 2560], ["light", 1440], ["dark", 1440], ["light", 400], ["dark", 400]]) {
    const at = `${scheme} ${width}px`;
    await cdp.send("Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: width < 500 });
    await cdp.send("Page.navigate", { url: `${baseURL}/?scenario=workloads&scheme=${scheme}#/console/vm/vm-1?cluster=c-1` });
    await cdp.waitFor('Array.from(document.querySelectorAll("button")).some(b => b.textContent.trim() === "Telemetry" || b.getAttribute("aria-label")?.includes("elemetry"))', `${at}: console opens`);
    await cdp.eval('Array.from(document.querySelectorAll("button")).find(b => b.textContent.trim() === "Telemetry" || b.getAttribute("aria-label")?.includes("elemetry")).click()');
    await cdp.waitFor('document.querySelectorAll(".recharts-area-curve").length === 3', `${at}: CPU and memory are drawn`);
    await new Promise(r => setTimeout(r, 500));
    if (writeScreenshots) {
      mkdirSync(screenshotDir, { recursive: true });
      const shot = await cdp.send("Page.captureScreenshot", { format: "png" });
      writeFileSync(path.join(screenshotDir, `console-telemetry-${scheme}-${width}.png`), Buffer.from(shot.data, "base64"));
    }
    const charts = await cdp.eval(`Array.from(document.querySelectorAll(".recharts-wrapper")).map(chart => {
      const box = selector => { const r = chart.querySelector(selector).getBoundingClientRect(); return { x: r.x, y: r.y, width: r.width, height: r.height }; };
      const card = chart.closest(".nex-subtle-box").getBoundingClientRect();
      const labels = axis => Array.from(chart.querySelectorAll("." + axis + " .recharts-cartesian-axis-tick-value"));
      return {
        card: { x: card.x, y: card.y, height: card.height }, grid: box(".recharts-cartesian-grid"),
        y: labels("recharts-yAxis").map(t => t.textContent), times: labels("recharts-xAxis").length,
        inside: [...labels("recharts-yAxis"), ...labels("recharts-xAxis")].every(t => { const r = t.getBoundingClientRect(); return r.left >= card.left && r.right <= card.right; }),
      };
    })`);
    const [cpu, memory] = charts;
    assert.deepEqual(cpu.y, ["0%", "50%", "100%"], `${at}: CPU has a fixed scale`);
    assert.deepEqual(memory.y, ["0 B", "10 GiB", "20 GiB"], `${at}: memory has round marks`);
    for (const key of ["width", "height"]) assert.ok(Math.abs(cpu.grid[key] - memory.grid[key]) < 1, `${at}: both plots have the same ${key}: ${JSON.stringify(charts)}`);
    assert.ok(Math.abs((cpu.grid.x - cpu.card.x) - (memory.grid.x - memory.card.x)) < 1, `${at}: both plots start at the same inset`);
    assert.ok(Math.abs((cpu.grid.y - cpu.card.y) - (memory.grid.y - memory.card.y)) < 1, `${at}: both plots sit at the same height`);
    assert.ok(cpu.times <= 9 && cpu.times === memory.times, `${at}: a few times on each axis (${cpu.times}, ${memory.times})`);
    assert.ok(cpu.inside && memory.inside, `${at}: no axis label leaves its card`);
    assert.ok(await cdp.eval("document.documentElement.scrollWidth <= window.innerWidth"), `${at}: no sideways scroll`);
    const text = await cdp.eval('Array.from(document.querySelectorAll(".nex-subtle-box")).map(c => c.innerText).join(" ").replace(/\\s+/g, " ")');
    assert.match(text, /24%.*Assigned 16 GiB.*Host resident 16 GiB/, `${at}: each line is named beside its latest reading`);
  }
  assert.deepEqual(pageErrors, [], "console telemetry has zero uncaught errors");
  console.log("controller-browser.mjs: Console telemetry charts line up");
}

async function runHostConsoleTab(cdp, baseURL) {
  const pageErrors = [];
  cdp.listeners.set("Runtime.exceptionThrown", [params => {
    pageErrors.push(params.exceptionDetails?.exception?.description || params.exceptionDetails?.text);
  }]);
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
  await cdp.send("Page.navigate", { url: `${baseURL}/?scenario=workloads#/hosts/h-1/console?cluster=c-1` });
  await cdp.waitFor(
    'Array.from(document.querySelectorAll("[role=tab][aria-selected=true]")).some(tab => tab.textContent?.trim() === "Console")',
    "Host Inspector opens directly on the Console tab",
  );
  await cdp.waitFor(
    'Boolean(document.querySelector(".host-drawer-console-panel .terminal-screen"))',
    "embedded host terminal renders inside the Console tab",
  );
  await cdp.waitFor(
    '(window.qaHostConsoles ?? []).some(call => call.id === "h-1")',
    "Host Inspector Console tab auto-connects the host terminal",
  );
  const popoutHref = await cdp.eval(
    'document.querySelector(\'.host-drawer-console-panel a[target="_blank"]\')?.getAttribute("href") || ""',
  );
  assert.equal(popoutHref, "#/console/host/h-1?cluster=c-1", "pop-out link opens the full-screen host console");

  // Pressing Escape while focus is inside the terminal stays in the terminal instead of closing the drawer.
  await cdp.eval(`(() => {
    const screen = document.querySelector(".host-drawer-console-panel .terminal-screen");
    const target = screen?.querySelector("textarea") || screen;
    if (target) {
      if (target === screen) target.setAttribute("tabindex", "0");
      target.focus();
      target.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", code: "Escape", bubbles: true, cancelable: true }));
    }
  })()`);
  await new Promise(r => setTimeout(r, 80));
  const stillOpen = await cdp.eval('Boolean(document.querySelector(".nex-host-drawer .host-drawer-console-panel"))');
  assert.equal(stillOpen, true, "Escape inside the embedded terminal must not close Host Inspector");

  // Pressing Escape outside the terminal still closes the drawer cleanly.
  await cdp.eval('document.querySelector(\'[role="tab"][aria-selected="true"]\')?.focus()');
  await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
  await cdp.waitFor('!document.querySelector(".nex-host-drawer .host-drawer-console-panel")', "Escape outside terminal closes Host Inspector");

  // Scoped user without host.console sees permission refusal and never invokes openHostConsole.
  await cdp.send("Page.navigate", { url: `${baseURL}/?scenario=workloads-scoped#/hosts/h-1/console?cluster=c-1` });
  await cdp.waitFor(
    'document.querySelector(".host-drawer-console-panel")?.innerText.includes("Permission required")',
    "scoped user without host.console sees permission refusal in Console tab",
  );
  assert.equal(await cdp.eval('(window.qaHostConsoles ?? []).length'), 0, "refused user must not open a host console");

  // Reduced motion drops Transition's inline transform on Mantine Button loaders; CSS must still center the spinner.
  await cdp.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
  await cdp.send("Page.navigate", { url: `${baseURL}/?scenario=workloads#/workloads?cluster=c-1&tab=runtime` });
  await cdp.waitFor(
    'Array.from(document.querySelectorAll("button")).some(b => b.textContent?.includes("Check for updates"))',
    "Updates & Runtime tab renders Check for updates button",
  );
  await cdp.eval(`(() => {
    window.nextAppsRefresh = new Promise(resolve => { window.completeAppsRefresh = resolve; });
    const btn = Array.from(document.querySelectorAll("button")).find(b => b.textContent?.includes("Check for updates"));
    if (btn) btn.click();
  })()`);
  await cdp.waitFor(
    'Boolean(document.querySelector("button[data-loading] .mantine-Button-loader"))',
    "loading button mounts its spinner",
  );
  const loaderAlignment = await cdp.eval(`(() => {
    const btn = document.querySelector("button[data-loading]");
    const loader = btn?.querySelector(".mantine-Button-loader");
    if (!btn || !loader) return null;
    const b = btn.getBoundingClientRect();
    const l = loader.getBoundingClientRect();
    return {
      dx: Math.abs((l.left + l.width / 2) - (b.left + b.width / 2)),
      dy: Math.abs((l.top + l.height / 2) - (b.top + b.height / 2)),
      inside: l.top >= b.top - 1 && l.bottom <= b.bottom + 1 && l.left >= b.left - 1 && l.right <= b.right + 1,
    };
  })()`);
  await cdp.eval("window.completeAppsRefresh?.()");
  await cdp.send("Emulation.setEmulatedMedia", { features: [] });
  assert.ok(loaderAlignment, "measured loading button spinner geometry");
  assert.equal(loaderAlignment.inside, true, `spinner must stay inside button bounds: ${JSON.stringify(loaderAlignment)}`);
  assert.ok(loaderAlignment.dx <= 1.5 && loaderAlignment.dy <= 1.5, `spinner must be centered under reduced motion: ${JSON.stringify(loaderAlignment)}`);

  assert.deepEqual(pageErrors, [], "host console tab scenario has zero uncaught errors");
  console.log("controller-browser.mjs: Host Inspector Console tab, Escape guard, RBAC & reduced-motion button loader passed");
}

async function runVMDisks(cdp, baseURL) {
  await cdp.send("Page.navigate", { url: `${baseURL}/?scenario=vm-disks#/vms/vm-2/hardware?cluster=c-1` });
  const button = (label, selector = "button") =>
    `Array.from(document.querySelectorAll(${JSON.stringify(selector)})).find(b => b.textContent.trim() === ${JSON.stringify(label)})`;
  const detach = 'document.querySelector(\'button[aria-label="Detach disk system"]\')';
  await cdp.waitFor(`${detach}?.disabled === false`, "stopped VM offers to detach its only disk");
  await cdp.eval(`${detach}.click()`);
  const confirm = button("Detach disk");
  await cdp.waitFor(`${confirm}?.disabled === true`, "detach requires exact disk name");
  await cdp.eval(`document.querySelector('input[aria-label="Type system to confirm"]').focus()`);
  await cdp.send("Input.insertText", { text: "system" });
  await cdp.waitFor(`${confirm}?.disabled === false`, "matching disk name enables detach");
  await cdp.eval(`${confirm}.click()`);
  await cdp.waitFor("window.detachRequest", "detach was queued");
  assert.equal(await cdp.eval(`Boolean(${detach})`), true, "queued detach keeps the applied disk visible");
  await cdp.eval("window.reportDetached()");
  await cdp.waitFor('document.body.innerText.includes("No disks attached.")', "Hardware shows the diskless VM");
  assert.equal(await cdp.eval("window.detachRequest.disk_name"), "system");
  assert.equal(await cdp.eval("window.detachRequest.expected_revision"), 0);
  await cdp.eval(`${button("Attach disk")}.click()`);
  const disk = 'document.querySelector(\'input[type="radio"][value="0123456789abcdef"]\')';
  await cdp.waitFor(`Boolean(${disk})`, "Attach disk lists the saved disk");
  const label = id => cdp.eval(`document.querySelector('[title="Disk ID ${id}"]').textContent`);
  assert.equal(await label("0123456789abcdef"), "8 GiB disk · …abcdef");
  assert.equal(await label("1234567890abc123"), "8 GiB disk · …abc123");
  assert.equal(await label("2345678901abcdef"), "50 GiB disk");
  await cdp.eval(`${disk}.click()`);
  const details = `document.querySelector('[role="dialog"] details:has(> summary)')`;
  await cdp.waitFor(`${details}?.querySelector('summary')?.textContent === 'Disk ID'`, "selected disk has an ID disclosure");
  await cdp.eval(`${details}.querySelector('summary').focus()`);
  assert.equal(await cdp.eval(`document.activeElement === ${details}.querySelector('summary')`), true);
  await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: " ", code: "Space", windowsVirtualKeyCode: 32, text: " " });
  await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: " ", code: "Space", windowsVirtualKeyCode: 32 });
  await cdp.waitFor(`${details}?.open && ${details}.querySelector('code').textContent === '0123456789abcdef'`, "keyboard can reveal the full disk ID");
  const submit = button("Attach disk", 'button[type="submit"]');
  await cdp.waitFor(`${submit}?.disabled === false`, "the selected disk can be attached");
  if (writeScreenshots) {
    await cdp.waitFor(`getComputedStyle(${submit}.closest('[role="dialog"]')).opacity === "1"`, "Attach disk finishes opening");
    const shot = await cdp.send("Page.captureScreenshot", { format: "png" });
    writeFileSync(path.join(screenshotDir, "vm-disks-attach.png"), Buffer.from(shot.data, "base64"));
  }
  await cdp.eval(`${submit}.click()`);
  await cdp.waitFor(`document.querySelector('button[aria-label="Detach disk api-prod-02-disk1"]')`, "Hardware shows the newly attached disk");
  assert.equal(await cdp.eval("window.attachRequest.detached_id"), "0123456789abcdef");
  assert.equal(await cdp.eval("window.attachRequest.source_identity"), "detached-version");
  assert.equal(await cdp.eval("window.attachRequest.expected_revision"), 1);
  assert.equal(await cdp.eval("window.attachRequest.name"), "api-prod-02-disk1");

  await cdp.send("Page.navigate", { url: `${baseURL}/?scenario=vm-disks&create=1` });
  // The guided wizard asks one question per screen; Continue moves on once the answer is valid.
  const question = text => `document.querySelector("#gw-q-title")?.textContent.startsWith(${JSON.stringify(text)})`;
  const pill = text => `Array.from(document.querySelectorAll(".gw-pill")).find(b => b.textContent.includes(${JSON.stringify(text)}))`;
  const proceed = async (from, to) => {
    await cdp.waitFor(`document.querySelector(".gw-next")?.getAttribute("aria-disabled") !== "true"`, `${from} can continue`);
    await cdp.eval('document.querySelector(".gw-next").click()');
    await cdp.waitFor(question(to), `wizard moved on to ${to}`);
  };
  await cdp.waitFor(question("What will this machine run?"), "Create VM wizard opened");
  await cdp.eval(`${pill("Linux")}.click()`);
  await cdp.waitFor(question("What should we call it?"), "choosing the guest OS moves on");
  await cdp.eval('document.querySelector(\'input[aria-label="Machine name"]\').focus()');
  await cdp.send("Input.insertText", { text: "diskless-vm" });
  await proceed("the name", "Where should it live?");
  await cdp.waitFor(`${pill("nex-node-01")}?.disabled === false`, "master host is selectable");
  await cdp.eval(`${pill("nex-node-01")}.click()`);
  await cdp.waitFor(question("Start from an installer disc?"), "choosing the host moves on once its report is read");
  await proceed("no installer", "How much power?");
  await proceed("the default size", "How much space?");
  await cdp.waitFor(`Boolean(${pill("No disk")})`, "the wizard offers a VM without disks");
  await cdp.eval(`${pill("No disk")}.click()`);
  await proceed("no disk", "Which networks?");
  await proceed("the networks", "Anything else?");
  await proceed("the defaults", "Ready to build");
  const create = button("Create VM");
  await cdp.waitFor(`${create}?.disabled === false && ${create}.getAttribute("aria-disabled") !== "true"`, "diskless VM can be submitted");
  await cdp.eval(`${create}.click()`);
  await cdp.waitFor("window.createRequest", "wizard sent its create request");
  assert.deepEqual(await cdp.eval("window.createRequest.disks"), []);
  assert.equal(await cdp.eval("window.createRequest.boot.media_boot_order"), 1);
  console.log("controller-browser.mjs: diskless create, last-disk detach and first-disk attach passed with simulated Core");
}

async function runSharedNetwork(cdp, baseURL) {
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
  const open = async () => {
    await cdp.send("Page.navigate", { url: "about:blank" });
    await cdp.send("Page.navigate", { url: `${baseURL}/?scenario=shared-network#/networks?cluster=c-1` });
  };
  const dialog = title => `Array.from(document.querySelectorAll('[role="dialog"]')).find(d => d.textContent.startsWith(${JSON.stringify(title)}))`;
  const within = (root, selector, text) => `Array.from(${root}?.querySelectorAll(${JSON.stringify(selector)}) ?? []).find(b => b.textContent.trim() === ${JSON.stringify(text)})`;
  const card = name => `document.querySelector('[role="checkbox"][aria-label^=${JSON.stringify(name + ",")}]')`;
  const cards = `document.querySelectorAll('[role="group"] [role="checkbox"]').length`;
  const count = `document.querySelector('[role="group"] [role="status"]').textContent`;
  const search = `document.querySelector('input[aria-label="Search host bridges"]')`;
  const key = async (name, code, text) => {
    await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: name, code: name, windowsVirtualKeyCode: code, ...(text ? { text } : {}) });
    await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: name, code: name, windowsVirtualKeyCode: code });
  };

  await open();
  const register = within("document", "button", "Register network");
  await cdp.waitFor(`${register}?.disabled === false`, "Networks page offers Register network");
  await cdp.eval(`${register}.click()`);
  const create = dialog("Register network");
  await cdp.waitFor(`Boolean(${within(create, "label", "Shared Network")})`, "Shared Network is a network type");
  await cdp.eval(`${within(create, "label", "Shared Network")}.click()`);
  await cdp.waitFor(`${cards} === 25`, "every host bridge is listed");
  assert.equal(await cdp.eval(`document.querySelectorAll('[role="group"] [role="checkbox"][aria-checked="true"]').length`), 0, "nothing starts ticked");
  assert.equal(await cdp.eval(`${card("br0 on node4")}.disabled`), true, "a silent host cannot be ticked");
  await cdp.eval(`${create}.querySelector('input[placeholder="e.g. VLAN1"]').focus()`);
  await cdp.send("Input.insertText", { text: "VLAN1" });
  await cdp.eval(`${card("br0 on node1")}.click()`);
  await cdp.eval(`${search}.focus()`);
  await cdp.send("Input.insertText", { text: "node12" });
  await cdp.waitFor(`${cards} === 1`, "search narrows the list");
  assert.equal(await cdp.eval(count), "1 of 24 hosts ticked · 1 not shown");
  await key("Enter", 13, "\r");
  assert.equal(await cdp.eval("window.networkRequests"), undefined, "Enter in the search box does not submit");
  await cdp.eval(`${card("br0 on node12")}.click()`);
  await cdp.eval(`${search}.focus()`);
  await key("Escape", 27);
  await cdp.waitFor(`${cards} === 25`, "Escape clears the search and keeps the dialog");
  assert.equal(await cdp.eval(count), "2 of 24 hosts ticked");
  await cdp.eval(`${within(create, "button", "Register and check access")}.click()`);
  await cdp.waitFor("window.networkRequests?.length === 1", "the shared network was requested");
  const { request_id: createID, ...created } = (await cdp.eval("window.networkRequests"))[0].body;
  assert.ok(createID);
  assert.deepEqual(created, { name: "VLAN1", host_id: "h-1", cluster_id: "c-1", kind: "shared", bridges: [{ host_id: "h-1", bridge: "br0" }, { host_id: "h-12", bridge: "br0" }] });

  // From a row click the drawer mounts after the edit dialog, which a link to the drawer does not do.
  await open();
  const row = within("document", "button", "LAN");
  await cdp.waitFor(`Boolean(${row})`, "the shared network is listed");
  await cdp.eval(`${row}.click()`);
  const drawerEdit = within(dialog("LAN"), "button", "Edit");
  await cdp.waitFor(`${drawerEdit}?.disabled === false`, "the drawer offers Edit");
  await cdp.eval(`${drawerEdit}.click()`);
  const edit = dialog("Edit network");
  await cdp.waitFor(`Boolean(${edit}) && getComputedStyle(${edit}).opacity === "1"`, "Edit network opened");
  assert.equal(await cdp.eval(`(() => { const d = ${edit}, r = d.getBoundingClientRect(); return d.contains(document.elementFromPoint(r.right - 40, r.top + r.height / 2)); })()`), true, "Edit network opens above the drawer");
  const silent = card("br0 on node4");
  assert.match(await cdp.eval(`${silent}.getAttribute("aria-label")`), /Host is not reporting/);
  for (const ticked of ["false", "true"]) {
    await cdp.eval(`${silent}.click()`);
    await cdp.waitFor(`${silent}?.getAttribute("aria-checked") === "${ticked}" && !${silent}.disabled`, "a silent host can be left out and put back");
  }
  await cdp.eval(`${card("br0 on node2")}.click()`);
  const save = within(edit, "button", "Save");
  await cdp.waitFor(`${save}?.disabled === false`, "a swapped bridge can be saved");
  await cdp.eval(`${save}.click()`);
  await cdp.waitFor(`${edit}.textContent.includes("Nex Core did not answer.")`, "a failed save keeps the form");
  await cdp.waitFor(`${save}?.disabled === false`, "the same change can be sent again");
  await cdp.eval(`${save}.click()`);
  await cdp.waitFor("window.networkRequests.length === 2", "the change was sent again");
  const [first, second] = await cdp.eval("window.networkRequests");
  assert.deepEqual(second, first, "a retry repeats the same request");
  const { request_id: editID, ...changes } = first.body;
  assert.ok(editID);
  assert.deepEqual(changes, { cluster_id: "c-1", expected_generation: 4, bridges: [{ host_id: "h-2", bridge: "br0" }, { host_id: "h-4", bridge: "br0" }] }, "the silent host keeps its bridge");
  await cdp.send("Page.navigate", { url: baseURL + "/?scenario=shared-network&inventoryOnly#/networks?cluster=c-1" });
  await cdp.waitFor(`Boolean(${row}) && document.body.innerText.includes("Hosts unknown")`, "summary hides the host count");
  await cdp.eval(`${row}.click()`);
  await cdp.waitFor(`${dialog("LAN")}?.textContent.includes("Hosts included")`, "inventory-only network summary");
  assert.doesNotMatch(await cdp.eval("document.body.innerText"), /0 of 24|0 \/ 0 ready/);
  await cdp.eval(`Array.from(${dialog("LAN")}.querySelectorAll('[role="tab"]')).find(tab => tab.textContent.startsWith("Host Bridges")).click()`);
  await cdp.waitFor(`${dialog("LAN")}?.textContent.includes("Host bridge details are unavailable.")`, "hidden bridges have unknown membership");
  assert.doesNotMatch(await cdp.eval("document.body.innerText"), /Not included|Use Edit to include/);
  if (writeScreenshots) {
    const shot = await cdp.send("Page.captureScreenshot", { format: "png" });
    writeFileSync(path.join(screenshotDir, "shared-network-inventory.png"), Buffer.from(shot.data, "base64"));
  }
  for (const source of ["vm", "snapshot", "older", "unknown"]) {
    await cdp.send("Page.navigate", { url: baseURL + "/?scenario=shared-network&clone=" + source });
    const submit = within("document", "button", source === "vm" ? "Clone VM" : "Create VM");
    await cdp.waitFor(`${submit}?.disabled === false`, "clone choices are ready");
    const saved = source === "older" || source === "unknown";
    if (saved) {
      assert.doesNotMatch(await cdp.eval("document.body.innerText"), /Adapter 1/);
      assert.match(await cdp.eval("document.body.innerText"), /snapshot's saved networks/);
    } else {
      assert.ok(await cdp.eval(`Array.from(document.querySelectorAll("input")).some(i => i.value.startsWith("No network"))`));
    }
    if (writeScreenshots && (source === "vm" || source === "older")) {
      const shot = await cdp.send("Page.captureScreenshot", { format: "png" });
      writeFileSync(path.join(screenshotDir, `shared-network-clone-${source}.png`), Buffer.from(shot.data, "base64"));
    }
    await cdp.eval(`${submit}.click()`);
    await cdp.waitFor("window.networkRequests?.length === 1", "clone sent");
    assert.deepEqual(await cdp.eval("window.networkRequests[0].body.network_ids"), saved ? undefined : ["", "net-1"], "Only map the adapters of a known source revision");
  }
  await cdp.send("Page.navigate", { url: baseURL + "/?scenario=shared-network&expires#/networks?cluster=c-1" });
  const lan = `${row}?.closest("tr")?.textContent`;
  await cdp.waitFor(`${lan}?.includes("Healthy")`, "a current shared network check is healthy");
  await cdp.waitFor(`${lan}?.includes("Unknown")`, "an open network list expires a cached check without a reload");
  if (writeScreenshots) {
    const shot = await cdp.send("Page.captureScreenshot", { format: "png" });
    writeFileSync(path.join(screenshotDir, "shared-network-expired.png"), Buffer.from(shot.data, "base64"));
  }
  console.log("controller-browser.mjs: shared network create, search, edit, retry, inventory, clone and expiry passed with simulated Core");
}

async function runComposePreview(cdp, baseURL) {
  const card = 'document.querySelector(".compose-preview")';
  const tree = `${card}?.querySelector('[role="tree"]')`;
  const raw = `document.querySelector('textarea[aria-label="Compose YAML"]')`;
  const next = 'Array.from(document.querySelectorAll("button")).find(b => b.textContent.trim() === "Next")';
  const open = async (query, mobile = false) => {
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: mobile ? 400 : 1440, height: mobile ? 800 : 900, deviceScaleFactor: 1, mobile,
    });
    await cdp.send("Page.navigate", { url: `${baseURL}/?scenario=compose-preview&${query}` });
    const install = 'Array.from(document.querySelectorAll("button")).find(b => b.textContent === "Install catalogue app")';
    await cdp.waitFor(install, "catalogue install action is available");
    await cdp.eval(`${install}.click()`);
    for (const step of ["Package & Host", "Storage", "Network & Config"]) {
      await cdp.waitFor(`${next}?.disabled === false`, `${step} can advance`);
      await cdp.eval(`${next}.click()`);
    }
  };
  const key = async (key, windowsVirtualKeyCode) => {
    for (const type of ["keyDown", "keyUp"]) {
      await cdp.send("Input.dispatchKeyEvent", { type, key, code: key, windowsVirtualKeyCode });
    }
  };
  const clickView = async (value) => {
    await cdp.eval(`${card}.querySelector('input[type="radio"][value="${value}"]').click()`);
  };
  const contrast = `(() => {
    const rgb = (color) => color.match(/[\\d.]+/g).map(Number);
    const over = ([r,g,b,a = 1], bg) => [r,g,b].map((x,i) => x * a + bg[i] * (1 - a));
    const luminance = (color) => color.map(x => x / 255)
      .map(x => x <= 0.04045 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4))
      .reduce((n, x, i) => n + x * [0.2126, 0.7152, 0.0722][i], 0);
    const tree = ${tree};
    const bg = rgb(getComputedStyle(tree).backgroundColor);
    const probe = document.createElement('span');
    probe.style.background = 'var(--mantine-color-nexBlue-light)';
    tree.parentElement.appendChild(probe);
    const hover = over(rgb(getComputedStyle(probe).backgroundColor), bg);
    probe.remove();
    return Array.from(tree.querySelectorAll('[data-tone], strong, .mantine-Badge-root')).flatMap(el => {
      const css = getComputedStyle(el);
      const fg = luminance(rgb(css.color));
      const ratio = Math.min(...[bg, hover].map(surface => {
        const background = luminance(over(rgb(css.backgroundColor), surface));
        return (Math.max(fg, background) + 0.05) / (Math.min(fg, background) + 0.05);
      }));
      return ratio < 4.5 ? [[el.textContent, Math.round(ratio * 100) / 100]] : [];
    });
  })()`;
  const screenshot = async (name) => {
    if (!writeScreenshots) return;
    await cdp.eval(`${card}.scrollIntoView({ block: 'start' })`);
    const shot = await cdp.send("Page.captureScreenshot", { format: "png" });
    writeFileSync(path.join(screenshotDir, `${name}.png`), Buffer.from(shot.data, "base64"));
  };

  await open("app=jellyfin");
  await cdp.waitFor(tree, "Jellyfin review opens in Tree view");
  assert.match(await cdp.eval(`${card}.innerText`), /1 service · 1 volumes · 3 networks/);
  const expected = /nex-000000000000_jellyfin.*jellyfin\/jellyfin.*:latest.*unpinned.*1000:1000.*3 mounts.*named · rw.*bind · rw.*bind · read-only.*replicas: 1.*condition: any.*delay: 5s.*placement\.constraints.*pinned · no failover.*node1.*1\.1\.1\.1.*3 attached.*nex_config.*nex-000000000000-config.*encrypted.*nex-apps.*arrsuite-network/is;
  assert.match(await cdp.eval(`${tree}.textContent`), expected);
  assert.equal(await cdp.eval(`${tree}.querySelectorAll('[title="jellyfin"]').length`), 3);
  assert.ok(await cdp.eval(`${tree}.querySelector('[title^="/var/lib/nex/apps/binds/"][title$=":/media:ro"]') !== null`));
  assert.deepEqual(await cdp.eval(contrast), [], "light preview text contrast");
  await screenshot("compose-preview-jellyfin");
  await cdp.eval('window.__NEX_QA__.setScheme("dark")');
  await cdp.waitFor('document.documentElement.dataset.mantineColorScheme === "dark"', "Compose preview switches to dark tokens");
  assert.deepEqual(await cdp.eval(contrast), [], "dark preview text contrast including pin and mount tags");
  await cdp.eval('window.__NEX_QA__.setScheme("light")');

  const service = `${tree}.querySelectorAll('[role="treeitem"]')[1]`;
  await cdp.eval(`${tree}.querySelector('[tabindex="0"]').focus()`);
  await key("ArrowDown", 40);
  assert.equal(await cdp.eval(`document.activeElement === ${service}`), true);
  await key("ArrowLeft", 37);
  assert.equal(await cdp.eval(`${service}.getAttribute("aria-expanded")`), "false");
  assert.equal(await cdp.eval(`${tree}.textContent.includes("jellyfin/jellyfin")`), false);
  await key("ArrowRight", 39);
  assert.equal(await cdp.eval(`${service}.getAttribute("aria-expanded")`), "true");
  await key("ArrowRight", 39);
  assert.match(await cdp.eval("document.activeElement.textContent"), /^image/);
  await key("ArrowLeft", 37);
  assert.equal(await cdp.eval(`document.activeElement === ${service}`), true);
  await key("ArrowUp", 38);
  assert.equal(await cdp.eval(`document.activeElement === ${tree}.firstElementChild`), true);
  await key("Enter", 13);
  assert.equal(await cdp.eval(`${tree}.firstElementChild.getAttribute("aria-expanded")`), "false");
  await cdp.eval(`${tree}.querySelector('button[aria-label="Expand services"]').click()`);
  assert.equal(await cdp.eval(`${tree}.firstElementChild.getAttribute("aria-expanded")`), "true");

  await cdp.eval(`Object.defineProperty(navigator, "clipboard", {
    configurable: true, value: { writeText: async (value) => { window.copiedCompose = value; } }
  })`);
  const copy = `Array.from(${card}.querySelectorAll("button")).find(b => b.textContent.trim() === "Copy")`;
  await cdp.eval(`${copy}.click()`);
  await cdp.waitFor(`${card}.querySelector('[role="status"]').textContent === "Copied"`, "Copy confirms");
  assert.equal(await cdp.eval("window.copiedCompose"), composeFixtures.jellyfin);
  await clickView("yaml");
  assert.equal(await cdp.eval(`${raw}.readOnly`), true);
  assert.equal(await cdp.eval(`${raw}.value`), composeFixtures.jellyfin);
  await cdp.waitFor(copy, "Copy confirmation clears");
  await cdp.eval(`${copy}.click()`);
  assert.equal(await cdp.eval("window.copiedCompose"), composeFixtures.jellyfin);
  await clickView("tree");
  assert.ok(await cdp.eval(tree + " !== null"));
  await cdp.eval('Array.from(document.querySelectorAll("button")).find(b => b.textContent === "Cancel").click()');
  await cdp.waitFor('!document.querySelector(\'[role="dialog"]\')', "wizard closes back to the catalogue");

  await open("app=miniflux&scheme=dark", true);
  await cdp.waitFor(tree, "Miniflux review opens in Tree view");
  assert.match(await cdp.eval(`${tree}.textContent`), /nex-000000000000_miniflux.*DATABASE_URL: \*{8}.*ADMIN_PASSWORD: \*{8}.*https:\/\/feeds\.example\.test/s);
  assert.deepEqual(await cdp.eval(contrast), [], "dark preview text contrast");
  assert.equal(await cdp.eval(`${tree}.scrollHeight > ${tree}.clientHeight`), true, "body scrolls internally");
  const previewLayout = await cdp.eval(`(() => {
    const card = ${card};
    const viewport = card.closest('.mantine-ScrollArea-viewport');
    return { end: card.getBoundingClientRect().right, availableEnd: viewport.getBoundingClientRect().right,
      width: card.clientWidth, scrollWidth: card.scrollWidth };
  })()`);
  assert.ok(previewLayout.end <= previewLayout.availableEnd && previewLayout.scrollWidth <= previewLayout.width,
    `mobile card and badges fit the wizard viewport: ${JSON.stringify(previewLayout)}`);
  await screenshot("compose-preview-miniflux");

  await open("app=jellyfin&invalid=1");
  await cdp.waitFor(`${raw}?.readOnly`, "invalid YAML opens in the fallback");
  assert.equal(await cdp.eval(`${raw}.value`), invalidCompose);
  assert.match(await cdp.eval(`${card}.innerText`), /Couldn't parse preview — showing raw YAML/);
  assert.equal(await cdp.eval(`${card}.querySelector('input[type="radio"][value="tree"]').disabled`), true);
  console.log("controller-browser.mjs: Compose preview renders Jellyfin and Miniflux, with folds, exact copy, and YAML fallback");
}

async function runPolicyEditor(cdp, baseURL) {
  const modal = 'document.querySelector("[role=dialog]")';
  const open = async (query, width = 1440, height = 900) => {
    await cdp.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: width < 600 });
    await cdp.send("Page.navigate", { url: `${baseURL}/?scenario=policy-editor&${query}` });
    await cdp.waitFor(`${modal}?.querySelector(".bp-add")`, "policy editor lists workloads");
    await new Promise(r => setTimeout(r, 300)); // the modal's opening transition
  };
  const key = async (key, code) => {
    const send = event => cdp.send("Input.dispatchKeyEvent", { key, code: key, windowsVirtualKeyCode: code, ...event });
    await send({ type: "rawKeyDown" });
    if (key === "Enter") await send({ type: "char", text: "\r" });
    await send({ type: "keyUp" });
    await new Promise(r => setTimeout(r, 40));
  };
  const button = text => `Array.from(${modal}.querySelectorAll("button")).find(b => b.textContent.trim() === ${JSON.stringify(text)})`;
  const click = async expr => { await cdp.eval(`${expr}.click()`); await new Promise(r => setTimeout(r, 40)); };
  const type = async (label, text) => {
    await cdp.eval(`${modal}.querySelector('input[aria-label=${JSON.stringify(label)}]').select()`);
    await cdp.send("Input.insertText", { text });
    await new Promise(r => setTimeout(r, 60));
  };
  const read = () => cdp.eval(`(() => {
    const m = ${modal}, box = m.getBoundingClientRect(), [left, right] = m.querySelectorAll(".bp-list");
    return {
      width: box.width, height: box.height, centred: Math.abs(box.top - (innerHeight - box.bottom)) < 2, overflow: [m.scrollHeight - m.clientHeight, m.scrollWidth - m.clientWidth, document.documentElement.scrollWidth - innerWidth],
      states: [...m.querySelectorAll(".bp-rail li")].map(li => li.dataset.state), progress: m.querySelector(".bp-progress").textContent,
      current: m.querySelector('[aria-current="step"]')?.textContent, rows: m.querySelectorAll(".bp-row").length,
      total: Number(m.querySelector('[aria-label="Available"] .bp-pane-head button')?.textContent.match(/\\d+/)?.[0]),
      totals: m.querySelector(".bp-totals").innerText, why: m.querySelector(".bp-why").textContent,
      primary: m.querySelector(".bp-foot > button:last-child").textContent, disabled: m.querySelector(".bp-foot > button:last-child").disabled,
      edited: [...m.querySelectorAll(".bp-edited")].length, scroll: left?.scrollTop, focus: document.activeElement?.innerText || document.activeElement?.getAttribute("aria-label"),
      focusInList: Boolean(left?.contains(document.activeElement)), inPolicy: right?.innerText,
    };
  })()`);
  const contrast = () => lowContrast(cdp, modal);
  const screenshot = async name => {
    if (!writeScreenshots) return;
    mkdirSync(screenshotDir, { recursive: true });
    const shot = await cdp.send("Page.captureScreenshot", { format: "png" });
    writeFileSync(path.join(screenshotDir, `policy-${name}.png`), Buffer.from(shot.data, "base64"));
  };

  // Without this a page nobody clicked gets no focus events.
  await cdp.send("Emulation.setFocusEmulationEnabled", { enabled: true });

  // A new policy over 120 hosts and 540 workloads.
  await open("scheme=light");
  let now = await read();
  assert.equal(now.total, 540);
  assert.ok(now.rows > 5 && now.rows < 60, `only rows near the view are drawn (${now.rows})`);
  assert.deepEqual([Math.round(now.width), Math.round(now.height), ...now.overflow], [1180, 740, 0, 0, 0], "the dialog keeps its size and does not scroll");
  assert.ok(now.centred, "the dialog sits in the middle of the window");
  assert.deepEqual([now.states, now.progress, now.primary, now.disabled, now.why], [["current", "unchecked", "unchecked", "unchecked"], "0 of 4 checked", "Next: Schedule", true, "Add a VM or app"]);
  assert.match(now.current, /Workloads, current step/);
  assert.match(await cdp.eval(`${modal}.innerText`), /Not backed up \(5\d\d\)/);
  assert.deepEqual(await contrast(), [], "light contrast");
  await screenshot("new-light");

  // Adding from the middle of the list by keyboard keeps the place and the focus.
  await cdp.eval(`${modal}.querySelector(".bp-list").scrollTop = 6000`);
  await cdp.waitFor(
    `(() => { const list = ${modal}?.querySelector(".bp-list"); if (!list) return false; const top = list.getBoundingClientRect().top; return Boolean([...list.querySelectorAll(".bp-add")].find(b => b.getBoundingClientRect().top > top + 80)); })()`,
    "policy editor renders scrolled rows"
  );
  await cdp.eval(`(() => { const list = ${modal}.querySelector(".bp-list"), top = list.getBoundingClientRect().top; [...list.querySelectorAll(".bp-add")].find(b => b.getBoundingClientRect().top > top + 80).focus(); })()`);
  now = await read();
  const { scroll, focus } = now;
  await key("Enter", 13);
  await key("Enter", 13);
  now = await read();
  assert.equal(now.total, 538, "Enter adds the focused workload, then the one that took its place");
  assert.ok(now.focusInList && now.focus !== focus, "focus stays on a row of the list");
  assert.ok(Math.abs(now.scroll - scroll) <= 72, `the list stays where it was (${scroll} to ${now.scroll})`);
  await key("ArrowDown", 40);
  assert.ok((await read()).focusInList);
  await key("End", 35);
  assert.ok((await read()).scroll > 15000, "End goes to the last row");
  await key("Home", 36);
  assert.equal((await read()).scroll, 0);

  // "Add all" adds what the filters show; the lists stay quick.
  await type("Search by name, host or tag", "guest-1 node2");
  now = await read();
  assert.ok(now.total > 0 && now.total < 100);
  const matching = now.total;
  await click(button(`Add all ${matching}`));
  now = await read();
  assert.equal(now.total, 0);
  assert.match(now.totals, new RegExp(`^${matching + 2} workloads, [\\d.]+ GiB to protect`));
  const slowest = await cdp.eval(`(async () => {
    const frame = () => new Promise(r => requestAnimationFrame(() => setTimeout(r)));
    const list = () => ${modal}.querySelector(".bp-list");
    // Each action counts at its fastest of three rounds: a busy runner stalls one round, slow code is slow in all.
    const best = [];
    let action = 0;
    const time = async act => { const from = performance.now(); act(); await frame(); best[action] = Math.min(best[action] ?? Infinity, performance.now() - from); action++; };
    const input = ${modal}.querySelector('input[aria-label="Search by name, host or tag"]');
    const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    for (let round = 0; round < 3; round++) {
      action = 0;
      for (const text of ["g", "gu", "", "service"," "]) await time(() => { set.call(input, text); input.dispatchEvent(new Event("input", { bubbles: true })); });
      for (let i = 0; i < 5; i++) await time(() => { list().scrollTop += 900; });
      for (let i = 0; i < 5; i++) await time(() => list().querySelector(".bp-add").click());
      for (let i = 0; i < 5; i++) await time(() => ${modal}.querySelector('[aria-label="In this policy"] [aria-label^="Remove guest"]').click());
    }
    return Math.max(...best);
  })()`);
  assert.ok(slowest < 400, `searching, scrolling, adding and removing stay quick (slowest ${Math.round(slowest)} ms)`);

  // "Remove all" removes only what the search shows.
  const { totals: before } = await read();
  await type("Search this policy", "guest-1 node2");
  const found = await cdp.eval(`${modal}.querySelector('[aria-label="In this policy"] .bp-pane-head button').textContent`);
  await click(button(found));
  assert.equal(parseInt((await read()).totals), parseInt(before) - Number(found.match(/^Remove all (\d+)$/)[1]));
  await cdp.eval(`${modal}.querySelector('input[aria-label="Search this policy"]').select()`);
  await key("Backspace", 8);

  // Leaving a broken step turns it red with its reason; the last steps lead to Create policy.
  await click(button("Remove all"));
  await click(`${modal}.querySelectorAll(".bp-step")[1]`);
  now = await read();
  assert.deepEqual([now.states, now.progress], [["fix", "current", "unchecked", "unchecked"], "1 to fix"]);
  assert.match(await cdp.eval(`${modal}.querySelector(".bp-rail").innerText`), /Add a VM or app/);
  assert.match(await cdp.eval(`${modal}.querySelector(".bp-policy-name").innerText`), /Enter a policy name/);
  assert.equal(await cdp.eval(`${modal}.querySelectorAll(".bp-runs li").length`), 3);
  await screenshot("schedule-light");
  assert.deepEqual(await contrast(), [], "light contrast with a step to fix");
  await click(button("Next: Retention"));
  assert.equal((await read()).focus, "Retention", "Next moves focus to the new step");
  await click(button("Next: Destination"));
  now = await read();
  assert.deepEqual([now.primary, now.disabled, now.why], ["Fix: Workloads", true, "Choose a repository"]);
  await click(`${modal}.querySelector('.bp-section input[placeholder="Choose a repository"]')`);
  await cdp.waitFor('document.querySelector("[role=option]")', "repositories are offered");
  await click('document.querySelector("[role=option]")');
  await click(button("Fix: Workloads"));
  await click(`${modal}.querySelector(".bp-add")`);
  await cdp.waitFor(`${button("Create policy")}`, "every step is checked");
  assert.equal((await read()).why, "Name the policy to finish");
  await type("Policy name", "Office");
  await click(button("Create policy"));
  await cdp.waitFor("window.lastPolicySave", "policy sent");
  const { request_id, ...created } = await cdp.eval("window.lastPolicySave.body");
  assert.ok(request_id);
  assert.deepEqual([created.name, created.repository_id, created.vm_ids.length + created.apps.length, created.rule], ["Office", "vault", 1, { frequency: "daily", hour: 2, minute: 0 }]);

  // Editing starts checked, and an unchanged save sends the saved values.
  await open("scheme=dark&edit=1");
  await cdp.waitFor(`${modal}.innerText.includes("1 app has no folders")`, "folder lists read");
  now = await read();
  assert.deepEqual([now.states, now.progress, now.primary, now.disabled, now.edited], [["checked", "checked", "checked", "checked"], "Everything checked", "Save changes", false, 0]);
  assert.match(now.inPolicy, /VM vm-gone \(removed\)/);
  assert.match(now.inPolicy, /Keep running, 1 of 2 folders/);
  await click(`${modal}.querySelectorAll(".bp-expand")[0]`);
  await click(`${modal}.querySelectorAll(".bp-expand")[1]`);
  now = await read();
  assert.match(now.inPolicy, /Settings only\. No folder data will be backed up\./);
  assert.equal(await cdp.eval(`${modal}.innerText.split("Select shared folders explicitly").length - 1`), 1, "shared notes are shown once");
  assert.deepEqual(await contrast(), [], "dark contrast");
  await screenshot("edit-dark");
  await click(`${modal}.querySelector('[aria-label="Remove guest-1"]')`);
  await click(`${modal}.querySelector(".bp-add")`);
  now = await read();
  assert.equal(now.edited, 1);
  assert.match(now.totals, /1 added, 1 removed/);
  await click(button("1 added, 1 removed"));
  await cdp.waitFor(`${modal}.querySelectorAll(".bp-changes li").length === 2`, "changes listed");
  await screenshot("changes-dark");
  await click(`${modal}.querySelector('.bp-changes button')`);
  assert.ok(await cdp.eval(`${modal}.querySelector(".bp-changes button") === document.activeElement`), "focus moves to the next Undo");
  await click(`${modal}.querySelector('.bp-changes button')`);
  now = await read();
  assert.deepEqual([now.edited, now.focus], [0, "Workloads"], "undoing every change clears Edited and returns to the step");
  for (const field of ['input[aria-label="Host"]', '.bp-tools input[type="radio"]:checked', '.bp-tools input[type="checkbox"]', '.bp-settings input[type="checkbox"]']) {
    await cdp.eval(`${modal}.querySelector(${JSON.stringify(field)}).focus()`);
    await key("Enter", 13);
    assert.ok(!(await cdp.eval("window.lastPolicySave")), `Enter in ${field} does not save`);
  }
  await click(button("Save changes"));
  await cdp.waitFor("window.lastPolicySave", "unchanged policy sent");
  const { request_id: _, ...body } = await cdp.eval("window.lastPolicySave.body");
  assert.deepEqual({ ...body, vm_ids: [...body.vm_ids].sort() }, {
    expected_revision: 4, schedule_id: "sched", name: "Nightly", enabled: true, paused: false, repository_id: "vault", capture_mode: "auto", time_zone: "Australia/Sydney",
    rule: { frequency: "daily", hour: 2, minute: 0 }, vm_ids: ["vm-1", "vm-2", "vm-gone"], retention: { keep_latest: 7, keep_days: 0 }, limits: { max_concurrent: 8 },
    apps: [{ app_id: "app-0", folders: { config: true, media: false }, capture_mode: "crash" }, { app_id: "app-1", folders: { config: false }, capture_mode: "stopped" }],
  });

  // Focus stays with a row that a refresh moves to another host, and with one whose focused button goes away.
  await open("scheme=light&edit=1");
  const focusedRow = () => cdp.eval(`document.activeElement?.closest("[data-key]")?.dataset.key`);
  await cdp.eval(`${modal}.querySelector('[data-key="vm:vm-0"] [data-main]').focus()`);
  await cdp.eval("window.movePolicyVM()");
  await cdp.waitFor(`${modal}.querySelector('[data-key="vm:vm-0"]').parentElement.getAttribute("aria-label") !== ${JSON.stringify(await cdp.eval(`${modal}.querySelector(".bp-group").getAttribute("aria-label")`))}`, "the VM moves to another host");
  assert.equal(await focusedRow(), "vm:vm-0");
  await cdp.eval("window.failFolders = true");
  await type("Search by name, host or tag", "service-2");
  await click(`${modal}.querySelector('[data-key="app:app-2"] .bp-add')`);
  await click(`${modal}.querySelector('[data-key="app:app-2"] .bp-expand')`);
  await cdp.waitFor(button("Try again"), "the failed read can be tried again");
  await cdp.eval(`window.failFolders = false; ${button("Try again")}.focus()`);
  await click(button("Try again"));
  assert.equal(await focusedRow(), "app:app-2");

  // One small host, and a phone-sized window with the rail on top and the lists stacked.
  await open("scheme=light&edit=1&hosts=1");
  assert.equal((await read()).total, 2);
  await screenshot("one-host-light");
  for (const scheme of ["light", "dark"]) {
    await open(`scheme=${scheme}`, 400, 800);
    now = await read();
    assert.deepEqual(now.overflow, [0, 0, 0], "nothing spills out on a narrow screen");
    assert.ok(await cdp.eval(`(() => { const m = ${modal}, [a, b] = m.querySelectorAll(".bp-pane"), rail = m.querySelector(".bp-rail"); return a.getBoundingClientRect().bottom <= b.getBoundingClientRect().top && rail.getBoundingClientRect().bottom <= m.querySelector(".bp-section").getBoundingClientRect().top; })()`));
    assert.deepEqual(await contrast(), [], `${scheme} contrast on a narrow screen`);
    await screenshot(`mobile-${scheme}`);
  }
  console.log(`controller-browser.mjs: backup policy editor passed with 540 simulated workloads on 120 hosts (slowest action ${Math.round(slowest)} ms)`);
}

// Text inside an element that falls short of 4.5:1 against the surface it is painted on.
const lowContrast = (cdp, root) => cdp.eval(`(() => {
  const canvas = Object.assign(document.createElement("canvas"), { width: 1, height: 1 }).getContext("2d", { willReadFrequently: true });
  const paint = colours => { canvas.clearRect(0, 0, 1, 1); for (const c of colours) { canvas.fillStyle = c; canvas.fillRect(0, 0, 1, 1); } return [...canvas.getImageData(0, 0, 1, 1).data].slice(0, 3); };
  const light = c => c.map(x => x / 255).map(x => x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4).reduce((n, x, i) => n + x * [0.2126, 0.7152, 0.0722][i], 0);
  return [...${root}.querySelectorAll("*")].flatMap(el => {
    if (![...el.childNodes].some(n => n.nodeType === 3 && n.textContent.trim()) || el.closest(":disabled, [data-disabled], .rw-sr")) return [];
    const under = [];
    for (let up = el; up; up = up.parentElement) under.unshift(getComputedStyle(up).backgroundColor);
    const [a, b] = [paint(under), paint([...under, getComputedStyle(el).color])].map(light);
    const ratio = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
    return ratio < 4.5 ? [[el.textContent.slice(0, 40), Math.round(ratio * 100) / 100]] : [];
  });
})()`);

// The Hosts & cluster page over the made-up clusters in fixtures/hosts-page.ts.
async function runHostsPage(cdp, baseURL) {
  const pageErrors = [];
  cdp.listeners.set("Runtime.exceptionThrown", [params => {
    pageErrors.push(params.exceptionDetails?.exception?.description || params.exceptionDetails?.text);
  }]);
  const open = async (kind, { scheme = "light", width = 1440, height = 1000, hash = "#/hosts?cluster=c-1" } = {}) => {
    await cdp.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: width < 600 });
    await cdp.send("Page.navigate", { url: "about:blank" });
    await cdp.send("Page.navigate", { url: `${baseURL}/?scenario=hosts&case=${kind}&scheme=${scheme}${hash}` });
    await cdp.waitFor('document.querySelector(".hosts-row") && window.qaRequests?.some(request => request.endsWith("/members"))', `hosts page: ${kind}`);
    await cdp.eval("new Promise(resolve => setTimeout(resolve, 150))");
  };
  const button = (text, root = "document") => `[...${root}.querySelectorAll("button")].find(b => b.innerText.trim().startsWith(${JSON.stringify(text)}))`;
  const row = name => `[...document.querySelectorAll(".hosts-row-wrap")].find(r => r.querySelector(".hosts-name").innerText === ${JSON.stringify(name)})`;
  const click = expression => cdp.eval(`${expression}.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }))`);
  const text = expression => cdp.eval(`${expression}.innerText.replace(/\\s+/g, " ").trim()`);
  const drawer = 'document.querySelector(".nex-host-drawer [role=dialog]")';
  const updates = 'document.querySelector(".hosts-updates [role=dialog]")';
  const dialog = title => `[...document.querySelectorAll(".mantine-Modal-content")].find(d => d.innerText.includes(${JSON.stringify(title)}))`;
  const closed = expression => cdp.eval(`new Promise(resolve => setTimeout(() => resolve(!(${expression})), 200))`);
  const totals = () => cdp.eval('[...document.querySelectorAll(".hosts-totals > div")].map(d => d.querySelector("dd").innerText + " | " + d.querySelector("dt").innerText)');
  const screenshot = async name => {
    if (!writeScreenshots) return;
    mkdirSync(screenshotDir, { recursive: true });
    await cdp.eval("new Promise(resolve => setTimeout(resolve, 350))"); // the drawer slides in
    const shot = await cdp.send("Page.captureScreenshot", { format: "png" });
    writeFileSync(path.join(screenshotDir, `hosts-${name}.png`), Buffer.from(shot.data, "base64"));
  };

  await open("stale-apps");
  assert.match(await text(row("node1")), /Apps unknown/);
  assert.match((await totals()).at(-1), /^Unknown [|] apps and VMs running/);
  await screenshot("stale-apps");

  await open("many", { hash: "#/hosts?cluster=c-1&drawer=n-1&drawerKind=host&drawerTab=updates" });
  await cdp.waitFor(`${drawer}?.innerText.includes("Host update channel")`, "the host inspector shows its channel");
  const applyChannel = button("Apply channel", drawer);
  await cdp.eval(`[...${drawer}.querySelectorAll("label")].find(l => l.innerText === "Development").click()`);
  await cdp.waitFor(`!${applyChannel}.disabled`, "a new channel is selected");
  await cdp.eval("window.changeImageReport('lost')");
  await cdp.waitFor(`${row("node1")}.innerText.includes("Unknown")`, "the host lost its image report");
  assert.ok(await cdp.eval(`!${applyChannel} || ${applyChannel}.disabled`), "the inspector cannot reset a missing source");

  // Totals count the hosts with readings; one host is silent, and two storages share a filesystem.
  await open("many");
  assert.equal(await text('document.querySelector(".hosts-panel h2")'), "Example cluster");
  assert.deepEqual(await totals(), [
    "3 of 4 | hosts online",
    "50 cores | free of 64 on 3 hosts",
    "284 GiB | memory free of 378 GiB on 3 hosts",
    "9.0 TiB | local disk free of 11 TiB on 3 hosts",
    "12 of 16 | apps and VMs running, 1 unknown",
  ]);
  assert.equal(await text('document.querySelector(".hosts-status")'), "node4 is not reporting node3 is in maintenance");
  assert.match(await text(row("node2")), /^node2 Member 61% Processor 86% Memory 78% Local disk .*\+1 Nex Core 1\.4\.0 Update available$/);
  assert.match(await text(row("node3")), /Maintenance .*Staged .*Exit maintenance$/);
  const silent = await text(row("node4"));
  assert.match(silent, /Not reporting, last seen 14 min ago/);
  assert.doesNotMatch(silent, /%|offline|stopped/i, "a silent host has no readings and is never called stopped");
  assert.equal(await cdp.eval(`${row("node4")}.querySelector(".hosts-logo").title`), "backup, state unknown");
  assert.equal(await cdp.eval(`${row("node3")}.querySelector('.hosts-logo[title="spare, stopped"]').matches("[data-idle]")`), true);

  // The row and its name open the host drawer; its own controls do not.
  await click(`${row("node2")}.querySelector(".hosts-ring")`);
  await cdp.waitFor(drawer, "a click on the row opens the host drawer");
  assert.match(await cdp.eval("location.hash"), /drawer=n-2&drawerKind=host/);
  await open("many");
  await click('document.querySelector(\'[aria-label="More actions for node2"]\')');
  const menuItem = label => `[...document.querySelectorAll("[role=menuitem]")].find(i => i.innerText.trim() === ${JSON.stringify(label)})`;
  await cdp.waitFor(menuItem("Reboot…"), "row menu opens");
  await click(menuItem("Reboot…"));
  await cdp.waitFor(dialog("Reboot node2?"), "the menu's own action opens");
  assert.ok(await closed(drawer), "a menu click does not also open the host drawer");
  await open("many");
  await click(`${row("node3")}.querySelector(".hosts-tools")`);
  await click(button("Exit maintenance"));
  await cdp.waitFor(dialog("Take node3 out of maintenance?"), "the strip keeps its button");
  assert.ok(await closed(drawer), "nor do the controls around the row");
  await open("many");
  await cdp.eval(`${row("node1")}.querySelector(".hosts-name").focus()`);
  await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
  await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
  await cdp.waitFor(drawer, "the host name opens the drawer from the keyboard");

  // Cluster settings.
  await open("many");
  await click(button("Cluster settings"));
  await cdp.waitFor(menuItem("Members & authority…"), "cluster settings menu opens");
  assert.deepEqual(
    await cdp.eval('[...document.querySelectorAll("[role=menuitem]")].map(i => i.innerText.replace(/\\s+/g, " ").trim())'),
    ["Members & authority…", "High availability… 1 waiting", "Rename cluster…", "Move cluster to site…", "Remove cluster…"],
  );
  await click(menuItem("Members & authority…"));
  await cdp.waitFor('location.hash.includes("drawer=c-1&drawerKind=cluster") && location.hash.includes("drawerTab=members")', "members open in the cluster drawer");

  // Updates: one entry per host, and a channel changes only after it is confirmed.
  await open("many");
  assert.equal(await text(button("Updates")), "Updates 2 waiting");
  await click(button("Updates"));
  await cdp.waitFor(`${updates}?.innerText.includes("Start rolling update")`, "updates drawer opens");
  assert.deepEqual(await cdp.eval(`[...${updates}.querySelectorAll(".hosts-update .hosts-tone")].map(t => t.innerText)`), ["Up to date", "Update available", "Staged", "Unknown"]);
  const channel = (host, name) => `[...document.querySelector('[aria-label="Release channel for ${host}"]').querySelectorAll("label")].find(l => l.innerText === "${name}")`;
  const pick = (host, name) => cdp.eval(`${channel(host, name)}.click()`);
  await pick("node2", "Development");
  await cdp.waitFor(dialog("Change release channel"), "a channel change asks first");
  assert.match(await text(dialog("Change release channel")), /Move node2 from Stable to Development\? Cancel Change channel$/);
  await click(button("Cancel", dialog("Change release channel")));
  assert.ok(await closed(dialog("Change release channel")));
  assert.equal(await cdp.eval("window.lastHostsRequest"), undefined, "Cancel sends nothing");
  assert.equal(await cdp.eval(`document.querySelector('[aria-label="Release channel for node2"] input:checked').value`), "stable");
  await pick("node1", "Stable");
  await cdp.waitFor(dialog("Change release channel"), "leaving another channel asks too");
  assert.match(await text(dialog("Change release channel")), /from Lab to Stable\? You can't choose Lab here again after this change\./);
  await screenshot("channel-light");
  await click(button("Change channel", dialog("Change release channel")));
  await cdp.waitFor("window.lastHostsRequest", "the confirmed change is sent");
  const { path: requestPath, body } = await cdp.eval("window.lastHostsRequest");
  assert.deepEqual([requestPath, body.channel, Boolean(body.request_id)], ["hosts/n-1/updates/settings", "stable", true]);
  assert.equal(body.base_url, "https://updates.example.com", "changing channels preserves the custom server");
  assert.ok(await closed(dialog("Change release channel")));
  assert.ok(await cdp.eval(`Boolean(${updates})`), "the Updates drawer stays open");

  // A request that fails is sent again with the same ID, so Nex Core never runs it twice.
  const lastRequest = () => cdp.eval("window.lastHostsRequest");
  const sent = async (send, message) => {
    await cdp.eval("window.lastHostsRequest = undefined");
    await send();
    await cdp.waitFor("window.lastHostsRequest", message);
    return lastRequest();
  };
  const retried = async send => {
    await cdp.eval('window.failHostsRequest = "The request timed out."');
    const first = await sent(send, "the request is sent");
    await cdp.eval("new Promise(resolve => setTimeout(resolve, 200))");
    const second = await sent(send, "the request is sent again");
    assert.deepEqual(second, first, "a retry repeats the same request");
    await cdp.eval("new Promise(resolve => setTimeout(resolve, 200))");
    return second;
  };
  const changeChannel = async () => {
    await pick("node2", "Development");
    await cdp.waitFor(dialog("Change release channel"), "a channel change asks first");
    await click(button("Change channel", dialog("Change release channel")));
  };
  const channelRequest = await retried(changeChannel);
  assert.deepEqual([channelRequest.path, channelRequest.body.channel], ["hosts/n-2/updates/settings", "dev"]);
  assert.notEqual((await sent(changeChannel, "a new change")).body.request_id, channelRequest.body.request_id, "a new change has a new ID");

  // A fresh heartbeat can lose its image report while confirmation is open.
  await pick("node1", "Stable");
  const change = dialog("Change release channel");
  await cdp.waitFor(change, "leaving Lab asks first");
  await cdp.eval("window.lastHostsRequest = undefined; window.changeImageReport('changed')");
  await cdp.waitFor(`${change}.innerText.includes("The update source changed")`, "a new server requires a new confirmation");
  assert.ok(await cdp.eval(`${button("Change channel", change)}.disabled`));
  await cdp.eval("window.changeImageReport('lost')");
  await cdp.waitFor(`${updates}.querySelector(".hosts-update .hosts-tone").innerText === "Unknown"`, "the image report has gone");
  assert.ok(await cdp.eval(`${button("Change channel", change)}.disabled`), "a missing report blocks confirmation");
  await cdp.eval(`${change}.querySelector("form").requestSubmit()`);
  assert.equal(await cdp.eval("window.lastHostsRequest"), undefined, "the custom server is never cleared");

  // A rolling update, from its start to pause and abort.
  await open("many");
  await click(button("Updates"));
  await cdp.waitFor(`${updates}?.innerText.includes("Start rolling update")`, "updates drawer opens");
  await cdp.eval(`${updates}.querySelector('input[placeholder*="sequence"]').focus()`);
  await cdp.send("Input.insertText", { text: "105" });
  await cdp.waitFor(`!${button("Start rolling update", updates)}.disabled`, "a target release allows the start");
  await click(button("Start rolling update", updates));
  await cdp.waitFor(dialog("Start rolling cluster update?"), "the start asks first");
  const started = await sent(() => click(button("Start update", dialog("Start rolling cluster update?"))), "the start is sent");
  assert.deepEqual(
    [started.path, { ...started.body, request_id: Boolean(started.body.request_id) }],
    ["clusters/c-1/updates/rollouts", { sequence: 105, running_vms: "evacuate", request_id: true }],
  );

  await open("rollout");
  assert.match(await text('document.querySelector(".hosts-status")'), /Rolling update running, 1 of 4 hosts done/);
  await click(button("Updates"));
  await cdp.waitFor(`${updates}?.innerText.includes("Updating hosts")`, "the running rollout is shown");
  const control = "clusters/c-1/updates/rollouts/r-1/control";
  const paused = await retried(() => click(button("Pause", updates)));
  assert.deepEqual([paused.path, paused.body.action], [control, "pause"]);
  await click(button("Abort…", updates));
  const abort = dialog("Abort cluster update on Example cluster?");
  await cdp.waitFor(abort, "abort asks first");
  assert.equal(await cdp.eval(`${button("Abort update", abort)}.disabled`), true, "abort needs the cluster's name");
  await cdp.eval(`${abort}.querySelector("input").focus()`);
  await cdp.send("Input.insertText", { text: "Example cluster" });
  await cdp.waitFor(`!${button("Abort update", abort)}.disabled`, "the name allows the abort");
  const aborted = await sent(() => click(button("Abort update", abort)), "the abort is sent");
  assert.deepEqual([aborted.path, aborted.body.action], [control, "abort"]);
  assert.notEqual(aborted.body.request_id, paused.body.request_id);

  // Real pointer and key presses: focus goes back to what opened a dialog, and Escape closes one thing at a time.
  // A busy runner can still be sliding a drawer in after any fixed wait, and a press at a moving button misses it.
  const settled = () => cdp.eval("Promise.allSettled(document.getAnimations().filter(a => a.effect.getComputedTiming().endTime !== Infinity).map(a => a.finished)).then(() => true)");
  const press = async (expression) => {
    await cdp.eval(`${expression}.scrollIntoView({ block: "center" })`);
    await settled();
    const { x, y } = await cdp.eval(`(() => { const r = ${expression}.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`);
    await cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
    await cdp.send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", clickCount: 1 });
    await cdp.send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", clickCount: 1 });
  };
  const escape = async () => {
    await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    await cdp.eval("new Promise(resolve => setTimeout(resolve, 400))");
  };
  const focused = () => cdp.eval('(document.activeElement.getAttribute("aria-label") || document.activeElement.innerText || document.activeElement.tagName).replace(/\\s+/g, " ").trim()');
  await open("many");
  await press(button("Updates"));
  await cdp.waitFor(`${updates}?.innerText.includes("Reboot into update…")`, "updates drawer opens");
  assert.equal(await cdp.eval(`Boolean(${updates}.querySelector('button[aria-label="Close"]'))`), true, "its close button has a name");
  await press(button("Reboot into update…", updates));
  await cdp.waitFor(dialog("Reboot node3 into staged update?"), "the reboot asks first");
  await cdp.eval("new Promise(resolve => setTimeout(resolve, 400))");
  await escape();
  assert.equal(await cdp.eval(`Boolean(${dialog("Reboot node3 into staged update?")})`), false, "the first Escape closes the confirmation");
  assert.equal(await cdp.eval(`Boolean(${updates})`), true, "and leaves the drawer open");
  assert.equal(await focused(), "Reboot into update…");
  await escape();
  assert.equal(await cdp.eval(`Boolean(${updates})`), false, "the second Escape closes the drawer");
  assert.equal(await focused(), "Updates 2 waiting");
  await press(button("Exit maintenance"));
  await cdp.waitFor(dialog("Take node3 out of maintenance?"), "leaving maintenance asks first");
  await cdp.eval("new Promise(resolve => setTimeout(resolve, 400))");
  await press(button("Exit maintenance", dialog("Take node3 out of maintenance?")));
  await cdp.waitFor(`!${dialog("Take node3 out of maintenance?")}`, "the change is sent");
  await cdp.waitFor('document.activeElement !== document.body', "focus is not lost");
  assert.equal(await focused(), "Exit maintenance");
  await cdp.eval('document.activeElement.closest(".hosts-row-notice").style.display = "none"; document.activeElement.disabled = true; new Promise(resolve => setTimeout(resolve, 100))');
  assert.equal(await focused(), "node3", "a control that goes hands focus to its row");
  await press(`${row("node2")}.querySelector(".hosts-ring")`);
  await cdp.waitFor(drawer, "a click on the row opens the host drawer");
  await cdp.eval("new Promise(resolve => setTimeout(resolve, 400))");
  await escape();
  assert.equal(await cdp.eval(`Boolean(${drawer})`), false);
  assert.equal(await focused(), "node2", "closing the host drawer returns to its row");

  // Menus stay inside the window, whichever row they open from.
  for (const [width, height] of [[1366, 768], [400, 800], [1024, 420]]) {
    await open("many", { width, height });
    for (const opener of ["More actions for node1", "More actions for node4"]) {
      const target = `document.querySelector('[aria-label="${opener}"]')`;
      await cdp.eval(`${target}.scrollIntoView({ block: "center" })`);
      await click(target);
      await cdp.waitFor(menuItem("Revoke access…"), "row menu opens");
      await cdp.eval("new Promise(resolve => setTimeout(resolve, 250))");
      assert.deepEqual(await cdp.eval(`(() => {
        const menu = document.querySelector("[role=menu]"), box = menu.getBoundingClientRect();
        ${menuItem("Revoke access…")}.scrollIntoView({ block: "nearest" });
        const last = ${menuItem("Revoke access…")}.getBoundingClientRect();
        return [box.top >= 0, box.left >= 0, box.bottom <= innerHeight, box.right <= innerWidth, last.bottom <= box.bottom + 1];
      })()`), [true, true, true, true, true], `${opener} at ${width}x${height}`);
      if (width === 1366) await screenshot(`menu-${opener.at(-1)}-light`);
      await click(target);
      await cdp.waitFor('!document.querySelector("[role=menu]")', "row menu closes");
    }
  }

  // A search that finds nothing says when the filter is also hiding hosts.
  const search = async words => {
    await cdp.eval('document.querySelector(\'input[placeholder^="Search hosts"]\').focus()');
    await cdp.send("Input.insertText", { text: words });
  };
  await open("many");
  await search("node1");
  await cdp.waitFor('document.querySelectorAll(".hosts-row").length === 1', "search narrows the rows");
  await cdp.eval('[...document.querySelectorAll(".hosts-filter label")].find(l => l.innerText.startsWith("Attention")).click()');
  await cdp.waitFor('document.querySelector(".hosts-panel").innerText.includes(\'No hosts match "node1" with the Attention filter on\')', "the filter is named");
  await click(button("Show all hosts"));
  await cdp.waitFor('document.querySelectorAll(".hosts-row").length === 1', "and can be cleared there");
  await search("zz");
  await cdp.waitFor('document.querySelector(".hosts-panel").innerText.includes(\'No hosts match "node1zz"\')', "no match");
  assert.doesNotMatch(await text('document.querySelector(".hosts-panel")'), /filter on/);

  // Membership that cannot be read, a nearly full host and a revoked one.
  await open("unread");
  await cdp.waitFor(`${row("node1")}.innerText.includes("Membership unknown")`, "a failed read is not a healthy host");
  assert.equal(await cdp.eval(`${row("node2")}.querySelector('[data-kind="memory"] .nex-icon').getAttribute("aria-label")`), "Very high");
  assert.equal(await cdp.eval(`${row("node2")}.querySelector('[data-kind="disk"] .nex-icon').getAttribute("aria-label")`), "High");
  assert.match(await text(row("node4")), /^node4 .*Revoked/);
  assert.doesNotMatch(await text(row("node4")), /Not reporting|%/);

  await open("paused");
  assert.match(await text('document.querySelector(".hosts-status")'), /Rolling update paused, 1 of 4 hosts done/);
  await click(button("Updates"));
  await cdp.waitFor(`${updates}?.innerText.includes("node3 did not pass its health check on 1.5.0.")`, "a paused rollout says why");
  assert.deepEqual(await cdp.eval(`["Pause", "Resume", "Abort…"].map(label => [...${updates}.querySelectorAll("button")].find(b => b.innerText.trim() === label).disabled)`), [true, false, false]);

  // Without permission nothing can be changed, and the page says so.
  await open("denied");
  assert.equal(await cdp.eval(`Boolean(${button("Add host")})`), false);
  await click(button("Updates"));
  await cdp.waitFor(`${updates}?.innerText.includes("You don't have permission to roll out host updates.")`, "rollout refusal");
  assert.equal(await cdp.eval(`[...${updates}.querySelectorAll(".hosts-update button, .hosts-update input")].every(control => control.disabled)`), true);

  await open("silent-master");
  assert.equal(await text('document.querySelector(".hosts-status")'), "node1, the cluster master, is not reporting");
  assert.match(await text(row("node2")), /^node2 Membership unknown /, "a reporting host whose membership is unknown does not look healthy");
  assert.match(await text('document.querySelector(".hosts-warning")'), /^Open Members & authority to inspect surviving replicas or promote a member\. Members & authority$/);

  // All clusters: names on every row, and no cluster to update or set up.
  await open("all", { hash: "#/hosts?cluster=*" });
  assert.equal(await text('document.querySelector(".hosts-panel h2")'), "All clusters");
  assert.match(await text(row("node5")), /^node5 Master, Second cluster 12% Processor 30% Memory - No reading Local disk/);
  assert.deepEqual(await cdp.eval(`[${button("Updates")}.disabled, ${button("Cluster settings")}.disabled]`), [true, true]);

  // Nothing typed, opened or answered late for one cluster shows on the next.
  await open("all");
  await click(button("Updates"));
  await cdp.waitFor(`${updates}?.innerText.includes("Start rolling update")`, "updates drawer opens");
  await cdp.eval(`${updates}.querySelector('input[placeholder*="sequence"]').focus()`);
  await cdp.send("Input.insertText", { text: "105" });
  await cdp.waitFor(`!${button("Check readiness", updates)}.disabled`, "a target release allows the check");
  await cdp.eval("window.heldHostsAnswer = new Promise(resolve => { window.answerHosts = resolve; }); true");
  await sent(() => click(button("Check readiness", updates)), "the check is sent");
  await cdp.eval('location.hash = "#/hosts?cluster=c-2"');
  await cdp.waitFor('document.querySelector(".hosts-panel h2").innerText === "Second cluster"', "the other cluster is shown");
  await cdp.waitFor(`!${updates}`, "the drawer closes with its cluster");
  await click(button("Updates"));
  await cdp.waitFor(`${updates}?.innerText.includes("Start rolling update")`, "updates drawer opens again");
  await cdp.eval("window.answerHosts(); new Promise(resolve => setTimeout(resolve, 300))");
  assert.doesNotMatch(await text(updates), /Rollout task/, "the first cluster's answer is not shown here");
  assert.equal(await cdp.eval(`${updates}.querySelector('input[placeholder*="sequence"]').value`), "");

  // A request that failed on one cluster is retried as the same request after another cluster's.
  await open("all");
  const show = async (cluster, name) => {
    await cdp.eval(`location.hash = "#/hosts?cluster=${cluster}"`);
    await cdp.waitFor(`document.querySelector(".hosts-panel h2").innerText === "${name}"`, `${name} is shown`);
  };
  const check = async (cluster, name) => {
    await show(cluster, name);
    await click(button("Updates"));
    await cdp.waitFor(`${updates}?.innerText.includes("Start rolling update")`, "updates drawer opens");
    await cdp.eval(`${updates}.querySelector('input[placeholder*="sequence"]').focus()`);
    await cdp.send("Input.insertText", { text: "105" });
    await cdp.waitFor(`!${button("Check readiness", updates)}.disabled`, "a target release allows the check");
    return sent(() => click(button("Check readiness", updates)), "the check is sent");
  };
  await cdp.eval('window.failHostsRequest = "The request timed out."');
  const failed = await check("c-1", "Example cluster");
  const other = await check("c-2", "Second cluster");
  assert.notEqual(other.body.request_id, failed.body.request_id);
  assert.deepEqual(await check("c-1", "Example cluster"), failed, "the first cluster's request keeps its identity");

  // The rename dialog closes with its cluster and stays closed on return.
  await open("all");
  const rename = 'Array.from(document.querySelectorAll("[role=dialog]")).find(d => d.innerText.includes("Rename"))';
  await click(button("Cluster settings"));
  const renameItem = 'Array.from(document.querySelectorAll("[role=menuitem]")).find(i => i.textContent.trim() === "Rename cluster…")';
  await cdp.waitFor(`${renameItem} && !${renameItem}.disabled`, "rename is offered");
  await cdp.eval(`${renameItem}.click()`);
  await cdp.waitFor(rename, "the rename dialog opens");
  await show("c-2", "Second cluster");
  await cdp.waitFor(`!${rename}`, "the rename dialog closes with its cluster");
  await show("c-1", "Example cluster");
  await cdp.eval("new Promise(resolve => setTimeout(resolve, 400))");
  assert.equal(await cdp.eval(`Boolean(${rename})`), false, "and does not open again by itself");

  await open("one");
  assert.equal(await cdp.eval('document.querySelector(".hosts-filter") || document.querySelector(".hosts-status")'), null, "one healthy host needs neither a filter nor a status line");

  // Readable and inside the window at every width, in both themes.
  for (const scheme of ["light", "dark"]) {
    for (const width of [1440, 1024, 400]) {
      for (const kind of ["one", "many"]) {
        await open(kind, { scheme, width });
        const label = `${kind}, ${scheme}, ${width}px`;
        assert.deepEqual(await lowContrast(cdp, 'document.querySelector(".hosts-page")'), [], `${label}: text contrast`);
        assert.deepEqual(await cdp.eval(`(() => {
          const limit = document.querySelector(".hosts-panel").getBoundingClientRect().right;
          const spill = [...document.querySelectorAll(".hosts-panel *")].filter(e => e.getBoundingClientRect().right > limit + 1).length;
          const overlap = [...document.querySelectorAll(".hosts-more")].filter(more => {
            const a = more.getBoundingClientRect(), b = more.closest(".hosts-row").querySelector(".hosts-core").getBoundingClientRect();
            return a.right > b.left && a.left < b.right && a.bottom > b.top && a.top < b.bottom;
          }).length;
          return [document.documentElement.scrollWidth > innerWidth, spill, overlap];
        })()`), [false, 0, 0], `${label}: nothing spills or overlaps`);
        await screenshot(`${kind}-${scheme}-${width}`);
      }
    }
    for (const [kind, hash] of [["unread"], ["silent-master"], ["all", "#/hosts?cluster=*"]]) {
      await open(kind, { scheme, hash });
      assert.deepEqual(await lowContrast(cdp, 'document.querySelector(".hosts-page")'), [], `${kind}, ${scheme}: text contrast`);
      await screenshot(`${kind}-${scheme}`);
    }
    await open("denied", { scheme });
    await click(button("Updates"));
    await cdp.waitFor(`${updates}?.innerText.includes("Release channel")`, "updates drawer opens");
    await screenshot(`denied-${scheme}`);
    await open("paused", { scheme });
    await click(button("Updates"));
    await cdp.waitFor(`${updates}?.innerText.includes("Update every host")`, "updates drawer opens");
    assert.deepEqual(await lowContrast(cdp, updates), [], `updates drawer, ${scheme}: text contrast`);
    await screenshot(`updates-${scheme}`);
  }
  assert.deepEqual(pageErrors, []);
  console.log("controller-browser.mjs: hosts page passed (totals, rows, updates, channel confirmation, settings, widths and contrast)");
}

async function main() {
  const chromeBin = discoverChromium();
  const bundle = await buildHarnessBundle();
  const { server, baseURL } = await startStaticServer(bundle);
  if (process.argv.includes("--serve")) {
    console.log(`Serving the simulated console at ${baseURL}/?scenario=hosts#/hosts?cluster=c-1`);
    return;
  }
  const { cdp, cleanup } = await launchBrowser(chromeBin);

  try {
    const combinations = [
      { name: "desktop-light", scheme: "light", width: 1440, height: 900, mobile: false },
      { name: "desktop-dark", scheme: "dark", width: 1440, height: 900, mobile: false },
      { name: "mobile-light", scheme: "light", width: 400, height: 800, mobile: true },
      { name: "mobile-dark", scheme: "dark", width: 400, height: 800, mobile: true },
    ];
    for (const combo of combinations) {
      await runCombination(cdp, baseURL, combo);
    }
    await runOverviewExpiry(cdp, baseURL);
    await runClusterCard(cdp, baseURL);
    await runRoutes(cdp, baseURL);
    await runMoveRecovery(cdp, baseURL);
    await runMovePreview(cdp, baseURL);
    await runAppFiles(cdp, baseURL);
    await runWorkloads(cdp, baseURL);
    await runHostConsoleTab(cdp, baseURL);
    await runConsoleTelemetry(cdp, baseURL);
    await runHostDrawerCleanup(cdp, baseURL);
    await runVMDisks(cdp, baseURL);
    await runSharedNetwork(cdp, baseURL);
    await runComposePreview(cdp, baseURL);
    await runPolicyEditor(cdp, baseURL);
    await runHostsPage(cdp, baseURL);
    if (writeScreenshots) {
      console.log(`controller-browser.mjs: screenshots written to ${screenshotDir}`);
    }
    console.log("controller-browser.mjs: all 4 combinations passed");
  } finally {
    await cleanup();
    server.close();
  }
}

await main();
