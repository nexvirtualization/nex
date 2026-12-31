// SPDX-License-Identifier: AGPL-3.0-only
// Dev-only 120-host scale fixture for exercising collapse-by-default, hide-empty-hosts,
// filtering, sorting, sticky headers, and scroll performance.
// Never bundled into production builds (__NEX_DEV__ is false in `npm run build`).
import { appStack, type AppStatus, type AppsReport, type HostUsage } from "../../../apps-model";
import type { VM } from "../../../managed";
import type { Cluster, Host, Operation } from "../../../types";

export type ScaleFixtureData = {
  cluster: Cluster;
  hosts: Host[];
  vms: VM[];
  operations: Operation[];
  appsReport: AppsReport;
  appsUsage: Record<string, HostUsage>;
  protection: {
    cluster_id: string;
    vms: Record<string, { result: string; time?: string }>;
    apps: Record<string, { result: string; time?: string }>;
  };
};

const TAG_POOL = [
  ["prod", "web"],
  ["prod", "database"],
  ["staging", "web"],
  ["infra"],
  ["media"],
  ["prod", "api"],
  [],
];

export function buildScaleFixture(now = Date.now()): ScaleFixtureData {
  const clusterID = "scale-cluster-1";
  const hostCount = 120;
  const GiB = 1024 ** 3;
  const isoNow = new Date(now).toISOString();
  const isoValidUntil = new Date(now + 5 * 60_000).toISOString();
  const isoStale4m = new Date(now - 4 * 60_000).toISOString();
  const isoStale22m = new Date(now - 22 * 60_000).toISOString();

  const hosts: Host[] = [];
  const vms: VM[] = [];
  const operations: Operation[] = [];
  const apps: AppStatus[] = [];
  const appsUsage: Record<string, HostUsage> = {};
  const protectionVMs: Record<string, { result: string; time?: string }> = {};
  const protectionApps: Record<string, { result: string; time?: string }> = {};

  const cluster: Cluster = {
    id: clusterID,
    site_id: "scale-site-1",
    name: "scale-lab",
    master_host_id: "scale-host-1",
  };

  // Roughly 70% empty (84 empty hosts, 36 populated hosts).
  // Stale hosts: node15, node42, node78, node105.
  const staleHostNums = new Set([15, 42, 78, 105]);
  // High-RAM (85-97%) hosts: node3, node7, node12, node24, node31, node50, node88.
  const highRamRatios: Record<number, number> = {
    3: 0.87,
    7: 0.92,
    12: 0.96,
    24: 0.89,
    31: 0.94,
    50: 0.97,
    88: 0.86,
  };

  let vmSeq = 0;
  let appSeq = 0;

  for (let i = 1; i <= hostCount; i++) {
    const hostID = `scale-host-${i}`;
    const isStale = staleHostNums.has(i);
    const totalMem = (i % 3 === 0 ? 256 : i % 2 === 0 ? 128 : 64) * GiB;
    const ramRatio = highRamRatios[i] ?? (0.08 + ((i * 17) % 58) / 100);
    const usedMem = Math.round(totalMem * ramRatio);
    const cpuPct = Number(((i * 13.7) % 74 + 1.2).toFixed(1));

    hosts.push({
      id: hostID,
      cluster_id: clusterID,
      hostname: `node${i}`,
      connection: isStale ? "stale" : "fresh",
      revoked: false,
      last_seen: isStale ? (i % 2 === 0 ? isoStale22m : isoStale4m) : isoNow,
      capabilities: [],
      inventory: {
        observed_at: isStale ? (i % 2 === 0 ? isoStale22m : isoStale4m) : isoNow,
        hostname: `node${i}`,
        cpu_model: "EPYC 7543",
        cpu_count: i % 3 === 0 ? 64 : 32,
        memory_bytes: totalMem,
        virtualization: ["kvm"],
        os_version: "Nex Core dev",
        agent_version: "0.0.0-dev",
        nics: [],
        disks: [],
        checks: [],
        current_usage: {
          observed_at: isStale ? isoStale22m : isoNow,
          valid_until: isStale ? isoStale4m : isoValidUntil,
          cpu_percent: cpuPct,
          memory_used_bytes: usedMem,
        },
      },
    });

    // Populate first 36 hosts (~30%), leaving 84 (~70%) empty.
    const populated = i <= 36;
    if (!populated) continue;

    const vmCountOnHost = i === 1 ? 6 : 3 + (i % 4);
    for (let j = 1; j <= vmCountOnHost; j++) {
      vmSeq += 1;
      const vmID = `scale-vm-${vmSeq}`;
      const sizeMiB = (2 + (vmSeq % 4) * 2) * 1024;
      const stopped = vmSeq % 9 === 0;
      const backingUp = vmSeq === 2 || vmSeq === 14 || vmSeq === 39;
      const migrating = vmSeq === 5 || vmSeq === 27;
      const tags = TAG_POOL[vmSeq % TAG_POOL.length];
      const octet3 = 10 + Math.floor(vmSeq / 200);
      const octet4 = 10 + (vmSeq % 200);

      vms.push({
        id: vmID,
        cluster_id: clusterID,
        host_id: hostID,
        name: `vm-${i}-${j}`,
        operation_id: `op-create-${vmSeq}`,
        status: "succeeded",
        state: stopped ? "shut off" : "running",
        freshness: isStale ? "stale" : "fresh",
        role: "guest",
        protected: false,
        spec: {
          revision: 1,
          description: "Simulated scale workload",
          guest_os: "debian",
          cpu: { count: 2 + (vmSeq % 3) * 2, sockets: 1, cores: 2 + (vmSeq % 3) * 2, threads: 1, model: "host-passthrough" },
          memory: { mode: "dedicated", size_mib: sizeMiB },
          disks: [],
          nics: [],
          boot: { firmware: "uefi", machine: "q35", media_boot_order: 0 },
          media_id: "",
          start_after_create: true,
          autostart: true,
          tags,
        },
        guest: stopped
          ? null
          : {
              agent: "ready",
              clipboard: "none",
              resize: false,
              addresses: [{ interface: "eth0", address: `10.240.${octet3}.${octet4}` }],
            },
        usage: stopped
          ? null
          : {
              observed_at: isoNow,
              cpu_percent: Number((((vmSeq * 9.3) % 62) + 0.4).toFixed(1)),
              memory_assigned_bytes: Math.round(sizeMiB * 1024 * 1024 * (0.45 + ((vmSeq * 7) % 45) / 100)),
              memory_maximum_bytes: sizeMiB * 1024 * 1024,
            },
        pending_migration: migrating
          ? {
              operation_id: `op-mig-${vmSeq}`,
              source_host_id: hostID,
              target_host_id: `scale-host-${(i % 12) + 1}`,
              live: true,
              stage: "copying",
            }
          : null,
      });

      if (backingUp) {
        operations.push({
          id: `op-bak-${vmSeq}`,
          request_id: `req-bak-${vmSeq}`,
          kind: "backup-now",
          status: "running",
          actor: "scheduler",
          host_id: hostID,
          vm_id: vmID,
          created_at: isoNow,
          updated_at: isoNow,
        });
      }
      if (vmSeq % 3 !== 0) {
        protectionVMs[vmID] = { result: "succeeded", time: isoNow };
      }
    }

    // Add 1-2 apps on every third populated host.
    if (i % 3 === 1) {
      appSeq += 1;
      const appID = `00000000-0000-4000-8000-${String(appSeq).padStart(12, "0")}`;
      const isRestarting = appSeq === 2;
      const isDegraded = appSeq === 5;
      const tags = appSeq % 2 === 0 ? ["media"] : ["prod", "apps"];
      const appName = appSeq === 1 ? "Jellyfin" : appSeq === 2 ? "Enshrouded" : `service-app-${appSeq}`;
      const ip = `10.241.0.${20 + appSeq}`;

      apps.push({
        application: {
          id: appID,
          source: { kind: "custom" },
          compose: "",
          settings: { name: appName, copies: 1, host_ids: [hostID], tags },
          desired: "running",
          revision: 1,
          created_at: isoNow,
          updated_at: isoNow,
        },
        state: isRestarting || isDegraded ? "degraded" : "running",
        running: isRestarting || isDegraded ? 0 : 1,
        wanted: 1,
        hosts: [hostID],
        copies: [
          {
            task: `task-${appSeq}`,
            service: "app",
            host_id: hostID,
            network: { primary_address: ip, addresses: [{ network: "lan", address: ip }] },
          },
        ],
        events: isRestarting
          ? [{ at: new Date(now - 35_000).toISOString(), kind: "exited", host_id: hostID }]
          : isDegraded
            ? [{ at: new Date(now - 5 * 60_000).toISOString(), kind: "exited", host_id: hostID }]
            : [],
      });

      appsUsage[hostID] = {
        usage: {
          host_id: hostID,
          observed_at: isoNow,
          containers: [
            {
              stack: appStack(appID),
              service: "app",
              cpu_percent: Number((2.5 + (appSeq % 18) * 1.3).toFixed(1)),
              memory_used_bytes: Math.round((0.8 + (appSeq % 6) * 0.9) * GiB),
              net_rx_bytes_per_second: 120_000,
              net_tx_bytes_per_second: 48_000,
            },
          ],
          volumes: [],
        },
      };

      if (appSeq % 2 === 1) {
        protectionApps[appID] = { result: "succeeded", time: isoNow };
      }
    }
  }

  const appsReport: AppsReport = {
    cluster_id: clusterID,
    connection: "fresh",
    stale: false,
    observed_at: isoNow,
    generation: 1,
    hosts: hosts.slice(0, 36).map((h) => ({
      host_id: h.id,
      enabled: true,
      node: "ready",
      manager: h.id === cluster.master_host_id,
    })),
    managers: 1,
    orchestration: true,
    applications: apps,
  };

  return {
    cluster,
    hosts,
    vms,
    operations,
    appsReport,
    appsUsage,
    protection: {
      cluster_id: clusterID,
      vms: protectionVMs,
      apps: protectionApps,
    },
  };
}
