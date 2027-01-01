// SPDX-License-Identifier: AGPL-3.0-only
import { backupOutcome, type BackupProgress } from "../backup-types";
import { convergenceLive } from "../cluster-convergence";
import { unfinished } from "../dock";
import { detachedDiskNote, taskTitle } from "../labels";
import type { ClusterVMCrossSite } from "../managed";
import type { Upload } from "../shell-types";
import type { Data, Host, Operation } from "../types";
import type { ScheduledBackupProgress } from "./useLiveBackupProgress";

type Meter = { percent?: number; done?: number; total?: number; bytesPerSecond?: number };
export type TaskNotification = {
  id: string;
  title: string;
  updatedAt: string;
  status: string;
  host?: string;
  detail?: string;
  meter?: Meter;
};

export function taskPercent({ percent, done, total }: Meter): number | undefined {
  if (percent !== undefined && Number.isFinite(percent) && percent > 0) {
    return Math.min(100, Math.floor(percent));
  }
  if (total === undefined || !Number.isFinite(total) || total <= 0 || done === undefined || !Number.isFinite(done)) return;
  return Math.floor(Math.max(0, Math.min(100, (done / total) * 100)));
}

export function freshRate(rate: number | undefined, observedAt: string, now: number) {
  const age = now - Date.parse(observedAt);
  // Allow one polling interval of clock skew so new samples don't flicker on arrival.
  return age >= -3_000 && age < 30_000 ? rate : undefined;
}

export function diskMigrationCards(hosts: Host[], operations: Operation[], vms: Data["vms"], unavailable: boolean, now: number) {
  return hosts.flatMap(host => {
    const live = convergenceLive(host, unavailable);
    return (host.inventory?.managed?.disk_migrations ?? []).flatMap(sample => {
      const op = operations.find(o => o.id === sample.operation_id);
      if (op && (op.host_id !== host.id || !unfinished.has(op.status))) return [];
      const vm = vms.find(v => v.id === sample.vm_id);
      return [{
        id: sample.operation_id,
        hostID: host.id,
        live,
        title: vm ? `Migrate disk · ${vm.name}` : "Migrate disk",
        phaseText: sample.phase === "verify" ? "Verifying copy" : "Copying disk",
        progress: { ...sample, bytes_per_second: freshRate(sample.bytes_per_second, sample.observed_at, now) },
      }];
    });
  });
}

export function taskNotifications(
  data: Pick<Data, "vms" | "media">,
  operations: Operation[],
  hosts: Host[],
  upload: Upload | null,
  backupProgress: (op: Operation) => BackupProgress | undefined,
  unavailable: boolean,
  now: number,
  scheduled: ScheduledBackupProgress[] = [],
): TaskNotification[] {
  const liveHosts = hosts.filter(host => convergenceLive(host, unavailable));
  const liveIDs = new Set(liveHosts.map(host => host.id));
  const hostNames = new Map(hosts.map(host => [host.id, host.hostname]));
  const tasks = new Map<string, TaskNotification>();
  for (const op of operations) {
    const sample = liveIDs.has(op.host_id) && unfinished.has(op.status) ? backupProgress(op) : undefined;
    tasks.set(op.id, {
      id: op.id, title: taskTitle(op, data.vms), updatedAt: sample?.observed_at || op.updated_at,
      status: backupOutcome(op).status, host: hostNames.get(op.host_id), detail: op.error || detachedDiskNote(op),
      meter: sample && {
        percent: sample.percent, done: sample.done_bytes, total: sample.total_bytes,
        bytesPerSecond: freshRate(sample.bytes_per_second, sample.observed_at, now),
      },
    });
  }
  for (const { run, progress } of scheduled) {
    if (unavailable || (run.host_id && !liveIDs.has(run.host_id))) continue;
    const vm = data.vms.find(vm => vm.id === run.vm_id);
    tasks.set(run.operation_id, {
      id: run.operation_id, title: vm ? `Scheduled backup · ${vm.name}` : "Scheduled backup",
      updatedAt: progress.observed_at || run.updated_at, status: run.status,
      host: run.host_id ? hostNames.get(run.host_id) : undefined, detail: run.error,
      meter: {
        percent: progress.percent, done: progress.done_bytes, total: progress.total_bytes,
        bytesPerSecond: freshRate(progress.bytes_per_second, progress.observed_at, now),
      },
    });
  }
  function addTransfer(id: string, title: string, host: Host, updatedAt: string, meter: Meter) {
    const task = tasks.get(id);
    if (task && !unfinished.has(task.status)) return;
    tasks.set(id, {
      id, title, host: host.hostname, status: task?.status ?? "running",
      updatedAt: updatedAt || task?.updatedAt || "", detail: task?.detail, meter,
    });
  }
  for (const { id, title, hostID, phaseText, progress } of diskMigrationCards(hosts, operations, data.vms, unavailable, now).filter(card => card.live)) {
    tasks.set(id, {
      id, title, host: hostNames.get(hostID), status: tasks.get(id)?.status ?? "running",
      updatedAt: progress.observed_at, detail: phaseText,
      meter: { done: progress.done_bytes, total: progress.total_bytes, bytesPerSecond: progress.bytes_per_second },
    });
  }
  const siteMoves = new Map<string, { move: ClusterVMCrossSite; host: Host; observed: string }>();
  for (const host of liveHosts) {
    const inventory = host.inventory;
    if (!inventory?.managed) continue;
    const { managed, observed_at: observed } = inventory;
    for (const download of managed.iso_downloads ?? []) {
      const name = data.media.find(media => media.operation_id === download.operation_id)?.name;
      addTransfer(download.operation_id, name ? `Download ${name}` : "ISO download", host, observed, {
        done: download.received_bytes, total: download.total_bytes,
        bytesPerSecond: freshRate(download.bytes_per_second, observed, now),
      });
    }
    for (const move of managed.cluster_vm_migrations ?? []) {
      if (move.stage === "abort-target") continue;
      const sample = move.progress;
      const name = data.vms.find(vm => vm.id === move.vm_id)?.name;
      const done = sample && (move.stage === "migrating" ? sample.total_bytes - sample.remaining_bytes : sample.processed_bytes);
      const updatedAt = sample?.observed_at || observed;
      addTransfer(move.operation_id, name ? `Migrate ${name}` : "VM migration", host, updatedAt, {
        done: done ?? undefined, total: sample?.total_bytes,
        bytesPerSecond: freshRate(sample?.bytes_per_second, updatedAt, now),
      });
    }
    for (const move of managed.cluster_vm_cross_site ?? []) {
      if (move.committed || move.needs_attention) continue;
      const previous = siteMoves.get(move.transfer_id);
      if (!previous || (previous.move.direction === "incoming" && move.direction === "outgoing")) {
        siteMoves.set(move.transfer_id, { move, host, observed });
      }
    }
    const convergence = managed.cluster_convergence;
    if (convergence?.status === "running") {
      addTransfer(convergence.operation_id, "Cluster sync", host, convergence.observed_at, {
        done: convergence.completed_items, total: convergence.total_items,
      });
    }
  }
  for (const { move, host, observed } of siteMoves.values()) {
    const name = data.vms.find(vm => vm.id === move.vm_id)?.name;
    addTransfer(move.operation_id || move.transfer_id, name ? `Transfer ${name}` : "VM transfer", host, observed, {
      done: move.bytes, total: move.total_bytes,
      bytesPerSecond: move.stage === "copying" ? freshRate(move.bytes_per_second, observed, now) : undefined,
    });
  }
  if (upload) {
    tasks.set("browser-iso-upload", {
      id: "browser-iso-upload", title: `Upload ${upload.name}`, updatedAt: upload.updated_at,
      status: upload.state === "uploading" ? "running" : upload.state, detail: upload.message,
      meter: upload.state === "uploading" ? {
        done: upload.loaded, total: upload.total, bytesPerSecond: freshRate(upload.rate, upload.updated_at, now),
      } : undefined,
    });
  }
  return [...tasks.values()]
    .filter(task => Number.isFinite(Date.parse(task.updatedAt)))
    .sort((a, b) => Date.parse(b.updatedAt) - Date.parse(a.updatedAt));
}
