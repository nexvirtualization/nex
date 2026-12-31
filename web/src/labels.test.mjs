// SPDX-License-Identifier: AGPL-3.0-only
// Identifiers Core reports are shown to operators as words. run with: node src/labels.test.mjs
import { bundleTestModule } from "./test-helpers.mjs";
import assert from "node:assert/strict";

const { operationLabel, runLabel, releaseVersion, detachedDiskNote, taskLabel, taskTitle, taskTarget, taskTargetHref, statusLabel, checkLabel, auditLabel, relativeTime, migrationStageLabel, crossSiteStageLabel } = await import(bundleTestModule(new URL("./labels.ts", import.meta.url), "labels"));

assert.equal(operationLabel("vm-power"), "VM power");
assert.equal(operationLabel("vm-disk-detach"), "Detach VM disk");
assert.equal(operationLabel("vm-disk-attach"), "Attach disk");
assert.equal(operationLabel("storage-import-vms"), "Import VMs from storage");
assert.equal(operationLabel("some-future-vms"), "Some future VMs", "an unmapped plural keeps its lower case s");
assert.equal(operationLabel("iso-import"), "Import ISO");
assert.equal(operationLabel("cluster-ha"), "Cluster HA");
assert.equal(operationLabel("cluster-ha-approval"), "Cluster HA approval");
assert.equal(operationLabel("iscsi-gpu-usb-ip-api"), "iSCSI GPU USB IP API", "acronyms keep their casing, even first");
assert.equal(runLabel({ kind: "backup-scheduled", manual: true }), "Manual", "a job run an operator started is manual");
assert.equal(runLabel({ kind: "backup-scheduled" }), operationLabel("backup-scheduled"), "an older Core's runs keep their kind label");
assert.equal(operationLabel("refresh-inventory"), "Refresh inventory");
assert.equal(operationLabel("storage-zfs-provision"), "Provision ZFS storage");
assert.equal(operationLabel("host-system-disk-replace"), "Replace system disk");
assert.equal(operationLabel("cluster-transfer"), "Change cluster master");
assert.equal(operationLabel("cluster-migrate"), "Migrate VM", "the toast reads Migrate VM on node1, not Cluster migrate");
const vms = [{ id: "vm-1", name: "web-1" }];
const power = { kind: "vm-power", host_id: "host-1", vm_id: "vm-1", action: "shutdown" };
assert.equal(taskLabel(power, vms), "Shut down web-1");
assert.equal(taskLabel({ ...power, action: "force-reboot" }, vms), "Force reboot web-1");
assert.equal(taskLabel(power, []), "Shut down VM", "a VM no longer listed is still a VM");
assert.equal(taskLabel({ kind: "vm-power", host_id: "host-1" }, vms), "VM power", "a task without a stored request keeps the generic title");
assert.equal(taskLabel({ kind: "vm-create", host_id: "host-1" }, vms), "Create VM");
// Toasts, the bell and the task's own page have no target column, so their titles name the VM.
assert.equal(taskTitle({ id: "op-1", kind: "vm-delete", vm_id: "vm-1" }, vms), "Delete VM web-1");
assert.equal(taskTitle({ id: "op-1", kind: "vm-disk-migrate", vm_id: "vm-1" }, vms), `${operationLabel("vm-disk-migrate")} · web-1`);
assert.equal(taskTitle({ id: "op-1", kind: "vm-create" }, [{ ...vms[0], operation_id: "op-1" }]), "Create VM web-1", "a create task has no vm_id; its VM names the task");
assert.equal(taskTitle({ id: "op-1", ...power }, vms), "Shut down web-1", "a title that already names the VM does not repeat it");
assert.equal(taskTitle({ id: "op-1", kind: "vm-delete", vm_id: "gone" }, vms), "Delete VM");
assert.equal(releaseVersion("0.6.7~~dev.51"), "0.6.7-dev.51");
assert.equal(releaseVersion("0.6.7~rc1"), "0.6.7-rc1");
assert.equal(releaseVersion("0.6.7"), "0.6.7");
assert.equal(taskLabel({ kind: "backup-now", host_id: "host-1", vm_id: "vm-1" }, vms), "Back up web-1");
assert.equal(taskLabel({ kind: "backup-now", host_id: "host-1", vm_id: "vm-1", backup_job: "Nightly" }, vms), "Back up web-1 for job Nightly", "a job's run is not a manual Back up now");
const hostName = id => id === "host-1" ? "node1" : id;
assert.equal(taskTarget(power, vms, hostName), "web-1", "a named power task targets the VM");
assert.equal(taskTarget({ kind: "vm-power", host_id: "host-1" }, vms, hostName), "node1");
const appHref = id => `#/apps/c/${id}`;
assert.equal(taskTargetHref(power, vms, appHref), "#/vms/vm-1", "a listed VM is linked");
assert.equal(taskTarget(power, [], hostName), "node1", "a VM no longer listed leaves the host as the target");
assert.equal(taskTargetHref(power, [], appHref), "#/hosts/host-1");
assert.equal(taskTargetHref({ kind: "vm-power", host_id: "host-1" }, vms, appHref), "#/hosts/host-1");
assert.equal(taskTarget({ kind: "vm-create", host_id: "host-1" }, vms, hostName), "node1");
assert.equal(migrationStageLabel("migrating"), "copying memory to the target host");
assert.equal(migrationStageLabel("copy-disks"), "copying disks to the target host");
assert.equal(migrationStageLabel("some-future-stage"), "some-future-stage", "a newer Core's stage is shown as reported");
assert.equal(operationLabel("some-future-kind"), "Some future kind", "a newer Core never shows a blank");
assert.equal(operationLabel("cluster-migrate-site"), "Move VM to another site");
assert.equal(operationLabel("cluster-migrate-site-cancel"), "Cancel site move");
assert.equal(operationLabel("cluster-migrate-site-cleanup"), "Remove source copy");
assert.equal(crossSiteStageLabel("copying"), "copying the disks");
assert.equal(crossSiteStageLabel("some-future-stage"), "some-future-stage", "a newer Core's stage is shown as reported");

assert.equal(statusLabel("needs_attention"), "Needs attention");
assert.equal(statusLabel("running"), "Running");
assert.equal(statusLabel("in_sync"), "In sync");
assert.equal(statusLabel("shut off"), "Shut off");
assert.equal(statusLabel("fresh"), "Fresh");
assert.equal(statusLabel(""), "Unknown");

assert.equal(checkLabel("cluster-storage-reconciliation"), "Cluster storage sync");
assert.equal(checkLabel("kvm"), "KVM");
assert.equal(checkLabel("libvirt"), "libvirt");
assert.equal(checkLabel("management-network"), "Management network");

assert.equal(auditLabel("site.create"), "Site created");
assert.equal(auditLabel("host.revoke"), "Host access revoked");
assert.equal(auditLabel("host.connection.stale"), "Host connection stale");
// Acronyms in unmapped identifiers stay upper case, wherever they fall.
assert.equal(operationLabel("vm-backup"), "VM backup");
assert.equal(auditLabel("iso.vm.attach"), "ISO VM attach");
assert.equal(statusLabel("guest_tools"), "Guest tools");

const now = Date.parse("2026-09-23T12:00:00Z");
assert.equal(relativeTime("2026-09-23T11:59:50Z", now), "just now");
assert.equal(relativeTime("2026-09-23T11:57:00Z", now), "3 min ago");
assert.equal(relativeTime("2026-09-23T09:00:00Z", now), "3 h ago");
assert.equal(relativeTime("2026-09-20T12:00:00Z", now), "3 d ago");
assert.equal(relativeTime("2026-08-01T12:00:00Z", now), "2026-08-01");
assert.equal(relativeTime("not a date", now), "not a date");

// Application and snapshot task labels & targets.
{
  const appHref2 = id => `#/apps/cluster-1/${id}`;
  const app = { host_id: "host-1", app_id: "app-1", app_name: "Jellyfin" };
  for (const [kind, label] of [["app-install", "Install Jellyfin"], ["app-update", "Change Jellyfin"], ["app-remove", "Remove Jellyfin"], ["app-move", "Migrate Jellyfin"],
    ["app-backup-now", "Back up Jellyfin"], ["app-restore-replace", "Restore Jellyfin"], ["app-restore-recreate", "Recreate Jellyfin"],
    ["app-rebalance", "Rebalance Jellyfin"], ["app-reinstall", "Reinstall Jellyfin"]]) {
    assert.equal(taskLabel({ ...app, kind }, vms), label);
  }
  for (const [action, label] of [["start", "Start Jellyfin"], ["stop", "Stop Jellyfin"], ["restart", "Restart Jellyfin"]]) {
    assert.equal(taskLabel({ ...app, kind: "app-power", action }, vms), label);
  }
  assert.equal(taskLabel({ ...app, kind: "app-power" }, vms), "Start or stop application", "a power task without its action keeps the generic title");
  assert.equal(taskLabel({ kind: "app-move", host_id: "host-1" }, vms), "Migrate application", "an unknown application keeps today's title");
  assert.equal(taskLabel({ kind: "apps-host", host_id: "host-1" }, vms), "Turn applications on or off");
  assert.equal(taskLabel({ kind: "app-rebalance", host_id: "host-1" }, vms), "Rebalance application");
  assert.equal(taskLabel({ kind: "app-reinstall", host_id: "host-1" }, vms), "Reinstall application");

  const move = { ...app, kind: "app-move" };
  assert.equal(taskTarget(move, vms, hostName), "Jellyfin", "a reported application is the target");
  assert.equal(taskTargetHref(move, vms, appHref2), "#/apps/cluster-1/app-1");
  const removed = { kind: "app-remove", host_id: "host-1", app_name: "Jellyfin" };
  assert.equal(taskLabel(removed, vms), "Remove Jellyfin", "a removed application keeps the name it had");
  assert.equal(taskTarget(removed, vms, hostName), "node1", "a removed application leaves the host as the target");
  assert.equal(taskTargetHref(removed, vms, appHref2), "#/hosts/host-1");

  const snapshot = { kind: "snapshot-create", host_id: "host-1", vm_id: "vm-1" };
  assert.equal(taskLabel(snapshot, vms), "Take snapshot");
  assert.equal(taskTarget(snapshot, vms, hostName), "web-1", "a snapshot task targets its VM");
  assert.equal(taskTargetHref(snapshot, vms, appHref2), "#/vms/vm-1");
  assert.equal(taskTarget({ kind: "vm-delete", host_id: "host-1", vm_id: "vm-2" }, vms, hostName), "node1", "a deleted VM leaves the host as the target");
}

// Task notifications model: ordering, progress meters, transfer rates, and stale/unavailable filtering.
{
  const { freshRate, taskNotifications, taskPercent } = await import(
    bundleTestModule(new URL("./controller-ui/task-notifications-model.ts", import.meta.url), "task-notifications"),
  );
  const tNow = Date.parse("2026-11-29T12:00:00Z");
  const at = seconds => new Date(tNow - seconds * 1000).toISOString();
  assert.equal(freshRate(123, at(-0.85), tNow), 123, "a small clock difference must not hide a new measurement");
  assert.equal(freshRate(123, at(-4), tNow), undefined);
  assert.equal(freshRate(123, at(30), tNow), undefined);
  assert.equal(freshRate(undefined, at(0), tNow), undefined);
  const op = (id, kind, status, ago) => ({ id, kind, status, host_id: "source", updated_at: at(ago) });
  const operations = [
    op("backup", "backup-now", "running", 12),
    op("failed", "vm-power", "failed", 7),
    op("finished", "iso-import", "succeeded", 30),
  ];
  const host = (id, managed, connection = "fresh") => ({
    id, hostname: id + ".example.test", connection, inventory: { observed_at: at(1), managed },
  });
  const hosts = [
    host("destination", { cluster_vm_cross_site: [{ transfer_id: "move", direction: "incoming", bytes: 5, total_bytes: 20 }] }),
    host("source", {
      iso_downloads: [
        { operation_id: "download", received_bytes: 42, bytes_per_second: 48e6 },
        { operation_id: "finished", received_bytes: 100, total_bytes: 100 },
      ],
      disk_migrations: [
        { operation_id: "disk-copy", phase: "copy", done_bytes: 30, total_bytes: 60, bytes_per_second: 150e6, observed_at: at(1) },
        { operation_id: "disk-verify", phase: "verify", done_bytes: 10, total_bytes: 60, bytes_per_second: 150e6, observed_at: at(40) },
      ],
      cluster_vm_migrations: [{
        operation_id: "migration", stage: "migrating",
        progress: { total_bytes: 100, remaining_bytes: 25, bytes_per_second: 65e6, observed_at: at(40) },
      }],
      cluster_vm_cross_site: [{
        transfer_id: "move", operation_id: "site-move", direction: "outgoing", stage: "copying",
        bytes: 40, total_bytes: 100, bytes_per_second: 180e6,
      }],
    }),
    host("stale", { iso_downloads: [{ operation_id: "stale-download", received_bytes: 1 }] }, "stale"),
  ];
  const upload = {
    name: "installer.iso", updated_at: at(0), state: "uploading", loaded: 2, total: 4, rate: 125e6,
  };
  const backup = task => task.id === "backup" ? {
    percent: 41, done_bytes: 62, total_bytes: 100, bytes_per_second: 48e6, observed_at: at(3),
  } : undefined;
  const data = { vms: [], media: [{ operation_id: "download", name: "installer.iso" }] };
  const scheduled = [{
    run: { kind: "backup-scheduled", operation_id: "scheduled", status: "pending", host_id: "source" },
    progress: { done_bytes: 1, total_bytes: 10, observed_at: at(2), bytes_per_second: 8e6 },
  }];
  const tasks = taskNotifications(data, operations, hosts, upload, backup, false, tNow, scheduled);
  const byID = Object.fromEntries(tasks.map(task => [task.id, task]));

  assert.equal(tasks[0].id, "browser-iso-upload");
  assert.ok(tasks.every((task, index) => !index || tasks[index - 1].updatedAt >= task.updatedAt));
  assert.equal(byID["browser-iso-upload"].meter.bytesPerSecond, 125e6);
  assert.equal(byID.backup.updatedAt, at(3));
  assert.equal(byID.scheduled.title, "Scheduled backup");
  assert.equal(taskPercent(byID.scheduled.meter), 10);
  assert.equal(taskPercent(byID.backup.meter), 41, "the whole backup's percentage, not its step's");
  assert.equal(byID.download.title, "Download installer.iso");
  assert.equal(taskPercent(byID.download.meter), undefined);
  assert.equal(taskPercent(byID["disk-copy"].meter), 50);
  assert.equal(byID["disk-verify"].detail, "Verifying copy");
  assert.equal(byID["disk-verify"].meter.bytesPerSecond, undefined);
  assert.equal(taskPercent(byID.migration.meter), 75);
  assert.equal(byID.migration.meter.bytesPerSecond, undefined);
  assert.equal(byID.move, undefined);
  assert.equal(byID.finished.meter, undefined);
  assert.equal(byID["stale-download"], undefined);
  assert.deepEqual(taskNotifications(data, [], [hosts[0]], null, backup, false, tNow).map(task => task.id), ["move"]);
  assert.ok(taskNotifications(data, operations, hosts, null, backup, true, tNow).every(task => !task.meter));
  assert.equal(taskPercent({ done: 110, total: 100 }), 100);
  assert.equal(taskPercent({ done: 1, total: 0 }), undefined);
  assert.equal(taskPercent({ percent: 0, done: 0 }), undefined);
  assert.equal(taskPercent({ percent: 0, done: 30, total: 100 }), 30);
  assert.equal(taskPercent({ percent: Number.NaN, done: 40, total: 100 }), 40);
  assert.equal(taskPercent({ percent: 135, done: 0 }), 100);
  assert.equal(taskPercent({ percent: 42.8, done: 0 }), 42);

  // The bell gives the ID of the disk a finished detach or migration kept.
  const kept = { host_id: "source", updated_at: at(1), detached_id: "0123456789abcdef" };
  const details = (...ops) => taskNotifications(data, ops, hosts, null, () => undefined, false, tNow)
    .filter(task => ops.some(o => o.id === task.id)).map(task => task.detail);
  assert.deepEqual(details({ ...kept, id: "a", kind: "vm-disk-migrate", status: "succeeded" }), ["Original kept as detached disk 0123456789abcdef"]);
  assert.deepEqual(details({ ...kept, id: "a", kind: "vm-disk-detach", status: "succeeded" }), ["Kept as detached disk 0123456789abcdef"]);
  assert.deepEqual(details({ ...kept, id: "a", kind: "vm-disk-detach", status: "failed", error: "No space" }), ["No space"]);
  assert.equal(detachedDiskNote({ kind: "vm-disk-detach", status: "failed", detached_id: kept.detached_id }), "");
  assert.equal(detachedDiskNote({ kind: "vm-disk-migrate", status: "succeeded" }), "");
}
console.log("labels ok");
