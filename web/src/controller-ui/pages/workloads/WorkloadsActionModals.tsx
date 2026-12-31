// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { Button, Group, Modal, Select, Stack, Text, TextInput } from "@mantine/core";
import { IconStart } from "../../../icons";
import { AppCapture } from "../backups/AppBackupFields";
import { InlineAlert, type ToastMessage } from "../..";
import { allows, clusterPlace, refusal, vmAllows } from "../../../access";
import {
  appBase,
  appChangeBlock,
  errorText,
  moveTargets,
  sendApps,
  type AppStatus,
  type AppsReport,
} from "../../../apps-model";
import {
  backUpNowTicks,
  type AppBackupFolder,
  type BackupRepository,
} from "../../../backup-types";
import type { Member } from "../../../cluster-types";
import { heldRequestID } from "../../../labels";
import type { VM } from "../../../managed";
import { vmActionBlocks } from "../../../object-actions";
import type { ShellContext } from "../../../shell-types";
import type { Cluster } from "../../../types";
import {
  draftOf,
  editBlocker,
  updateBody,
} from "../../../vm-edit-model";
import { snapshotBlocker, snapshotTextIssue } from "../../../vm-snapshots-model";

export type ActionAppTarget = {
  cluster: Cluster;
  report: AppsReport;
  app: AppStatus;
};

type NotifyFn = (message: string, options?: Omit<ToastMessage, "message">) => void;

/** Names the tag group members a group action leaves out. */
export function LeftOutNote({ names }: { names: string[] }) {
  return (
    <Text size="xs" c="dimmed">
      Skipped, not available right now: {names.slice(0, 5).join(", ")}
      {names.length > 5 ? ` +${names.length - 5} more` : ""}.
    </Text>
  );
}

const TAG_REGEX = /^[a-z0-9-]{1,32}$/;

function defaultSnapshotName(): string {
  const d = new Date();
  const pad = (n: number) => String(n).padStart(2, "0");
  return `snap-${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}`;
}

// Snapshots of one or more VMs

export function QuickSnapshotModal({
  opened,
  vms,
  ctx,
  onClose,
  onNotify,
}: {
  opened: boolean;
  vms: VM[];
  ctx: ShellContext;
  onClose: () => void;
  onNotify: NotifyFn;
}) {
  const [name, setName] = useState(defaultSnapshotName);
  const [description, setDescription] = useState("");
  const [working, setWorking] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!opened) return;
    setName(defaultSnapshotName());
    setDescription("");
    setError("");
  }, [opened]);

  const evaluated = useMemo(
    () =>
      vms.map((vm) => {
        const host = ctx.data.hosts.find((h) => h.id === vm.host_id);
        const place = clusterPlace(ctx.data, vm.cluster_id);
        const perm = vmAllows(ctx.access, "snapshot.create", place, vm.protected)
          ? ""
          : refusal("take snapshots");
        const stateReady = vm.state === "running" || vm.state === "shut off";
        const reason =
          perm ||
          snapshotBlocker(vm, host, ctx.unavailable, ctx.busy) ||
          (!stateReady ? "The VM must be running or stopped." : "");
        return { vm, reason };
      }),
    [vms, ctx],
  );
  const eligible = evaluated.filter((e) => !e.reason);
  const skipped = evaluated.filter((e) => Boolean(e.reason));
  const textIssue = snapshotTextIssue(name, description);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (working || eligible.length === 0 || textIssue) return;
    setWorking(true);
    setError("");
    const failures: string[] = [];
    let ok = 0;
    try {
      for (const { vm } of eligible) {
        try {
          await ctx.vmOps.snapshot(vm.id, name.trim(), description.trim());
          ok += 1;
        } catch (err) {
          failures.push(`${vm.name}: ${errorText(err)}`);
        }
      }
      if (ok > 0) {
        onNotify(
          ok === 1
            ? `${eligible[0].vm.name}: snapshot requested.`
            : `Snapshot requested for ${ok} VMs.`,
          { tone: failures.length ? "warning" : "info" },
        );
        await ctx.reload().catch(() => {});
      }
      if (failures.length > 0) {
        setError(failures.join(" · "));
      } else {
        onClose();
      }
    } finally {
      setWorking(false);
    }
  };

  return (
    <Modal
      opened={opened}
      onClose={working ? () => {} : onClose}
      title={
        vms.length === 1
          ? `Take snapshot of ${vms[0].name}`
          : `Take snapshot (${eligible.length} of ${vms.length} VMs)`
      }
      centered
      radius="md"
      closeOnClickOutside={!working}
      closeOnEscape={!working}
    >
      <form onSubmit={handleSubmit}>
        <Stack gap="sm">
          {error && <InlineAlert tone="error">{error}</InlineAlert>}
          <TextInput
            label="Snapshot name"
            required
            value={name}
            onChange={(e) => setName(e.currentTarget.value)}
            disabled={working}
            error={name.trim() ? textIssue : undefined}
          />
          <TextInput
            label="Description (optional)"
            value={description}
            onChange={(e) => setDescription(e.currentTarget.value)}
            disabled={working}
          />
          {skipped.length > 0 && (
            <Text size="xs" c="dimmed">
              Skipped ({skipped.length}):{" "}
              {skipped
                .slice(0, 3)
                .map((s) => `${s.vm.name} (${s.reason})`)
                .join(", ")}
              {skipped.length > 3 ? ` +${skipped.length - 3} more` : ""}
            </Text>
          )}
          <Group justify="flex-end" gap="xs" mt="xs">
            <Button size="xs" variant="default" disabled={working} onClick={onClose}>
              Cancel
            </Button>
            <Button
              type="submit"
              size="xs"
              color="nexBlue"
              loading={working}
              disabled={eligible.length === 0 || Boolean(textIssue)}
            >
              Take snapshot
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

// A backup can include VMs and apps from a single cluster.

export function QuickBackupModal({
  opened,
  vms,
  apps,
  leftOut,
  ctx,
  onClose,
  onNotify,
}: {
  opened: boolean;
  vms: VM[];
  apps: ActionAppTarget[];
  leftOut?: string[];
  ctx: ShellContext;
  onClose: () => void;
  onNotify: NotifyFn;
}) {
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;
  const [repos, setRepos] = useState<BackupRepository[] | null>(null);
  const [repoID, setRepoID] = useState("");
  const [appCapture, setAppCapture] = useState("crash");
  const [consistency, setConsistency] = useState("auto");
  const [working, setWorking] = useState(false);
  const [error, setError] = useState("");

  const clusterIDs = useMemo(() => {
    const ids = new Set<string>();
    for (const v of vms) ids.add(v.cluster_id);
    for (const a of apps) ids.add(a.cluster.id);
    return [...ids];
  }, [vms, apps]);
  const singleClusterID = clusterIDs.length === 1 ? clusterIDs[0] : "";

  useEffect(() => {
    if (!opened) return;
    setError("");
    setRepos(null);
    setRepoID("");
    setConsistency("auto");
    setAppCapture("crash");
    if (!singleClusterID) return;
    const controller = new AbortController();
    apiRef
      .current<BackupRepository[]>(
        `clusters/${encodeURIComponent(singleClusterID)}/backup-repositories`,
        "GET",
        undefined,
        undefined,
        undefined,
        controller.signal,
      )
      .then((list) => {
        if (controller.signal.aborted) return;
        const rows = list ?? [];
        setRepos(rows);
        if (rows.length === 1) setRepoID(rows[0].id);
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          setRepos([]);
          setError(errorText(err));
        }
      });
    return () => controller.abort();
  }, [opened, singleClusterID]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (working || !singleClusterID || !repoID) return;
    setWorking(true);
    setError("");
    const failures: string[] = [];
    let ok = 0;
    try {
      for (const vm of vms) {
        const block = vmActionBlocks(vm, ctx).backup;
        if (block) {
          failures.push(`${vm.name}: ${block}`);
          continue;
        }
        try {
          await apiRef.current(`vms/${encodeURIComponent(vm.id)}/backup`, "POST", {
            request_id: crypto.randomUUID(),
            repository_id: repoID,
            consistency,
          });
          ok += 1;
        } catch (err) {
          failures.push(`${vm.name}: ${errorText(err)}`);
        }
      }
      for (const target of apps) {
        const place = clusterPlace(ctx.data, target.cluster.id);
        if (!allows(ctx.access, "backup.run", place)) {
          failures.push(`${target.app.application.settings.name}: ${refusal("back up applications")}`);
          continue;
        }
        const block = appChangeBlock(target.app, target.report, ctx.unavailable);
        if (block) {
          failures.push(`${target.app.application.settings.name}: ${block}`);
          continue;
        }
        try {
          const folders = await apiRef.current<AppBackupFolder[]>(
            `${appBase(target.cluster.id, target.app.application.id)}/backup-folders`,
          );
          const ticks = backUpNowTicks(folders ?? [], undefined);
          await sendApps(
            apiRef.current,
            `${appBase(target.cluster.id, target.app.application.id)}/backup`,
            "POST",
            { repository_id: repoID, consistency: appCapture, folders: ticks },
          );
          ok += 1;
        } catch (err) {
          failures.push(`${target.app.application.settings.name}: ${errorText(err)}`);
        }
      }
      if (ok > 0) {
        ctx.apps?.soon();
        await ctx.reload().catch(() => {});
        onNotify(
          `Backup requested for ${ok} ${ok === 1 ? "workload" : "workloads"}.`,
          { tone: failures.length ? "warning" : "info" },
        );
      }
      if (failures.length > 0) {
        setError(failures.join(" · "));
      } else {
        onClose();
      }
    } finally {
      setWorking(false);
    }
  };

  return (
    <Modal
      opened={opened}
      onClose={working ? () => {} : onClose}
      title={`Back up ${vms.length + apps.length} selected ${vms.length + apps.length === 1 ? "workload" : "workloads"}`}
      centered
      radius="md"
      closeOnClickOutside={!working}
      closeOnEscape={!working}
    >
      <form onSubmit={handleSubmit}>
        <Stack gap="sm">
          {error && <InlineAlert tone="error">{error}</InlineAlert>}
          {leftOut && leftOut.length > 0 && <LeftOutNote names={leftOut} />}
          {clusterIDs.length > 1 ? (
            <InlineAlert tone="warn">
              Select workloads from one cluster at a time to start an immediate backup.
            </InlineAlert>
          ) : (
            <>
              <Select
                label="Backup repository"
                placeholder={repos === null ? "Loading repositories…" : "Select repository"}
                data={(repos ?? []).map((r) => ({ value: r.id, label: r.name }))}
                value={repoID || null}
                onChange={(val) => setRepoID(val ?? "")}
                disabled={working || repos === null || repos.length === 0}
                required
              />
              {repos !== null && repos.length === 0 && (
                <Text size="xs" c="dimmed">
                  No backup repositories are configured for this cluster yet.
                </Text>
              )}
              {vms.length > 0 && <Select
                label="VM consistency"
                data={[
                  { value: "auto", label: "Auto (recommended)" },
                  { value: "quiesced", label: "Quiesced" },
                  { value: "crash", label: "Crash-consistent" },
                ]}
                value={consistency}
                onChange={(val) => setConsistency(val ?? "auto")}
                disabled={working}
              />}
              {apps.length > 0 && (
                <>
                  <AppCapture value={appCapture} onChange={setAppCapture} disabled={working} />
                  <Text size="xs" c="dimmed">Includes application settings and host folders. Choose Back up now in Backups to include shared folders.</Text>
                </>
              )}
            </>
          )}
          <Group justify="flex-end" gap="xs" mt="xs">
            <Button size="xs" variant="default" disabled={working} onClick={onClose}>
              Cancel
            </Button>
            <Button
              type="submit"
              size="xs"
              color="nexBlue"
              leftSection={<IconStart size={14} aria-hidden="true" />}
              loading={working}
              disabled={!singleClusterID || !repoID}
            >
              Back up now
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

// VM and app tags

export function AddTagModal({
  opened,
  vms,
  apps,
  ctx,
  onClose,
  onNotify,
}: {
  opened: boolean;
  vms: VM[];
  apps: ActionAppTarget[];
  ctx: ShellContext;
  onClose: () => void;
  onNotify: NotifyFn;
}) {
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;
  const [tagInput, setTagInput] = useState("");
  const [working, setWorking] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!opened) return;
    setTagInput("");
    setError("");
  }, [opened]);

  const cleanTag = tagInput.trim().toLowerCase();
  const tagInvalid = cleanTag !== "" && !TAG_REGEX.test(cleanTag);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (working || !cleanTag || tagInvalid) return;
    setWorking(true);
    setError("");
    const failures: string[] = [];
    let updated = 0;
    try {
      let freshVMs: VM[] | null = null;
      if (vms.length > 0) {
        freshVMs = await apiRef.current<VM[]>("vms").catch(() => null);
      }
      for (const vm of vms) {
        const freshVM = freshVMs?.find((v) => v.id === vm.id) ?? vm;
        const host = ctx.data.hosts.find((h) => h.id === freshVM.host_id);
        const place = clusterPlace(ctx.data, freshVM.cluster_id);
        if (!vmAllows(ctx.access, "vm.edit", place, freshVM.protected)) {
          failures.push(`${freshVM.name}: ${refusal("edit this VM")}`);
          continue;
        }
        const block = editBlocker(freshVM, host);
        if (block || !freshVM.spec) {
          failures.push(`${freshVM.name}: ${block || "no VM definition"}`);
          continue;
        }
        const current = freshVM.spec.tags ?? [];
        if (current.includes(cleanTag)) {
          updated += 1;
          continue;
        }
        if (current.length >= 16) {
          failures.push(`${freshVM.name}: already has 16 tags`);
          continue;
        }
        const nextTags = [...current, cleanTag].sort();
        const payload = updateBody(freshVM, {
          ...draftOf(freshVM),
          tags: nextTags,
        });
        try {
          await apiRef.current(`vms/${encodeURIComponent(freshVM.id)}`, "PUT", {
            ...payload,
            request_id: crypto.randomUUID(),
          });
          updated += 1;
        } catch (err) {
          failures.push(`${freshVM.name}: ${errorText(err)}`);
        }
      }

      for (const target of apps) {
        const { cluster, report, app } = target;
        const place = clusterPlace(ctx.data, cluster.id);
        if (!allows(ctx.access, "app.manage", place)) {
          failures.push(`${app.application.settings.name}: ${refusal("edit applications")}`);
          continue;
        }
        const block = appChangeBlock(app, report, ctx.unavailable);
        if (block) {
          failures.push(`${app.application.settings.name}: ${block}`);
          continue;
        }
        const current = app.application.settings.tags ?? [];
        if (current.includes(cleanTag)) {
          updated += 1;
          continue;
        }
        if (current.length >= 16) {
          failures.push(`${app.application.settings.name}: already has 16 tags`);
          continue;
        }
        const nextTags = [...current, cleanTag].sort();
        try {
          await sendApps(
            apiRef.current,
            appBase(cluster.id, app.application.id),
            "PATCH",
            {
              expected_revision: app.application.revision,
              settings: { ...app.application.settings, tags: nextTags },
            },
          );
          updated += 1;
        } catch (err) {
          failures.push(`${app.application.settings.name}: ${errorText(err)}`);
        }
      }

      if (updated > 0) {
        ctx.apps?.soon();
        await ctx.reload().catch(() => {});
        onNotify(
          `Added tag "${cleanTag}" to ${updated} ${updated === 1 ? "workload" : "workloads"}.`,
          { tone: failures.length ? "warning" : "success" },
        );
      }
      if (failures.length > 0) {
        setError(failures.join(" · "));
      } else {
        onClose();
      }
    } finally {
      setWorking(false);
    }
  };

  const count = vms.length + apps.length;
  return (
    <Modal
      opened={opened}
      onClose={working ? () => {} : onClose}
      title={`Add tag to ${count} ${count === 1 ? "workload" : "workloads"}`}
      centered
      radius="md"
      closeOnClickOutside={!working}
      closeOnEscape={!working}
    >
      <form onSubmit={handleSubmit}>
        <Stack gap="sm">
          {error && <InlineAlert tone="error">{error}</InlineAlert>}
          <TextInput
            label="Tag"
            placeholder="e.g. prod, database, web"
            description="1–32 lowercase letters, digits, or hyphens."
            value={tagInput}
            onChange={(e) => setTagInput(e.currentTarget.value)}
            error={tagInvalid ? "Use 1–32 lowercase letters, digits, or hyphens." : undefined}
            disabled={working}
            required
          />
          <Group justify="flex-end" gap="xs" mt="xs">
            <Button size="xs" variant="default" disabled={working} onClick={onClose}>
              Cancel
            </Button>
            <Button
              type="submit"
              size="xs"
              color="nexBlue"
              loading={working}
              disabled={!cleanTag || tagInvalid}
            >
              Add tag
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

// Individual and bulk app moves

export function QuickAppMoveModal({
  target,
  ctx,
  onClose,
  onNotify,
}: {
  target: (ActionAppTarget & { hostID: string }) | null;
  ctx: ShellContext;
  onClose: () => void;
  onNotify: NotifyFn;
}) {
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;
  const [hostID, setHostID] = useState("");
  const [working, setWorking] = useState(false);
  const [error, setError] = useState("");

  const choices = useMemo(
    () => (target ? moveTargets(target.report, target.app) : []),
    [target],
  );

  useEffect(() => {
    if (!target) return;
    setHostID(target.hostID && choices.includes(target.hostID) ? target.hostID : choices[0] ?? "");
    setError("");
  }, [target, choices]);

  const hostName = (id: string) =>
    ctx.data.hosts.find((h) => h.id === id)?.hostname || id;

  const handleConfirm = async () => {
    if (!target || !hostID || working) return;
    setWorking(true);
    setError("");
    try {
      const op = await sendApps(
        apiRef.current,
        `${appBase(target.cluster.id, target.app.application.id)}/move`,
        "POST",
        {
          expected_revision: target.app.application.revision,
          host_id: hostID,
        },
      );
      ctx.apps?.soon();
      onNotify(
        `Migrating ${target.app.application.settings.name} to ${hostName(hostID)}.`,
        { tone: "info", operationID: op || undefined },
      );
      onClose();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setWorking(false);
    }
  };

  return (
    <Modal
      opened={Boolean(target)}
      onClose={working ? () => {} : onClose}
      title={target ? `Migrate ${target.app.application.settings.name}` : "Migrate application"}
      centered
      radius="md"
      closeOnClickOutside={!working}
      closeOnEscape={!working}
    >
      <Stack gap="sm">
        {error && <InlineAlert tone="error">{error}</InlineAlert>}
        {choices.length === 0 ? (
          <Text size="xs" c="dimmed">
            No other eligible host is ready to run this application.
          </Text>
        ) : (
          <Select
            label="Target host"
            data={choices.map((id) => ({ value: id, label: hostName(id) }))}
            value={hostID || null}
            onChange={(val) => setHostID(val ?? "")}
            disabled={working}
          />
        )}
        <Group justify="flex-end" gap="xs" mt="xs">
          <Button size="xs" variant="default" disabled={working} onClick={onClose}>
            Cancel
          </Button>
          <Button
            size="xs"
            color="nexBlue"
            loading={working}
            disabled={!hostID || choices.length === 0}
            onClick={() => void handleConfirm()}
          >
            Migrate
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}

// Host maintenance

export function HostMaintenanceModal({
  target,
  ctx,
  onClose,
  onNotify,
  onDone,
}: {
  target: { clusterID: string; member: Member; generation: number } | null;
  ctx: ShellContext;
  onClose: () => void;
  onNotify: NotifyFn;
  onDone: () => void;
}) {
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;
  const heldRef = useRef({ id: "", signature: "" });
  const [working, setWorking] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    setError("");
  }, [target]);

  const handleConfirm = async () => {
    if (!target || working) return;
    const { clusterID, member, generation } = target;
    const enabled = !member.maintenance;
    const request_id = heldRequestID(
      heldRef.current,
      `${clusterID}\n${member.host_id}\n${enabled}`,
    );
    setWorking(true);
    setError("");
    try {
      await apiRef.current(
        `clusters/${encodeURIComponent(clusterID)}/members/${encodeURIComponent(member.host_id)}/maintenance`,
        "POST",
        { request_id, enabled, expected_version: generation },
      );
      heldRef.current = { id: "", signature: "" };
      onNotify(
        enabled
          ? `${member.name || member.host_id} is entering maintenance. Running VMs keep running.`
          : `${member.name || member.host_id} is leaving maintenance.`,
        { tone: "success" },
      );
      onDone();
      onClose();
    } catch (err) {
      setError(`${errorText(err)} Submitting again is safe.`);
    } finally {
      setWorking(false);
    }
  };

  return (
    <Modal
      opened={Boolean(target)}
      onClose={working ? () => {} : onClose}
      title={
        target
          ? target.member.maintenance
            ? `Take ${target.member.name || target.member.host_id} out of maintenance?`
            : `Put ${target.member.name || target.member.host_id} into maintenance?`
          : "Host maintenance"
      }
      centered
      radius="md"
      closeOnClickOutside={!working}
      closeOnEscape={!working}
    >
      <Stack gap="sm">
        {error && <InlineAlert tone="error">{error}</InlineAlert>}
        <Text size="xs" c="dimmed">
          {target?.member.maintenance
            ? "This host will accept new VM placements and migrations again."
            : "New VM placements and migrations will avoid this host. Running workloads stay untouched until evacuated."}
        </Text>
        <Group justify="flex-end" gap="xs" mt="xs">
          <Button size="xs" variant="default" disabled={working} onClick={onClose}>
            Cancel
          </Button>
          <Button
            size="xs"
            color={target?.member.maintenance ? "nexBlue" : "orange"}
            loading={working}
            onClick={() => void handleConfirm()}
          >
            {target?.member.maintenance ? "Exit maintenance" : "Enter maintenance"}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}
