// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useMemo, useState } from "react";
import { ActionIcon, Anchor, Indicator, Popover } from "@mantine/core";
import { IconClose, IconNotifications } from "../icons";
import { allows, clusterPlace } from "../access";
import { convergenceLive } from "../cluster-convergence";
import { unfinished } from "../dock";
import { statusLabel } from "../labels";
import type { ShellContext } from "../shell-types";
import type { Host } from "../types";
import { formatRate } from "./format";
import { buildRouteHash } from "./routes";
import { taskNotifications, taskPercent, type TaskNotification } from "./task-notifications-model";
import { useLiveBackupProgress } from "./useLiveBackupProgress";

const noOperations: ShellContext["data"]["operations"] = [];
const noClusters: string[] = [];
const dayLabel = new Intl.DateTimeFormat(undefined, { weekday: "short", day: "numeric", month: "short" });
const timeLabel = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });

export function TaskNotifications({ ctx, clusterID, scopedHosts }: {
  ctx: ShellContext;
  clusterID: string;
  scopedHosts: Host[];
}) {
  const [opened, setOpened] = useState(false);
  const [, setClock] = useState(0);
  useEffect(() => {
    if (!opened) return;
    const tick = window.setInterval(() => setClock(Date.now()), 3000);
    return () => window.clearInterval(tick);
  }, [opened]);
  const { access, data, upload } = ctx;
  const cluster = clusterID && clusterID !== "*" ? clusterID : undefined;
  const place = cluster ? clusterPlace(data, cluster) : undefined;
  const canRead = allows(access, "inventory.read", place);
  const localUpload = upload && (!cluster || data.storage.some(storage => storage.id === upload.storage_id && storage.cluster_id === cluster)) ? upload : null;
  const operations = useMemo(() => {
    if (!cluster) return data.operations;
    const hostIDs = new Set(scopedHosts.map(host => host.id));
    return data.operations.filter(op => hostIDs.has(op.host_id));
  }, [cluster, data.operations, scopedHosts]);
  const scheduledClusters = useMemo(() => {
    if (!opened || ctx.unavailable || !canRead) return noClusters;
    const freshIDs = new Set(scopedHosts.filter(host => convergenceLive(host)).map(host => host.id));
    return data.clusters
      .filter(item => freshIDs.has(item.master_host_id) && allows(access, "inventory.read", clusterPlace(data, item.id)))
      .map(item => item.id);
  }, [opened, ctx.unavailable, canRead, scopedHosts, access, data.clusters]);
  const { forOperation, scheduled } = useLiveBackupProgress(
    ctx.api, opened && !ctx.unavailable && canRead ? operations : noOperations, scopedHosts, scheduledClusters,
  );
  const tasks = taskNotifications(
    data, canRead ? operations : noOperations, canRead ? scopedHosts : [], localUpload,
    forOperation, ctx.unavailable, Date.now(), scheduled,
  );
  const active = ctx.unavailable ? Number(localUpload?.state === "uploading") : tasks.filter(task => unfinished.has(task.status)).length;
  const days = new Map<string, TaskNotification[]>();
  for (const task of tasks.slice(0, 12)) {
    const date = new Date(task.updatedAt).toDateString();
    const group = days.get(date) ?? [];
    group.push(task);
    days.set(date, group);
  }

  if (!canRead && !localUpload) return null;
  const count = active === 1 ? "1 active task" : `${active} active tasks`;
  return (
    <Popover opened={opened} onChange={setOpened} position="bottom-end" width={338} offset={6}
      classNames={{ dropdown: "nex-task-popover" }} trapFocus returnFocus withinPortal>
      <Popover.Target>
        <ActionIcon variant="subtle" color={active > 0 ? "nexBlue" : "gray"} radius="xl" size="md"
          onClick={() => setOpened(value => !value)} title="Notifications"
          aria-label={active > 0 ? `Notifications, ${count}` : "Notifications"}>
          <Indicator inline size={6} offset={2} color="nexBlue" disabled={active === 0}>
            <IconNotifications size={20} aria-hidden="true" display="block" />
          </Indicator>
        </ActionIcon>
      </Popover.Target>
      <Popover.Dropdown aria-label="Notifications" onKeyDown={event => {
        if (event.key === "/") event.stopPropagation();
      }}>
        <div className="nex-task-popover-head">
          <h2>Notifications</h2>
          <ActionIcon variant="subtle" color="gray" data-autofocus aria-label="Close notifications" onClick={() => setOpened(false)}>
            <IconClose size={15} aria-hidden="true" />
          </ActionIcon>
        </div>
        <div className="nex-task-popover-list">
          {ctx.unavailable && <p className="nex-task-popover-message">{days.size ? "Showing the last reported tasks." : "Task updates are unavailable."}</p>}
          {!ctx.unavailable && !days.size && <p className="nex-task-popover-message">{ctx.loading ? "Loading tasks…" : "No recent tasks."}</p>}
          {[...days].map(([date, entries]) => (
            <section key={date}>
              <h3>{dayLabel.format(new Date(entries[0].updatedAt))}</h3>
              {entries.map(task => <TaskRow key={task.id} task={task} />)}
            </section>
          ))}
        </div>
        <div className="nex-task-popover-footer">
          <Anchor href={buildRouteHash("activity", { tab: "tasks", cluster: cluster ?? "*" })} onClick={() => setOpened(false)}>
            View all activity
          </Anchor>
        </div>
      </Popover.Dropdown>
    </Popover>
  );
}

function TaskRow({ task }: { task: TaskNotification }) {
  const status = task.status === "succeeded" ? "Completed" : statusLabel(task.status);
  const percent = task.meter && taskPercent(task.meter);
  const rate = formatRate(task.meter?.bytesPerSecond, "");
  const meterLabel = percent !== undefined ? `${percent}%`
    : task.meter?.total && task.meter.total > 0 ? "Progress unknown" : "In progress";
  return (
    <details className="nex-task-popover-entry">
      <summary>
        <time dateTime={task.updatedAt}>{timeLabel.format(new Date(task.updatedAt))}</time>
        <span className="nex-task-popover-title" title={task.title}>{task.title}</span>
        <span className="nex-task-popover-status" data-status={task.status}>{status}</span>
        {task.meter && (
          <span className="nex-task-popover-meter">
            <progress max={100} value={percent} aria-label={`Progress for ${task.title}`} />
            <span>{rate ? `${meterLabel} · ${rate}` : meterLabel}</span>
          </span>
        )}
      </summary>
      <div className="nex-task-popover-detail">
        {task.detail && <p>{task.detail}</p>}
        <p>Updated {new Date(task.updatedAt).toLocaleString()}</p>
        {task.host && <p>Host · {task.host}</p>}
      </div>
    </details>
  );
}
