// SPDX-License-Identifier: AGPL-3.0-only
// Step 1 of the backup policy editor: the cluster's workloads beside the ones in this policy.
import { useCallback, useMemo, useState, type KeyboardEvent } from "react";
import { ActionIcon, Button, Checkbox, SegmentedControl, Select, Text, TextInput } from "@mantine/core";
import {
  IconApplication,
  IconChevronRight,
  IconClose,
  IconPlus,
  IconSearch,
  IconVm,
} from "../../../icons";
import type { AppsReport } from "../../../apps-model";
import type { BackupKind, BackupPolicyApp } from "../../../backup-types";
import { tagColourFor } from "../../../tag-colours";
import type { Data } from "../../../types";
import { TagChip } from "../../TagChip";
import { naturalCompare } from "../workloads/workloads-model";
import { AppFolders, captureNote, folderCopyNote, sharedFoldersNote } from "./AppBackupFields";
import {
  appSummary,
  filterAvailable,
  groupByHost,
  matchesWords,
  noFilter,
  plural,
  workloadStatus,
  type FolderLists,
  type PolicyWorkload,
  type WorkloadGroup,
} from "./policy-model";
import { VirtualList } from "./VirtualList";

export type PolicyWorkloadsProps = {
  data: Data;
  clusterID: string;
  report?: AppsReport;
  unavailable: boolean;
  // Every workload of the cluster outside the policy, and the ones in it.
  available: PolicyWorkload[];
  selected: PolicyWorkload[];
  // Which other policies hold each workload is known.
  membershipKnown: boolean;
  apps: BackupPolicyApp[];
  folders: { lists: FolderLists; errors: Record<string, string>; retry: (ids: string[]) => void };
  repositoryKind?: BackupKind;
  disabled: boolean;
  // Why applications cannot be added or removed now.
  appNote: string;
  appsLocked: boolean;
  onAdd: (keys: string[]) => void;
  onRemove: (keys: string[]) => void;
  onApps: (ids: string[], choice: Partial<BackupPolicyApp>) => void;
};

const keys = (list: PolicyWorkload[]) => list.map((w) => w.key);

// Enter in a search box, filter or folder choice must not save the policy.
function keepFromSaving(e: KeyboardEvent) {
  if (e.key === "Enter" && e.target instanceof HTMLInputElement) e.preventDefault();
}

function Search({ label, value, onChange }: { label: string; value: string; onChange: (value: string) => void }) {
  return (
    <TextInput
      size="xs"
      aria-label={label}
      placeholder={label}
      leftSection={<IconSearch size={14} aria-hidden="true" />}
      value={value}
      onChange={(e) => onChange(e.currentTarget.value)}
    />
  );
}

export function PolicyWorkloads({
  data, clusterID, report, unavailable, available, selected, membershipKnown, apps, folders, repositoryKind,
  disabled, appNote, appsLocked, onAdd, onRemove, onApps,
}: PolicyWorkloadsProps) {
  const [filter, setFilter] = useState(noFilter);
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState<string[]>([]);
  const patch = (change: Partial<typeof filter>) => setFilter((f) => ({ ...f, ...change }));

  const everyone = useMemo(() => [...available, ...selected], [available, selected]);
  const hosts = useMemo(() => [...new Set(everyone.flatMap((w) => w.hosts))].sort(naturalCompare), [everyone]);
  const tags = useMemo(() => [...new Set(everyone.flatMap((w) => w.tags))].sort(naturalCompare), [everyone]);
  const unprotected = useMemo(() => available.filter((w) => !w.policies.length).length, [available]);

  const shown = useMemo(() => filterAvailable(available, filter), [available, filter]);
  const hostGroups = useMemo(() => groupByHost(shown), [shown]);
  const found = useMemo(() => selected.filter((w) => matchesWords(w, query)), [selected, query]);
  const inPolicy = useMemo((): WorkloadGroup[] => [
    { key: "apps", label: "Applications", items: found.filter((w) => w.kind === "app") },
    { key: "vms", label: "Virtual machines", items: found.filter((w) => w.kind === "vm") },
  ].filter((g) => g.items.length), [found]);

  const locked = (w: PolicyWorkload) => disabled || (w.kind === "app" && appsLocked);
  const removable = found.filter((w) => !locked(w));
  const isOpen = useCallback((w: PolicyWorkload) => open.includes(w.id), [open]);
  const appByID = new Map(apps.map((a) => [a.app_id, a]));

  const icon = (w: PolicyWorkload) => w.kind === "app"
    ? <IconApplication size={16} role="img" aria-label="Application" />
    : <IconVm size={16} role="img" aria-label="VM" />;
  const dot = (w: PolicyWorkload) => {
    const status = workloadStatus(w, data, report, unavailable);
    return <span className="wl-status-dot" data-tone={status.tone} role="img" aria-label={status.text} title={status.text} />;
  };

  const ownApps = apps.filter((a) => folders.lists[a.app_id]);
  const notes = [
    ...[...new Set(ownApps.map((a) => captureNote(a.capture_mode ?? "crash")))],
    ...(ownApps.some((a) => folders.lists[a.app_id]!.some((f) => f.storage === "share")) ? [sharedFoldersNote] : []),
    ...(repositoryKind && ownApps.some((a) => folders.lists[a.app_id]!.some((f) => a.folders[f.variable])) ? [folderCopyNote(repositoryKind)] : []),
  ];
  const anyOpen = selected.some((w) => open.includes(w.id));

  const settings = (w: PolicyWorkload, app: BackupPolicyApp) => {
    const list = folders.lists[w.id];
    if (!list) {
      return folders.errors[w.id] ? (
        <Text size="xs" role="alert">
          {folders.errors[w.id]}{" "}
          <Button size="compact-xs" variant="subtle" onClick={() => folders.retry([w.id])}>Try again</Button>
        </Text>
      ) : <Text size="xs" c="dimmed">{w.removed ? "Its settings are kept." : appsLocked ? appNote : "Loading application folders…"}</Text>;
    }
    return (
      <>
        <SegmentedControl
          size="xs"
          aria-label={`Capture for ${w.name}`}
          disabled={disabled}
          value={app.capture_mode || "crash"}
          onChange={(capture_mode) => onApps([w.id], { capture_mode })}
          data={[{ value: "crash", label: "Keep running" }, { value: "stopped", label: "Stop during backup" }]}
        />
        {apps.length > 1 && (
          <Button size="compact-xs" variant="subtle" disabled={disabled}
            onClick={() => onApps(apps.map((a) => a.app_id), { capture_mode: app.capture_mode || "crash" })}>
            Use this capture for all {apps.length} apps
          </Button>
        )}
        <AppFolders data={data} folders={list} ticks={app.folders} disabled={disabled} sharedNotes={false}
          onChange={(ticks) => onApps([w.id], { folders: ticks })} />
      </>
    );
  };

  return (
    <>
      <div className="bp-tools" onKeyDown={keepFromSaving}>
        <Search label="Search by name, host or tag" value={filter.query} onChange={(value) => patch({ query: value })} />
        <SegmentedControl size="xs" aria-label="Workload type" value={filter.kind}
          onChange={(kind) => patch({ kind: kind as typeof filter.kind })}
          data={[{ value: "all", label: "All" }, { value: "vm", label: "VMs" }, { value: "app", label: "Apps" }]} />
        <Select size="xs" w={150} aria-label="Host" placeholder="All hosts" searchable clearable value={filter.host || null}
          onChange={(host) => patch({ host: host ?? "" })} data={hosts} />
        {tags.length > 0 && (
          <Select size="xs" w={130} aria-label="Tag" placeholder="All tags" searchable clearable value={filter.tag || null}
            onChange={(tag) => patch({ tag: tag ?? "" })} data={tags} />
        )}
        {membershipKnown && (
          <Checkbox size="xs" radius="sm" label={`Not backed up (${unprotected})`} checked={filter.unprotected}
            onChange={(e) => patch({ unprotected: e.currentTarget.checked })} />
        )}
      </div>
      <div className="bp-panes" onKeyDown={keepFromSaving}>
        <section className="bp-pane" aria-label="Available">
          <div className="bp-pane-head">
            <h4>Available</h4>
            <Button size="compact-xs" variant="subtle" data-disabled={disabled || !shown.length || undefined}
              aria-disabled={disabled || !shown.length}
              onClick={() => { if (!disabled) onAdd(keys(shown)); }}>
              Add all {shown.length}
            </Button>
          </div>
          <VirtualList
            label="Available workloads"
            groups={hostGroups}
            headingControls
            resetKey={JSON.stringify(filter)}
            empty={available.length ? "Nothing matches these filters." : selected.length ? "Every workload is in this policy." : "This cluster has no VMs or applications yet."}
            renderHeading={(group, tabIndex) => (
              <>
                <span className="bp-group-name">{group.label}</span>
                <button type="button" className="bp-link" data-main tabIndex={tabIndex} disabled={disabled}
                  aria-label={`Add ${group.items.length} from ${group.label}`} onClick={() => onAdd(keys(group.items))}>
                  Add {group.items.length}
                </button>
              </>
            )}
            renderRow={(w, tabIndex) => (
              <button type="button" className="bp-add" data-main data-nav tabIndex={tabIndex} disabled={disabled} onClick={() => onAdd([w.key])}>
                {icon(w)}{dot(w)}
                <span className="bp-name" title={w.name}>{w.name}</span>
                {w.policies.length ? (
                  <span className="bp-meta" title={w.policies.join(", ")}>in {w.policies[0]}{w.policies.length > 1 ? ` +${w.policies.length - 1}` : ""}</span>
                ) : w.tags[0] && <span className="bp-meta"><TagChip tag={w.tags[0]} clusterColour={tagColourFor(data.clusters, clusterID, w.tags[0])} /></span>}
                <IconPlus size={14} className="bp-plus" aria-hidden="true" />
              </button>
            )}
          />
        </section>

        <section className="bp-pane" aria-label="In this policy">
          <div className="bp-pane-head">
            <h4>In this policy</h4>
            <Button size="compact-xs" variant="subtle" data-disabled={!removable.length || undefined} aria-disabled={!removable.length}
              onClick={() => onRemove(keys(removable))}>
              Remove all{query.trim() && ` ${removable.length}`}
            </Button>
          </div>
          <div className="bp-pane-search"><Search label="Search this policy" value={query} onChange={setQuery} /></div>
          <VirtualList
            label="Workloads in this policy"
            groups={inPolicy}
            isOpen={isOpen}
            resetKey={query}
            empty={selected.length ? "Nothing matches this search." : "Pick workloads from the list of available ones."}
            renderHeading={(group) => <span className="bp-group-name">{group.label} ({group.items.length})</span>}
            renderRow={(w, tabIndex) => {
              const app = w.kind === "app" ? appByID.get(w.id) : undefined;
              const expanded = isOpen(w);
              const remove = (
                <ActionIcon variant="subtle" color="gray" size="sm" aria-label={`Remove ${w.name}`} disabled={locked(w)}
                  tabIndex={tabIndex} data-main={app ? undefined : true} onClick={() => onRemove([w.key])}>
                  <IconClose size={14} aria-hidden="true" />
                </ActionIcon>
              );
              if (!app) {
                return (
                  <div className="bp-item" data-nav>
                    {icon(w)}{dot(w)}
                    <span className="bp-name" title={w.name}>{w.name}</span>
                    <span className="bp-meta">{w.hosts.join(", ") || (w.removed ? "" : "No host")}</span>
                    {remove}
                  </div>
                );
              }
              return (
                <>
                  <div className="bp-item" data-nav>
                    <button type="button" className="bp-expand" data-main tabIndex={tabIndex} aria-expanded={expanded}
                      onClick={() => setOpen((ids) => (expanded ? ids.filter((id) => id !== w.id) : [...ids, w.id]))}>
                      <IconChevronRight size={14} className="bp-chevron" aria-hidden="true" />
                      {icon(w)}{dot(w)}
                      <span className="bp-name" title={w.name}>{w.name}</span>
                      <span className="bp-meta">{folders.errors[w.id] ? "Folders could not be read" : appSummary(app, folders.lists[w.id])}</span>
                    </button>
                    {remove}
                  </div>
                  {expanded && <div className="bp-settings">{settings(w, app)}</div>}
                </>
              );
            }}
          />
          {anyOpen && notes.length > 0 && <div className="bp-notes">{notes.map((note) => <p key={note}>{note}</p>)}</div>}
        </section>
      </div>
      <Text size="xs" c="dimmed">
        {[appNote, "Controller appliance VMs are backed up separately."].filter(Boolean).join(" ")}
      </Text>
      <span className="rw-sr" role="status">{plural(selected.length, "workload")} in this policy</span>
    </>
  );
}
