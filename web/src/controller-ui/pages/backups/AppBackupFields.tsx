// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useRef, useState } from "react";
import { Checkbox, Select, Stack, Text } from "@mantine/core";
import { appBase, errorText } from "../../../apps-model";
import { folderLocation, type AppBackupFolder, type BackupKind, type BackupPolicyApp } from "../../../backup-types";
import type { API, Data } from "../../../types";
import { formatBytes } from "../../format";

export const captureNote = (mode: string) => mode === "stopped"
  ? "Nex stops the application while backing up folders. Plan for downtime."
  : "Files can change during an online copy. Use a database export for transaction-consistent recovery.";
export const sharedFoldersNote = "Select shared folders explicitly. Other applications can keep writing to them during backup.";
export const folderCopyNote = (kind: BackupKind) => kind === "nfs" || kind === "smb3"
  ? "Where supported, Nex writes only changed blocks to a copy of the previous archive. Each restore point is complete."
  : "Nex uploads a full archive for every selected folder.";

export function AppCapture({ value, onChange, disabled }: {
  value: string;
  onChange: (value: string) => void;
  disabled: boolean;
}) {
  return (
    <Select
      label="Application capture"
      value={value}
      disabled={disabled}
      allowDeselect={false}
      onChange={mode => mode && onChange(mode)}
      data={[
        { value: "crash", label: "Online · keep running" },
        { value: "stopped", label: "Stop during backup" },
      ]}
      inputWrapperOrder={["label", "input", "description"]}
      description={captureNote(value)}
    />
  );
}

type FolderReads = { clusterID: string; lists: Record<string, AppBackupFolder[]>; errors: Record<string, string> };
type FolderReader = { clusterID: string; abort: AbortController; asked: Set<string>; queue: string[]; running: number };
const maxFolderReads = 6;

// useBackupFolders reads each application's folders once while it stays selected, a few at a time.
// Results are kept by application, so a late reply never supplies another one's folder decisions.
export function useBackupFolders(api: API, clusterID: string, ids: string[]) {
  const apiRef = useRef(api);
  apiRef.current = api;
  const wanted = useRef(ids);
  wanted.current = ids;
  const reader = useRef<FolderReader | null>(null);
  const empty: FolderReads = { clusterID, lists: {}, errors: {} };
  const [reads, setReads] = useState(empty);

  function pump(r: FolderReader) {
    while (r.running < maxFolderReads && r.queue.length) {
      const id = r.queue.shift()!;
      if (!wanted.current.includes(id)) {
        r.asked.delete(id);
        continue;
      }
      r.running++;
      void apiRef.current<AppBackupFolder[]>(
        `${appBase(r.clusterID, id)}/backup-folders`, "GET", undefined, undefined, undefined, r.abort.signal,
      ).then(folders => {
        if (!r.abort.signal.aborted) setReads(prev => ({ ...prev, lists: { ...prev.lists, [id]: folders ?? [] } }));
      }, error => {
        if (!r.abort.signal.aborted) setReads(prev => ({ ...prev, errors: { ...prev.errors, [id]: errorText(error) } }));
      }).then(() => {
        r.running--;
        if (!r.abort.signal.aborted) pump(r);
      });
    }
  }

  // An application asked for again, after its error is dropped, is read again.
  function retry(failed: string[]) {
    const r = reader.current;
    if (!r || !failed.length) return;
    setReads(prev => ({ ...prev, errors: Object.fromEntries(Object.entries(prev.errors).filter(([id]) => !failed.includes(id))) }));
    failed.forEach(id => r.asked.delete(id));
    ask(r);
  }

  function ask(r: FolderReader) {
    for (const id of wanted.current) {
      if (r.asked.has(id)) continue;
      r.asked.add(id);
      r.queue.push(id);
    }
    pump(r);
  }

  useEffect(() => {
    if (reader.current && (reader.current.clusterID !== clusterID || !ids.length)) {
      reader.current.abort.abort();
      reader.current = null;
      setReads(empty);
    }
    if (!ids.length) return;
    reader.current ??= { clusterID, abort: new AbortController(), asked: new Set(), queue: [], running: 0 };
    retry(Object.keys(reads.errors).filter(id => !ids.includes(id)));
    ask(reader.current);
  }, [JSON.stringify([clusterID, ids])]);
  useEffect(() => () => reader.current?.abort.abort(), []);

  const { lists, errors } = reads.clusterID === clusterID ? reads : empty;
  const failed = ids.find(id => errors[id]);
  const blocker = failed ? errors[failed] : ids.some(id => !lists[id]) ? "Loading application folders…" : "";
  return { lists, errors, blocker, retry };
}

export function AppFolders({ folders, data, ticks, onChange, disabled, repositoryKind, sharedNotes = true }: {
  repositoryKind?: BackupKind;
  folders: AppBackupFolder[];
  data: Data;
  ticks: BackupPolicyApp["folders"];
  onChange: (ticks: BackupPolicyApp["folders"]) => void;
  disabled: boolean;
  // Off where the notes that are the same for every application are shown once for all of them.
  sharedNotes?: boolean;
}) {
  const hostName = (id: string) => data.hosts.find(h => h.id === id)?.hostname || id;
  return (
    <Stack gap="xs">
      {folders.length > 0 && <Text size="xs" fw={600}>Folders to include</Text>}
      {folders.map(folder => (
        <Checkbox
          key={folder.variable}
          size="xs"
          radius="sm"
          disabled={disabled}
          checked={Boolean(ticks[folder.variable])}
          onChange={e => onChange({ ...ticks, [folder.variable]: e.currentTarget.checked })}
          label={`${folder.label || folder.variable} · ${folderLocation(folder, hostName)} · ${folder.size_unknown ? "Size unknown" : formatBytes(folder.size)}`}
        />
      ))}
      {sharedNotes && folders.some(f => f.storage === "share") && (
        <Text size="xs" c="dimmed">{sharedFoldersNote}</Text>
      )}
      {!folders.some(f => ticks[f.variable]) ? (
        <Text size="xs" c="dimmed">Settings only. No folder data will be backed up.</Text>
      ) : sharedNotes && repositoryKind && (
        <Text size="xs" c="dimmed">{folderCopyNote(repositoryKind)}</Text>
      )}
    </Stack>
  );
}
