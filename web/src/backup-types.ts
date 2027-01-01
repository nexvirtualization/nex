// SPDX-License-Identifier: AGPL-3.0-only
// Hand types matching internal/protocol/backup.go JSON tags.
// Controller paths: /api/v1/clusters/{id}/backup-repositories|catalog|backup-restore
// and POST /api/v1/vms/{id}/backup (request_id; create body is flat name/kind/source).
import type { API } from "./types";
import { relativeTime } from "./labels";

export type BackupNFSSource = { server: string; export: string; directory?: string };
export type BackupKind = "nfs" | "smb3" | "s3" | "sftp" | "gdrive";

export const backupKinds: BackupKind[] = ["nfs", "smb3", "s3", "sftp", "gdrive"];

// Nex's folder in one Google account's Drive. The email and folder name are for display and can change.
export type BackupGDriveSource = { account_id: string; account_email?: string; folder_id: string; folder_name: string };

// A Google sign-in as the cluster master holds it (internal/protocol/backup_sign_in.go).
export type BackupSignIn = {
  request_id: string;
  repository_id: string;
  status: "pending" | "drive_off" | "needs_folder" | "done" | "failed" | "expired" | "cancelled";
  sign_in_url?: string;
  enable_drive_url?: string;
  folders?: BackupGDriveSource[] | null;
  expires_at?: string;
  source?: BackupGDriveSource | null;
  receipt?: string;
  error_code?: string;
  error?: string;
};

export type BackupStorageAccess = {
  status?: string;
  readable?: boolean;
  writable?: boolean;
  total_bytes?: number;
  available_bytes?: number;
  observed_at?: string;
  error?: string;
};

export type BackupMemberAccess = {
  repository_id: string;
  host_id: string;
  identity: string;
  readable: boolean;
  writable: boolean;
  qemu_writable: boolean;
  locking: boolean;
  observed_at?: string;
  error?: string;
};

export type BackupRepository = {
  id: string;
  cluster_id: string;
  name: string;
  site_name?: string;
  kind: BackupKind;
  source: BackupNFSSource;
  smb_source?: { server: string; share: string; directory?: string };
  // certificate_sha256 pins a self-signed endpoint's leaf certificate (64 lowercase hex).
  s3_source?: { endpoint: string; bucket: string; prefix?: string; region?: string; certificate_sha256?: string };
  sftp_source?: { host: string; port?: number; root: string; host_key_sha256: string };
  gdrive_source?: BackupGDriveSource;
  mount_path?: string;
  access?: BackupStorageAccess;
  member_access?: BackupMemberAccess[];
  health?: { status?: "online" | "offline" | "unknown"; observed_at?: string; error?: string; code?: string };
  last_health_transition?: { status: "offline" | "recovered"; at: string; error?: string };
  created_at?: string;
  updated_at?: string;
};

// Core judges freshness on its own clock and the Controller masks a stale master,
// so the browser clock is never compared with observed_at.
export function repositoryHealth(repo: BackupRepository): "online" | "offline" | "unknown" {
  return repo.health?.status === "online" || repo.health?.status === "offline" ? repo.health.status : "unknown";
}

export type BackupRecoveryPoint = {
  id: string;
  repository_id: string;
  cluster_id: string;
  // Repo-relative: <site>/<cluster>/vms|apps/<name>/<id>.
  path: string;
  source_vm_id: string;
  source_vm_name?: string;
  captured_at: string;
  consistency: string;
  manifest_sha256: string;
  backup_type?: "full" | "incremental";
  chain?: { parent_id?: string; root_id: string; depth: number };
  protected?: boolean;
  // Sum of the manifest's disk and firmware artifact sizes; absent on points catalogued before Core recorded it.
  size_bytes?: number;
  // An application's point names the application instead of a VM (source_vm_id is empty).
  source_kind?: "app";
  source_app_id?: string;
  source_app_name?: string;
  // own marks this cluster's point; only own points can be protected, deleted or replace a VM.
  own?: boolean;
  // missing: a successful run published it but the repository no longer holds it.
  missing?: boolean;
  // unrestorable says why the point cannot be restored, for example "parent missing".
  unrestorable?: string;
  // The latest restore of this point, as Core reads it from the run history; absent when never restored.
  restore_test?: BackupRestoreTest;
  restore_tested_at?: string;
};

export type BackupRestoreTest = { status: "passed" | "failed" | "pending"; at: string; error?: string };

// daysAgo words a past time in whole days: "today", "1 day ago", "12 days ago".
export function daysAgo(iso: string, now = Date.now()): string {
  const days = Math.floor((now - Date.parse(iso)) / 86_400_000);
  return days < 1 ? "today" : days === 1 ? "1 day ago" : `${days} days ago`;
}

// restoreTestView words Core's restore test result. A finished backup is never proof of a working restore,
// but once a workload passed a restore test its other backups are shown neutrally.
export function restoreTestView(point: Pick<BackupRecoveryPoint, "restore_test" | "restore_tested_at">): { status: "verified" | "failed" | "covered" | "unverified"; label: string; detail: string } {
  const test = point.restore_test;
  if (test?.status === "passed") return { status: "verified", label: "Restore tested", detail: `A test restore worked (${relativeTime(test.at)}).` };
  if (test?.status === "failed") return { status: "failed", label: "Restore failed", detail: test.error || "The latest restore of this backup did not finish cleanly." };
  if (test?.status === "pending") return { status: point.restore_tested_at ? "covered" : "unverified", label: "Not tested", detail: "A restore of this backup is still running. Wait for it to finish." };
  if (point.restore_tested_at) return { status: "covered", label: "Not tested", detail: `Another backup of this workload passed a restore test ${daysAgo(point.restore_tested_at)}.` };
  return { status: "unverified", label: "Not tested", detail: "This backup has never been test-restored. A finished backup does not prove a restore will work." };
}

// The Backups page summaries Core answers on the cluster master: one row per VM and application,
// and the cluster's backup activity on one time axis.
export type BackupWorkloadRef = { kind: "vm" | "app"; id: string; name: string; os_id?: string };
export type BackupWorkload = BackupWorkloadRef & {
  state?: string;
  policy: { id: string; name: string; paused: boolean } | null;
  repository_id?: string;
  last_point_at?: string;
  last_run: { status: string; at: string; error?: string } | null;
  next_backup_at?: string;
  // points, tested, restore_tested_at and size_bytes are left out for accounts without backup.configure.
  points?: number;
  tested?: number;
  // When a restore of any of the workload's backups last passed; kept after that backup is pruned.
  restore_tested_at?: string;
  size_bytes?: number;
};
export type BackupWorkloadFilter = "all" | "failed" | "unprotected" | "never_tested" | "paused";
export type BackupWorkloadSort = "attention" | "name" | "kind" | "protection" | "policy" | "last_backup" | "result" | "next_backup" | "points" | "tested" | "size";
export type BackupWorkloadPage = {
  items: BackupWorkload[];
  // Where items start: the requested offset, or the page holding the focused workload.
  offset: number;
  total: number;
  counts: Record<BackupWorkloadFilter, number>;
  // Every workload and restore point of the cluster, whatever the query.
  cluster: { workloads: number; points: number };
  answered_by?: string;
  observed_at: string;
};
export type BackupActivityEvent = "full" | "incremental" | "failed" | "scheduled";
export type BackupActivityItem = { workload: BackupWorkloadRef; event: BackupActivityEvent; at: string; size_bytes?: number; tested?: boolean; restore_failed?: boolean; workload_tested?: boolean; error?: string };
export type BackupActivitySlot = {
  start: string; end: string; total: number; done: number; failed: number; scheduled: number; failed_hidden: number; items: BackupActivityItem[];
};
export type BackupActivity = { from: string; to: string; now: string; workloads: number; slots: BackupActivitySlot[]; answered_by?: string };

// pointProblem says why a listed point cannot be restored, or "" when it can.
export const pointProblem = (p: Pick<BackupRecoveryPoint, "missing" | "unrestorable">) =>
  p.missing ? "The repository no longer holds this backup." : p.unrestorable ? `Cannot restore: ${p.unrestorable}.` : "";

// pointCondition is the short label a restore point that cannot be restored carries wherever points are listed.
export const pointCondition = (p: Pick<BackupRecoveryPoint, "missing" | "unrestorable">) =>
  p.missing ? "missing" : p.unrestorable ? `unrestorable: ${p.unrestorable}` : "";

export const pointEditable = (p: Pick<BackupRecoveryPoint, "missing">) => !p.missing;

// pointSource names the VM or application a point belongs to; an application's carries an "app:" prefix.
export const pointSource = (p: Pick<BackupRecoveryPoint, "source_kind" | "source_vm_id" | "source_app_id">) =>
  p.source_kind === "app" ? `app:${p.source_app_id}` : p.source_vm_id;
// pointGroup keys a point by its cluster and source. A point whose cluster or source the scoped view
// stripped is a group of its own, so backups of different VMs are never shown or deleted as one.
export const pointGroup = (p: Pick<BackupRecoveryPoint, "id" | "cluster_id" | "source_kind" | "source_vm_id" | "source_app_id">) =>
  p.cluster_id && (p.source_kind === "app" ? p.source_app_id : p.source_vm_id) ? `${p.cluster_id}/${pointSource(p)}` : `point/${p.id}`;

export type BackupAdvisory = { code: string; subject?: string; recorded?: string; message: string };
export type RestoreNetworkMap = Record<string, { network_id: string } | { skip: true }>;
export type RestorePreview = {
  vm_id: string;
  name: string;
  original_id: boolean;
  original_name: boolean;
  mode: "original" | "copy" | "foreign" | "replace";
  source_cluster_id: string;
  latest_backup_at?: string;
  suggested_storage_id?: string;
  adapters: {
    recorded: { id?: string; network_id: string; model: string; mac: string; mtu?: number; disable_rx_checksum_offload?: boolean };
    network: { id: string; name: string; mapped_to?: string; choices?: { id: string; name: string }[] };
    match: string;
    target_name?: string;
    target_mac?: string;
  }[];
  autostart: boolean;
  media_id?: string;
  drivers_media_id?: string;
  devices?: string[];
  policies?: string[];
  advisories: BackupAdvisory[];
};

export type BackupRun = {
  advisories?: BackupAdvisory[];
  operation_id: string;
  kind: string;
  // Set when an operator's run of the whole job started this scheduled-kind run.
  manual?: boolean;
  recovery_point_id?: string;
  policy_id?: string;
  vm_id?: string;
  repository_id: string;
  new_vm_id?: string;
  host_id?: string;
  status: string;
  stage?: string;
  error?: string;
  // Why a VM backup saved a full image instead of an increment. Information, not a problem.
  full_reason?: string;
  // The snapshot the run took of its VM before capture, and any snapshot failure or retention
  // cleanup error. A failed pre-capture snapshot fails the run; retention cleanup failure is a warning.
  snapshot_id?: string;
  snapshot_name?: string;
  snapshot_error?: string;
  updated_at: string;
  // An application run names the application instead of a VM, and what its backup left out.
  app_id?: string;
  app_skipped?: Record<string, "not-selected" | "undecided">;
  app_changed_files?: number;
  app_stopped_seconds?: number;
};

// A failed snapshot prevents capture. A later retention warning can accompany a saved backup.
export function backupSnapshotNotes(run: BackupRun): { taken?: string; warning?: string } {
  if (!run.kind.startsWith("backup-") || run.kind.startsWith("backup-restore")) return {};
  return {
    taken: run.snapshot_name ? `Snapshot taken: ${run.snapshot_name}` : undefined,
    warning: run.snapshot_error && run.snapshot_error !== run.error
      ? `${run.status === "succeeded" ? "Backup succeeded. Snapshot warning" : "Snapshot"}: ${run.snapshot_error}`
      : undefined,
  };
}

// answered_by is the host that built the page: the master, or a member while the master is offline.
export type BackupPage<T> = { items: T[]; next_cursor?: string; generation: string; total: number; answered_by?: string };
// backupReadElsewhereNote is the line shown when a host other than the master answered the backup pages.
export const backupReadElsewhereNote = (answeredBy: string | undefined, masterHostID: string | undefined) =>
  answeredBy && answeredBy !== masterHostID
    ? "Backups made on other hosts appear once the cluster master has them."
    : "";
// The master's listing of one repository: when it was last walked and whether every folder was read.
// Retention and deletion wait while a listing is incomplete.
export type BackupListingStatus = { repository_id: string; listed_at: string; incomplete?: boolean };
export type BackupCatalogPage = BackupPage<BackupRecoveryPoint> & { listings: BackupListingStatus[] | null };
export type BackupRunPage = BackupPage<BackupRun> & {
  attention_count: number;
  last_backup_run?: { status: string; updated_at: string };
  progress?: BackupProgress[];
};

// BackupProgress is the executing host's live stage and byte sample for one unfinished run.
// It is an observation, never part of the run record.
export type BackupProgress = {
  operation_id: string;
  cancel_host_id?: string;
  cancelling?: boolean;
  phase: "capture" | "verify" | "upload" | "download" | "restore";
  stage?: "s3-finalize-multipart" | "s3-readback";
  percent?: number;
  done_bytes: number;
  total_bytes?: number;
  bytes_per_second?: number;
  capture_seconds?: number;
  verify_seconds?: number;
  upload_seconds?: number;
  verifying?: boolean;
  observed_at: string;
};
// Core measures the percentage of a whole backup; a restore shows how far its current step is.
export function progressPercent({ percent, done_bytes, total_bytes }: Pick<BackupProgress, "percent" | "done_bytes" | "total_bytes">): number | undefined {
  if (percent !== undefined && Number.isFinite(percent) && percent > 0) {
    return Math.min(100, Math.floor(percent));
  }
  if (total_bytes === undefined || !Number.isFinite(total_bytes) || total_bytes <= 0 || !Number.isFinite(done_bytes)) {
    return undefined;
  }
  return Math.floor(Math.max(0, Math.min(100, (100 * done_bytes) / total_bytes)));
}
const backupPhaseLabels: Record<BackupProgress["phase"], string> = {
  capture: "Capturing disks", verify: "Verifying", upload: "Uploading", download: "Downloading", restore: "Writing disks",
};
const backupStageLabels: Record<NonNullable<BackupProgress["stage"]>, string> = {
  "s3-finalize-multipart": "Finalizing multipart upload",
  "s3-readback": "Reading back from S3",
};
export function backupProgressLabel({ phase, stage, verifying, cancelling }: BackupProgress): string {
  if (cancelling) return "Stopping";
  if (phase === "upload" && verifying) return "Uploading and verifying";
  return (stage && backupStageLabels[stage]) || backupPhaseLabels[phase] || phase;
}

// Verification and upload may overlap, so their elapsed times are shown separately.
export function backupPhaseTimes(sample: BackupProgress): string {
  return [
    sample.capture_seconds && `Capture ${duration(sample.capture_seconds)}`,
    sample.verify_seconds && `Verify ${duration(sample.verify_seconds)}`,
    sample.upload_seconds && `Upload ${duration(sample.upload_seconds)}`,
  ].filter(Boolean).join(" · ");
}

// The Controller operations whose ID is also the Core run's operation_id, so their tasks join samples.
export const backupRunKinds: Record<string, true> = {
  "backup-now": true, "backup-policy-run-now": true, "backup-restore-as-new": true, "backup-restore-replace": true,
  "app-backup-now": true, "app-restore-replace": true, "app-restore-recreate": true,
};

export const backupCreationKinds = new Set(["backup-now", "app-backup-now", "backup-policy-run-now", "backup-scheduled"]);

// Core records an unsuccessful run. Controller tasks carry its reason but not the stage.
export function backupOutcome<T extends { status: string; kind?: string; stage?: string; error?: string }>(item: T): T {
  if (item.status !== "failed" || !backupCreationKinds.has(item.kind ?? "")) return item;
  return item.stage === "cancelled" || (!item.stage && item.error === "Backup cancelled by operator.")
    ? { ...item, status: "cancelled" } : item;
}

// backupProgressByOperation keys every live sample of the given first pages by run; a page that
// could not be read contributes nothing, so its runs show no meter rather than an old one.
export function backupProgressByOperation(pages: (BackupRunPage | undefined)[]) {
  const progress: Record<string, BackupProgress> = {};
  for (const sample of pages.flatMap(page => page?.progress || [])) progress[sample.operation_id] = sample;
  return progress;
}

// The read-only repository explorer: GET /api/v1/clusters/{id}/backup-repositories/{repo_id}/files.
export type BackupFileEntry = { name: string; type: "dir" | "file" | "other"; size: number; modified?: string };
// withheld says why Core does not show an application point's Nex file.
export type BackupFilesPage = { repository_id: string; path: string; kind: BackupKind; entries: BackupFileEntry[]; next?: string; content?: string; withheld?: string };

// maxBackupPages bounds every walk of Core pages (64 items each); a longer
// history fails loudly instead of silently showing a truncated, misleading view.
export const maxBackupPages = 100;

type PageRequest<T> = (cursor: string, generation: string) => Promise<BackupPage<T>>;

// walkBackupPages appends pages after `items` while Core reports a cursor and
// returns the cursor that remains. stop may end the walk early once the caller
// has what it needs.
async function walkBackupPages<T>(first: BackupPage<T>, items: T[], requestPage: PageRequest<T>, stop?: (page: BackupPage<T>) => boolean): Promise<string | undefined> {
  const seen = new Set<string>();
  let page = first;
  for (let pages = 1; page.next_cursor && !stop?.(page); pages++) {
    const cursor = page.next_cursor;
    if (seen.has(cursor)) throw new Error("Backup inventory paging repeated a cursor.");
    if (pages >= maxBackupPages) throw new Error(`Backup inventory is too large to load in full (more than ${maxBackupPages} pages).`);
    seen.add(cursor);
    page = await requestPage(cursor, first.generation);
    if (page.generation !== first.generation) throw new Error("Backup inventory changed during loading.");
    if (page.items.length === 0) throw new Error("Backup inventory paging returned an empty page.");
    items.push(...page.items);
    if (items.length > first.total) throw new Error("Backup inventory paging exceeded its reported total.");
  }
  return page.next_cursor;
}

export const pageURL = (base: string, cursor: string, generation: string) =>
  `${base}${base.includes("?") ? "&" : "?"}cursor=${encodeURIComponent(cursor)}&generation=${encodeURIComponent(generation)}`;

// stop ends the walk early once the caller has what it needs.
export async function collectBackupPageItems<T>(first: BackupPage<T>, requestPage: PageRequest<T>, stop?: (page: BackupPage<T>) => boolean): Promise<T[]> {
  const items = [...first.items];
  await walkBackupPages(first, items, requestPage, stop);
  return items;
}

const settledRunStatuses = ["succeeded", "failed", "missed", "skipped_overlap"];

// Settled runs never change. Reuse the cached tail once a page contains only known settled
// runs and every unsettled run in the cache has appeared. If the totals disagree, a forgotten
// repository may have removed runs, so fetch the full history.
export async function refreshRunHistory(cached: BackupRun[] | null, first: BackupRunPage, requestPage: PageRequest<BackupRun>): Promise<BackupRun[]> {
  if (!cached) return collectBackupPageItems(first, requestPage);
  const known = new Map(cached.map(run => [run.operation_id, run]));
  const fresh = [...first.items];
  const volatile = new Set(cached.filter(run => !settledRunStatuses.includes(run.status)).map(run => run.operation_id));
  const done = (page: BackupPage<BackupRun>) => page.items.every(run => settledRunStatuses.includes(known.get(run.operation_id)?.status ?? "")) &&
    [...volatile].every(id => fresh.some(run => run.operation_id === id));
  await walkBackupPages(first, fresh, requestPage, done);
  const seen = new Set(fresh.map(run => run.operation_id));
  const merged = [...fresh, ...cached.filter(run => !seen.has(run.operation_id))];
  return merged.length === first.total ? merged : collectBackupPageItems(first, requestPage);
}

export type RecoveryPointFilter = { vm_id?: string; app_id?: string; repository_id?: string; search?: string; restore_test?: "passed" | "failed" | "untested" };

// loadRecoveryPoints returns every recovery point matching filter, walking Core pages.
export async function loadRecoveryPoints(api: API, clusterID: string, filter: RecoveryPointFilter, signal?: AbortSignal): Promise<BackupRecoveryPoint[]> {
  const base = `clusters/${encodeURIComponent(clusterID)}/backup-catalog?${new URLSearchParams(filter)}`;
  const response = await api<BackupCatalogPage>(base, "GET", undefined, undefined, undefined, signal);
  return collectBackupPageItems(response, (cursor, generation) => api<BackupCatalogPage>(pageURL(base, cursor, generation), "GET", undefined, undefined, undefined, signal));
}

export const recoveryPointKey = (point: Pick<BackupRecoveryPoint, "repository_id" | "id">) =>
  JSON.stringify([point.repository_id, point.id]);

export type BackupOpReply = { operation?: { id?: string }; id?: string };

export const backupOpID = (reply: BackupOpReply) => reply.operation?.id || reply.id || "";

export const rid = (prefix: string) => {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return prefix + Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("").slice(0, 20);
};

// Weekday names by Go's time.Weekday number, which the schedule rules of backup and snapshot policies use.
export const weekdayLabels = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

export const repositoryTarget = (r: BackupRepository) => {
  if (r.kind === "smb3" && r.smb_source) return `//${r.smb_source.server}/${r.smb_source.share}${r.smb_source.directory ? `/${r.smb_source.directory}` : ""}`;
  if (r.kind === "s3" && r.s3_source) return `${r.s3_source.endpoint}/${r.s3_source.bucket}${r.s3_source.prefix ? `/${r.s3_source.prefix}` : ""}`;
  if (r.kind === "sftp" && r.sftp_source) return `${r.sftp_source.host}:${r.sftp_source.port || 22}${r.sftp_source.root}`;
  if (r.gdrive_source) return [r.gdrive_source.account_email, r.gdrive_source.folder_name].filter(Boolean).join(" / ");
  const s = r.source;
  if (!s?.server || !s.export) return "—";
  return `${s.server}:${s.export}${s.directory ? `/${s.directory}` : ""}`;
};

// Application backup types and labels follow internal/protocol/backup.go.

// One application in a backup job: a decision per storage variable; a variable it lacks is undecided.
// Its own retention, when set, replaces the job's for this application.
export type BackupPolicyApp = { app_id: string; folders: Record<string, boolean>; capture_mode?: string; retention?: { keep_latest: number; keep_days?: number; protect_newer_than?: number } };

// retentionIssue checks retention as Core does: whole numbers, latest 0–365 and days 0–3650, not both 0.
export function retentionIssue(r: { keep_latest: number; keep_days?: number }) {
  const days = r.keep_days ?? 0;
  return Number.isInteger(r.keep_latest) && Number.isInteger(days) && r.keep_latest >= 0 && r.keep_latest <= 365 && days >= 0 && days <= 3650 && (r.keep_latest > 0 || days > 0)
    ? "" : "Keep from 1 to 365 latest backups, or backups from 1 to 3650 days, as whole numbers";
}
// Automatic application capture is online. Only an explicit stopped mode interrupts service.
export const captureWords = (appMode?: string, jobMode?: string) => (appMode || jobMode) === "stopped" ? "Stopped" : "Online";

// A folder an application maps, as the job editor lists it (GET .../apps/{id}/backup-folders).
export type AppBackupFolder = {
  variable: string; label?: string; container_path?: string; storage: "host" | "share"; host_id?: string;
  storage_id?: string; storage_name?: string; path?: string; operator_path?: boolean;
  shared_with?: { app_id: string; app_name: string; variable: string }[]; size: number; size_unknown?: boolean;
};
export type BackupAppVolume = {
  variable: string; label?: string; container_path?: string; storage: "host" | "share"; storage_id?: string; storage_name?: string; path?: string;
  operator_path?: boolean; filename: string; size: number; sha256: string; files: number; changed_files?: number;
};
export type BackupAppSkipped = { variable: string; label?: string; container_path?: string; storage: "host" | "share"; reason: "not-selected" | "undecided" };
export type AppRestoreFolder = {
  variable: string; label?: string; container_path?: string; action: "overwrite" | "beside" | "new" | "keep"; storage: "host" | "share";
  host_id?: string; storage_id?: string; storage_name?: string; path?: string; beside?: string;
  reason?: "not-selected" | "undecided" | "not-in-point" | "not-mapped" | "kept-data";
  kept_data?: boolean; kept_on?: string[]; kept_on_unknown?: string[];
};
export type AppRecreateRequest = {
  repository_id: string; recovery_point_id: string; host_id?: string; name?: string;
  storage?: { variable: string; target: string; path?: string }[];
  swarm_networks?: Record<string, string>;
  keep_data?: string[];
};
// POST .../apps/backup-point: the point as a restore shows it, with what would happen to each folder.
export type AppBackupPoint = {
  application: {
    id: string;
    settings: {
      name: string;
      host_ids?: string[];
      primary_network?: string;
      swarm_networks?: { network_id: string; service?: string; aliases?: string[] }[];
      storage?: { variable: string; target: string; path?: string }[];
      advanced?: { mounts?: { path: string; storage: { variable: string; target: string; path?: string } }[] };
    };
  };
  captured_at: string; consistency: string; volumes?: BackupAppVolume[]; skipped?: BackupAppSkipped[];
  restore?: AppRestoreFolder[]; refusal?: string; foreign_cluster?: boolean;
};

// Where a folder is kept, in the editor's words: "This host · host-a" or "share / folder".
export function folderLocation(f: { storage: string; host_id?: string; storage_id?: string; storage_name?: string; path?: string }, hostName: (id: string) => string) {
  return f.storage === "host" ? `This host · ${f.host_id ? hostName(f.host_id) : "host not known"}` : `${f.storage_name || f.storage_id || "Share"} / ${f.path || "—"}`;
}

// Folders on "This host" start ticked (settings and databases), share folders unticked (usually media already on a NAS).
export const defaultTicks = (folders: AppBackupFolder[]) => Object.fromEntries(folders.map(f => [f.variable, f.storage === "host"]));
// A folder the job has no decision for is undecided: skipped and reported until the operator ticks or unticks it.
export const undecided = (folders: AppBackupFolder[], decisions: Record<string, boolean>) => folders.filter(f => !(f.variable in decisions)).map(f => f.variable);
// Back up now starts from a job that holds the application, else from the default ticks; a folder the
// job has not decided takes its default tick.
export const backUpNowTicks = (folders: AppBackupFolder[], job?: Record<string, boolean>) =>
  Object.fromEntries(folders.map(f => [f.variable, job && f.variable in job ? job[f.variable] : f.storage === "host"]));

const overlaps = (a: AppBackupFolder, b: AppBackupFolder) => a.storage === "share" && b.storage === "share" && a.storage_id === b.storage_id &&
  Boolean(a.path && b.path) && (a.path === b.path || a.path!.startsWith(`${b.path}/`) || b.path!.startsWith(`${a.path}/`));
// alsoTicked names the other applications of the job that tick the same share folder, or one inside or
// around it; both backups then hold a full copy.
export function alsoTicked(folder: AppBackupFolder, others: { name: string; folders: AppBackupFolder[]; ticks: Record<string, boolean> }[]) {
  return others.filter(o => o.folders.some(f => o.ticks[f.variable] && overlaps(folder, f))).map(o => o.name);
}

const skipWords: Record<string, string> = { "not-selected": "not ticked", undecided: "not decided" };
// What an application run left out, in one line; label names a folder where its label is known.
export const skippedText = (skipped: Record<string, string>, label: (variable: string) => string = v => v) =>
  Object.entries(skipped).sort(([a], [b]) => a.localeCompare(b)).map(([variable, reason]) => `${label(variable)} (${skipWords[reason] ?? reason})`).join(", ");
const duration = (seconds: number) => seconds < 60 ? `${seconds} s` : `${Math.floor(seconds / 60)} min${seconds % 60 ? ` ${seconds % 60} s` : ""}`;
// appRunNotes says what an application run reports beyond its status: skipped folders, files that
// changed during a live copy, and how long the application was stopped.
export function appRunNotes(run: BackupRun, label?: (variable: string) => string) {
  return [
    run.app_skipped && Object.keys(run.app_skipped).length ? `Skipped folders: ${skippedText(run.app_skipped, label)}` : "",
    run.app_changed_files ? `${run.app_changed_files} file${run.app_changed_files === 1 ? "" : "s"} changed while being copied` : "",
    run.app_stopped_seconds ? `Stopped for ${duration(run.app_stopped_seconds)}` : "",
  ].filter(Boolean);
}
// A restore Core reports as succeeded can still carry an error ("restored but cannot start"): a warning, never a clean success.
export function appRunResult(run: Pick<BackupRun, "kind" | "status" | "error">): { tone: "ok" | "warn" | "bad" | "info" | "neutral"; label: string } {
  if (run.status === "cancelled") return { tone: "neutral", label: "Cancelled" };
  if (run.status === "succeeded") return run.error ? { tone: "warn", label: run.kind.startsWith("app-restore") ? "Restored with a problem" : "Succeeded with a warning" } : { tone: "ok", label: "Succeeded" };
  if (run.status === "failed") return { tone: "bad", label: "Failed" };
  if (run.status === "needs_attention") return { tone: "warn", label: "Needs attention" };
  // A pending run's error is why it has not started.
  return run.status === "pending" ? { tone: "info", label: run.error ? "Waiting" : "Running" } : { tone: "neutral", label: run.status.replace(/_/g, " ") };
}

const keepWords: Record<string, string> = {
  "not-selected": "it was not ticked in this backup", undecided: "it was not decided when this backup ran", "not-in-point": "this backup has no copy of it",
  "not-mapped": "the application no longer uses it", "kept-data": "you chose to keep the data it has now",
};
// What a restore does with one folder, as Core planned it.
export function restoreActionText(f: AppRestoreFolder) {
  if (f.action === "overwrite") return "Replaced with the backup";
  if (f.action === "beside") return `Restored beside it as ${f.beside}; the application uses the restored copy and the original folder stays as it is`;
  if (f.action === "new") return "Made new from the backup";
  return `Left as it is: ${keepWords[f.reason ?? ""] ?? f.reason ?? "no copy is restored"}`;
}
// Folders whose data the application's removal kept and the backup would replace: each asks keep or use the backup.
export const keptDataChoices = (restore: AppRestoreFolder[] | undefined) =>
  (restore ?? []).filter(f => f.kept_data && (f.action === "overwrite" || f.reason === "kept-data")).map(f => f.variable);

// recreateRequest is a recreate's choices: only a changed name and changed folder locations are sent.
export function recreateRequest(point: { repository_id: string; id: string }, original: AppBackupPoint["application"]["settings"],
  choice: { hostID: string; name: string; storage: Record<string, { target: string; path?: string }>; swarmNetworks?: Record<string, string>; keep: string[] }): AppRecreateRequest {
  const current = [...original.storage ?? [], ...(original.advanced?.mounts ?? []).map(m => m.storage)];
  const storage = Object.entries(choice.storage).filter(([variable, st]) => {
    const was = current.find(c => c.variable === variable);
    return !was || was.target !== st.target || (was.path || "") !== (st.path || "");
  }).map(([variable, st]) => ({ variable, target: st.target, ...(st.path ? { path: st.path } : {}) }));
  const swarmMap = Object.fromEntries(
    Object.entries(choice.swarmNetworks ?? {}).filter(([src, dst]) => dst !== src),
  );
  return {
    repository_id: point.repository_id, recovery_point_id: point.id,
    ...(choice.hostID ? { host_id: choice.hostID } : {}),
    ...(choice.name.trim() && choice.name.trim() !== original.name ? { name: choice.name.trim() } : {}),
    ...(storage.length ? { storage } : {}),
    ...(Object.keys(swarmMap).length ? { swarm_networks: swarmMap } : {}),
    ...(choice.keep.length ? { keep_data: [...choice.keep].sort() } : {}),
  };
}

export type BackupPolicy = {
  id: string;
  schedule_id: string;
  cluster_id: string;
  name: string;
  enabled: boolean;
  paused: boolean;
  repository_id: string;
  capture_mode: string;
  time_zone: string;
  rule: { frequency: string; hour: number; minute: number; weekdays?: number[]; every_hours?: number; month_day?: number };
  vm_ids: string[];
  retention: { keep_latest: number; keep_days?: number; protect_newer_than?: number };
  limits?: { max_concurrent?: number };
  overrides?: { vm_id: string; retention?: BackupPolicy["retention"]; capture_mode?: string }[];
  apps?: BackupPolicyApp[];
  run_requested_at?: string;
  revision: number;
  next_dispatch_at?: string;
};
