// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useMemo, useRef, useState, type ClipboardEvent, type FormEvent } from "react";
import {
  ActionIcon,
  Anchor,
  Badge,
  Box,
  Breadcrumbs,
  Button,
  Card,
  Checkbox,
  Code,
  CopyButton,
  Divider,
  Group,
  Input,
  Loader,
  Modal,
  MultiSelect,
  NumberInput,
  PasswordInput,
  Radio,
  ScrollArea,
  Select,
  SimpleGrid,
  Stack,
  Table,
  Text,
  Textarea,
  TextInput,
  Tooltip,
} from "@mantine/core";
import {
  IconBackups,
  IconCloudRepository,
  IconConsole,
  IconCopy,
  IconDelete,
  IconFile,
  IconFolder,
  IconFolderOpen,
  IconHosts,
  IconLocked,
  IconProtected,
  IconRefresh,
  IconRestore,
  IconSharedStorage,
  IconSnapshot,
  IconStart,
  IconSuccess,
  IconUnlocked,
  IconVm,
  IconWarning,
} from "../../../icons";
import { InlineAlert, ResizableDrawer, StatusBadge } from "../..";
import { allows, clusterPlace, refusal, type Access } from "../../../access";
import { appBase, appChangeBlock, sendApps, type AppsReport } from "../../../apps-model";
import { AppCapture, AppFolders, useBackupFolders } from "./AppBackupFields";
import { heldFor, sendHeld } from "../../../backup-held";
import {
  appRunNotes,
  backUpNowTicks,
  captureWords,
  backupOpID,
  backupSnapshotNotes,
  collectBackupPageItems,
  folderLocation,
  pageURL,
  pointEditable,
  pointGroup,
  pointProblem,
  restoreTestView,
  repositoryHealth,
  repositoryTarget,
  rid,
  weekdayLabels,
  type AppBackupPoint,
  type BackupFilesPage,
  type BackupKind,
  type BackupPolicy,
  type BackupRecoveryPoint,
  type BackupRepository,
  type BackupRun,
  type BackupRunPage,
} from "../../../backup-types";
import { backupKindLabel, confirmMatches, relativeTime, runLabel } from "../../../labels";
import {
  formBlocker as snapshotFormBlocker,
  keepHelp,
  keepMax,
  keepMin,
  policyBody as snapshotPolicyBody,
  policyForm as snapshotPolicyForm,
  snapshotPoliciesPath,
  type SnapshotPolicy,
  type SnapshotPolicyForm,
} from "../../../snapshot-policy-model";
import type { API, Cluster, Data, Host } from "../../../types";
import { hostDownReason } from "../../../vm-state";
import type { ToastMessage } from "../../page-types";
import { GoogleDriveIcon, repositoryOption } from "./GoogleDriveConnect";
import { useShareBrowser } from "../storage/ShareBrowser";
import {
  errorMessage,
  formatBytes,
  formatDate,
  manifestPathForPoint,
  orphanConfirmation,
  pollCleanup,
  repositoryHostAccess,
  type BackupManifestDoc,
  type CleanupPoll,
  type CleanupRecord,
  type OrphanGroup,
  type OrphanQuery,
} from "./RestoreModal";
import { LOCAL_TZ, TIME_ZONES } from "./policy-model";
import { RestoreAdvisories } from "./RestoreParts";

// Snapshot policies

export type SnapshotPolicyModalProps = {
  opened: boolean;
  onClose: () => void;
  api: API;
  cluster: Cluster;
  data: Data;
  editing: SnapshotPolicy | null;
  busy: boolean;
  unavailable: boolean;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
  onSaved: () => Promise<void>;
};

function defaultSnapshotForm(): SnapshotPolicyForm {
  return {
    name: "Nightly snapshots",
    enabled: true,
    paused: false,
    time_zone: LOCAL_TZ,
    frequency: "daily",
    hour: 2,
    minute: 0,
    weekdays: [1, 2, 3, 4, 5],
    vm_ids: [],
    keep: 7,
  };
}

export function SnapshotPolicyModal({
  opened,
  onClose,
  api,
  cluster,
  data,
  editing,
  busy,
  unavailable,
  onNotify,
  onSaved,
}: SnapshotPolicyModalProps) {
  const apiRef = useRef(api);
  apiRef.current = api;

  const held = heldFor(cluster.id);
  const heldKey = editing ? `snapshot-policy-update-${editing.id}` : "snapshot-policy-create";

  const clusterVMs = useMemo(
    () => data.vms.filter((v) => v.cluster_id === cluster.id && !v.protected),
    [data.vms, cluster.id],
  );

  const [form, setForm] = useState<SnapshotPolicyForm>(defaultSnapshotForm);
  const [submitting, setSubmitting] = useState(false);
  const [uncertain, setUncertain] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!opened) return;
    setError("");
    setUncertain(Boolean(held.bodies[heldKey]));
    setForm(editing ? snapshotPolicyForm(editing) : defaultSnapshotForm());
  }, [opened, editing?.id]);

  const patch = (next: Partial<SnapshotPolicyForm>) => {
    if (uncertain) return;
    delete held.bodies[heldKey];
    setForm((cur) => ({ ...cur, ...next }));
  };

  const vmSelectData = useMemo(() => {
    const known = clusterVMs.map((v) => ({ value: v.id, label: v.name }));
    const absent = form.vm_ids
      .filter((id) => !clusterVMs.some((v) => v.id === id))
      .map((id) => ({ value: id, label: `VM ${id.slice(0, 8)} (removed)` }));
    return [...known, ...absent];
  }, [clusterVMs, form.vm_ids]);

  const tzSelectData = useMemo(() => {
    const list = TIME_ZONES.includes(form.time_zone)
      ? TIME_ZONES
      : [form.time_zone, ...TIME_ZONES];
    return list.map((z) => ({ value: z, label: z.replace(/_/g, " ") }));
  }, [form.time_zone]);

  const blocker = unavailable
    ? "Controller inventory could not be loaded."
    : busy
      ? "Another task is already in progress."
      : snapshotFormBlocker(form);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (blocker || submitting) return;
    setSubmitting(true);
    setError("");
    try {
      const outcome = await sendHeld(
        held,
        heldKey,
        "spol",
        (requestID) => snapshotPolicyBody(form, requestID, editing?.revision),
        (body) =>
          apiRef.current<{ operation?: { id?: string } }>(
            snapshotPoliciesPath(cluster.id, editing?.id),
            editing ? "PUT" : "POST",
            body,
          ),
      );
      if ("error" in outcome) {
        const conflict =
          typeof outcome.error === "object" &&
          outcome.error !== null &&
          "status" in outcome.error &&
          (outcome.error as { status?: number }).status === 409;
        if (conflict) delete held.bodies[heldKey];
        setUncertain(!outcome.definitive && !conflict);
        setError(errorMessage(outcome.error));
        return;
      }
      setUncertain(false);
      const opID = backupOpID(outcome.reply);
      onNotify(`${form.name.trim()}: snapshot policy save requested`, {
        tone: "success",
        operationID: opID || undefined,
      });
      onClose();
      await onSaved();
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      opened={opened}
      onClose={submitting || uncertain ? () => {} : onClose}
      title={
        <Group gap="xs">
          <IconSnapshot size={22} />
          <Text fw={700} size="sm">
            {editing ? `Edit snapshot policy: ${editing.name}` : "New snapshot policy"}
          </Text>
        </Group>
      }
      size="lg"
      centered
      radius="md"
      closeOnClickOutside={!submitting && !uncertain}
      closeOnEscape={!submitting && !uncertain}
    >
      <form onSubmit={handleSubmit}>
        <Stack gap="md">
          <InlineAlert tone="warn">
            <strong>A snapshot is not a backup.</strong> Snapshots stay on the VM&apos;s own storage
            and are lost with it. Use a backup policy to copy VMs to an independent repository.
          </InlineAlert>

          <TextInput
            label="Policy name"
            required
            maxLength={100}
            value={form.name}
            disabled={submitting || uncertain}
            onChange={(e) => patch({ name: e.currentTarget.value })}
          />

          <MultiSelect
            label="Target VMs"
            placeholder="Select VMs"
            searchable
            value={form.vm_ids}
            disabled={submitting || uncertain}
            onChange={(vals) => patch({ vm_ids: vals })}
            data={vmSelectData}
          />

          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
            <Select
              label="Frequency"
              value={form.frequency}
              disabled={submitting || uncertain}
              onChange={(val) => {
                if (val === "daily" || val === "weekly") patch({ frequency: val });
              }}
              data={[
                { value: "daily", label: "Daily" },
                { value: "weekly", label: "Weekly" },
              ]}
            />
            <Select
              label="Time zone"
              searchable
              value={form.time_zone}
              disabled={submitting || uncertain}
              onChange={(val) => {
                if (val) patch({ time_zone: val });
              }}
              data={tzSelectData}
            />
          </SimpleGrid>

          {form.frequency === "weekly" && (
            <Box>
              <Text size="xs" fw={600} mb={6}>
                Weekdays
              </Text>
              <Group gap={6} wrap="wrap">
                {weekdayLabels.map((label, idx) => (
                  <Button
                    key={label}
                    type="button"
                    size="compact-xs"
                    variant={form.weekdays.includes(idx) ? "filled" : "default"}
                    color="nexBlue"
                    disabled={submitting || uncertain}
                    onClick={() =>
                      patch({
                        weekdays: form.weekdays.includes(idx)
                          ? form.weekdays.filter((d) => d !== idx)
                          : [...form.weekdays, idx].sort(),
                      })
                    }
                  >
                    {label}
                  </Button>
                ))}
              </Group>
            </Box>
          )}

          <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="sm">
            <NumberInput
              label="Hour (0–23)"
              min={0}
              max={23}
              value={form.hour}
              disabled={submitting || uncertain}
              onChange={(val) => {
                if (typeof val === "number") patch({ hour: val });
              }}
            />
            <NumberInput
              label="Minute (0–59)"
              min={0}
              max={59}
              value={form.minute}
              disabled={submitting || uncertain}
              onChange={(val) => {
                if (typeof val === "number") patch({ minute: val });
              }}
            />
            <NumberInput
              label={`Keep (${keepMin}–${keepMax})`}
              min={keepMin}
              max={keepMax}
              value={form.keep}
              disabled={submitting || uncertain}
              onChange={(val) => {
                if (typeof val === "number") patch({ keep: val });
              }}
              description={keepHelp}
              inputWrapperOrder={["label", "input", "description", "error"]}
            />
          </SimpleGrid>

          <Radio.Group
            label="Schedule status"
            value={!form.enabled || form.paused ? "paused" : "active"}
            onChange={(val) =>
              patch(
                val === "paused"
                  ? { enabled: true, paused: true }
                  : { enabled: true, paused: false },
              )
            }
          >
            <Group gap="md" mt={4}>
              <Radio value="active" label="Active (take snapshots on schedule)" disabled={submitting || uncertain} />
              <Radio value="paused" label="Paused" disabled={submitting || uncertain} />
            </Group>
          </Radio.Group>

          {blocker && (
            <InlineAlert tone="warn">
              <Text size="xs">{blocker}</Text>
            </InlineAlert>
          )}
          {error && (
            <InlineAlert tone="error">
              {error}
            </InlineAlert>
          )}

          <Group justify="flex-end" gap="sm">
            <Button variant="default" onClick={onClose} disabled={submitting || uncertain}>
              Cancel
            </Button>
            <Button
              type="submit"
              color="nexBlue"
              loading={submitting}
              disabled={Boolean(blocker) || submitting}
            >
              {uncertain ? "Retry save" : "Save snapshot policy"}
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

// Repository registration and replacement

const VALID_REPO_ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const INVALID_BACKUP_TEXT = /[\p{Cc}\p{Cs}]/u;
const validHost = (v: string) => v !== "" && !/[\s/\\@]/.test(v);
const validComponent = (v: string) => v !== "" && v !== "." && v !== ".." && !/[/\\]/.test(v);
const validRelative = (p: string) => p.split("/").every(validComponent);
const validSMBDomain = (v: string) =>
  v.length <= 253 && !/[\s\p{Cc}/\\=,;'"`$&|<>()]/u.test(v);
const normalizeCertSHA = (v: string) =>
  v.trim().replace(/^sha256 fingerprint=/i, "").replace(/[:\s]/g, "").toLowerCase();

function validateS3Endpoint(endpoint: string): string {
  if (!/^https:\/\//i.test(endpoint)) {
    return "Enter an HTTPS endpoint such as https://objects.example.test.";
  }
  const rest = endpoint.slice("https://".length);
  if (/[?#]/.test(rest)) return "Remove the query string or fragment.";
  if (rest.includes("/")) return "Enter only the HTTPS origin here (no path).";
  if (rest.includes("@")) return "Remove credentials from the endpoint; use the access key fields.";
  if (/[\s\\%]/.test(rest) || INVALID_BACKUP_TEXT.test(rest)) return "Enter a valid HTTPS host.";
  try {
    new URL(endpoint);
    return "";
  } catch {
    return "Enter a valid HTTPS host name or IP address.";
  }
}

export type RepositoryModalProps = {
  opened: boolean;
  onClose: () => void;
  api: API;
  cluster: Cluster;
  data: Data;
  access: Access;
  repos: BackupRepository[];
  replacing: BackupRepository | null;
  busy: boolean;
  unavailable: boolean;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
  onSaved: () => Promise<void>;
  onGoogleDrive: () => void;
};

const destinations: { kind: BackupKind; label: string; Icon?: typeof IconHosts }[] = [
  { kind: "nfs", label: "NFS export", Icon: IconHosts },
  { kind: "smb3", label: "SMB3 share", Icon: IconSharedStorage },
  { kind: "s3", label: "S3 bucket", Icon: IconCloudRepository },
  { kind: "sftp", label: "SFTP server", Icon: IconConsole },
  { kind: "gdrive", label: "Google Drive" },
];

export function RepositoryModal({
  opened,
  onClose,
  api,
  cluster,
  data,
  access,
  repos,
  replacing,
  busy,
  unavailable,
  onNotify,
  onSaved,
  onGoogleDrive,
}: RepositoryModalProps) {
  const apiRef = useRef(api);
  apiRef.current = api;

  const place = useMemo(() => clusterPlace(data, cluster.id), [data, cluster.id]);
  const canConfigure = allows(access, "backup.configure", place);
  const canSubmitCreds = allows(access, "storage.credentials", place);
  const master = data.hosts.find((h) => h.id === cluster.master_host_id);
  const browseWhy = !allows(access, "storage.manage", place)
    ? refusal("browse storage servers")
    : unavailable || !master || master.revoked || master.connection !== "fresh"
      ? "The cluster master must be connected to browse the server."
      : "";

  const [name, setName] = useState("");
  const [repoID, setRepoID] = useState("");
  const [replaceConfirm, setReplaceConfirm] = useState("");
  const [kind, setKind] = useState<BackupKind>("nfs");
  const [server, setServer] = useState("");
  const [exportPath, setExportPath] = useState("");
  const [share, setShare] = useState("");
  const [directory, setDirectory] = useState("");
  const [endpoint, setEndpoint] = useState("");
  const [bucket, setBucket] = useState("");
  const [prefix, setPrefix] = useState("");
  const [region, setRegion] = useState("");
  const [certificate, setCertificate] = useState("");
  const [port, setPort] = useState("");
  const [root, setRoot] = useState("");
  const [hostKey, setHostKey] = useState("");
  const [username, setUsername] = useState("");
  const [domain, setDomain] = useState("");
  const [secret, setSecret] = useState("");
  const [sshKey, setSshKey] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [uncertain, setUncertain] = useState(false);
  const [error, setError] = useState("");

  const createBodyRef = useRef<Record<string, unknown> | null>(null);
  const credReceiptRef = useRef("");
  const reqIDsRef = useRef<{ create?: string; cred?: string }>({});

  const resetHeld = () => {
    createBodyRef.current = null;
    credReceiptRef.current = "";
    reqIDsRef.current = {};
    setUncertain(false);
  };

  const shareBrowser = useShareBrowser({
    api,
    clusterID: cluster.id,
    hostID: cluster.master_host_id,
    server,
    credentials: { username: username.trim(), secret, ...(domain.trim() ? { domain: domain.trim() } : {}) },
    onSelect: (shareKind, container, dir) => {
      resetHeld();
      if (shareKind === "smb") setShare(container);
      else setExportPath(container);
      setDirectory(dir);
    },
  });

  useEffect(() => {
    if (!opened) return;
    resetHeld();
    shareBrowser.close();
    setError("");
    setSecret("");
    setSshKey("");
    setReplaceConfirm("");
    if (replacing) {
      setName(replacing.name);
      setRepoID(replacing.id);
      setKind(replacing.kind);
      setServer(
        replacing.kind === "nfs"
          ? replacing.source?.server ?? ""
          : replacing.kind === "smb3"
            ? replacing.smb_source?.server ?? ""
            : replacing.kind === "sftp"
              ? replacing.sftp_source?.host ?? ""
              : "",
      );
      setExportPath(replacing.source?.export ?? "");
      setShare(replacing.smb_source?.share ?? "");
      setDirectory(
        replacing.kind === "smb3"
          ? replacing.smb_source?.directory ?? ""
          : replacing.source?.directory ?? "",
      );
      setEndpoint(replacing.s3_source?.endpoint ?? "");
      setBucket(replacing.s3_source?.bucket ?? "");
      setPrefix(replacing.s3_source?.prefix ?? "");
      setRegion(replacing.s3_source?.region ?? "");
      setCertificate(replacing.s3_source?.certificate_sha256 ?? "");
      setPort(replacing.sftp_source?.port ? String(replacing.sftp_source.port) : "");
      setRoot(replacing.sftp_source?.root ?? "");
      setHostKey(replacing.sftp_source?.host_key_sha256 ?? "");
      setUsername("");
      setDomain("");
    } else {
      setName("");
      setRepoID("");
      setKind("nfs");
      setServer("");
      setExportPath("");
      setShare("");
      setDirectory("");
      setEndpoint("");
      setBucket("");
      setPrefix("");
      setRegion("");
      setCertificate("");
      setPort("");
      setRoot("");
      setHostKey("");
      setUsername("");
      setDomain("");
    }
  }, [opened, replacing?.id]);

  const existing = repos.find((r) => r.id === repoID.trim());

  const builtSource = useMemo(() => {
    const srv = server.trim();
    const dir = directory.trim();
    switch (kind) {
      case "nfs": {
        const exp = exportPath.trim();
        return srv && exp && !/[/\\]/.test(srv) && !dir.startsWith("/") && !dir.includes("..")
          ? { source: { server: srv, export: exp, ...(dir ? { directory: dir } : {}) } }
          : null;
      }
      case "smb3": {
        const sh = share.trim();
        return validHost(srv) && validComponent(sh) && (!dir || validRelative(dir))
          ? { smb_source: { server: srv, share: sh, ...(dir ? { directory: dir } : {}) } }
          : null;
      }
      case "s3": {
        const ep = endpoint.trim();
        const bkt = bucket.trim();
        const pfx = prefix.trim();
        const reg = region.trim();
        const cert = normalizeCertSHA(certificate);
        if (
          (ep !== existing?.s3_source?.endpoint && validateS3Endpoint(ep)) ||
          !validComponent(bkt) ||
          (pfx && !validRelative(pfx)) ||
          !/^[a-z0-9-]{0,32}$/.test(reg) ||
          (certificate.trim() && !/^[0-9a-f]{64}$/.test(cert))
        ) {
          return null;
        }
        return {
          s3_source: {
            endpoint: ep,
            bucket: bkt,
            ...(pfx ? { prefix: pfx } : {}),
            ...(reg ? { region: reg } : {}),
            ...(cert ? { certificate_sha256: cert } : {}),
          },
        };
      }
      case "sftp": {
        const rt = root.trim();
        const hk = hostKey.trim();
        const pNum = Number(port);
        if (
          !validHost(srv) ||
          !(rt === "/" || (rt.startsWith("/") && validRelative(rt.slice(1)))) ||
          !/^SHA256:[A-Za-z0-9+/]{43}$/.test(hk) ||
          (port && (!Number.isInteger(pNum) || pNum < 1 || pNum > 65535))
        ) {
          return null;
        }
        return {
          sftp_source: {
            host: srv,
            root: rt,
            host_key_sha256: hk,
            ...(port ? { port: pNum } : {}),
          },
        };
      }
      // Google Drive has its own wizard.
      case "gdrive":
        return null;
    }
  }, [kind, server, exportPath, share, directory, endpoint, bucket, prefix, region, certificate, port, root, hostKey, existing]);

  const blocker = useMemo(() => {
    if (!canConfigure) return refusal("configure backup repositories");
    if (kind !== "nfs" && !canSubmitCreds) return refusal("submit storage credentials");
    if (unavailable) return "Controller inventory could not be loaded.";
    if (busy) return "Another task is already in progress.";
    if (createBodyRef.current) return "";
    if (!name.trim()) return "Enter a repository name.";
    if (repoID.trim() && !VALID_REPO_ID.test(repoID.trim())) {
      return "Repository ID must start with a letter or digit and use only letters, digits, - or _.";
    }
    if (existing && !confirmMatches(replaceConfirm, existing.id)) {
      return `Type ${existing.id} to confirm replacing credentials or pin on this repository.`;
    }
    if (!builtSource) return "Complete all required destination fields with valid values.";
    if (kind !== "nfs") {
      if (!username.trim()) {
        return kind === "s3" ? "Enter the Access key ID." : "Enter a username.";
      }
      if (kind === "smb3" && (username.includes("=") || !validSMBDomain(domain.trim()))) {
        return "SMB username cannot contain '=' and domain must be valid.";
      }
      if (!credReceiptRef.current) {
        if (kind === "sftp" && !sshKey.trim()) return "Paste the SSH private key.";
        if (kind !== "sftp" && !secret) {
          return kind === "s3" ? "Enter the Secret access key." : "Enter the password.";
        }
      }
    }
    return "";
  }, [
    canConfigure,
    kind,
    canSubmitCreds,
    unavailable,
    busy,
    name,
    repoID,
    existing,
    replaceConfirm,
    builtSource,
    username,
    domain,
    sshKey,
    secret,
  ]);

  const handleS3Paste = (event: ClipboardEvent<HTMLInputElement>) => {
    const pasted = event.clipboardData.getData("text/plain").trim();
    if (!/^https:\/\//i.test(pasted)) return;
    const slash = pasted.indexOf("/", "https://".length);
    if (slash < 0 || slash === pasted.length - 1) return;
    event.preventDefault();
    resetHeld();
    const ep = pasted.slice(0, slash);
    const parts = pasted.slice(slash + 1).split("/");
    setEndpoint(ep);
    if (parts[0] && !bucket) setBucket(decodeURIComponent(parts[0]));
    if (parts.length > 1 && !prefix) setPrefix(parts.slice(1).map(decodeURIComponent).join("/"));
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (blocker || submitting) return;
    setSubmitting(true);
    setError("");
    try {
      if (!createBodyRef.current) {
        reqIDsRef.current.create ??= rid("brepo");
        if (kind !== "nfs") reqIDsRef.current.cred ??= rid("bcred");
        createBodyRef.current = {
          request_id: reqIDsRef.current.create,
          id: repoID.trim() || rid("brepo"),
          name: name.trim(),
          kind,
          ...builtSource!,
          ...(reqIDsRef.current.cred ? { credential_request_id: reqIDsRef.current.cred } : {}),
          ...(existing ? { replace_confirmation: existing.id } : {}),
        };
      }
      const body = createBodyRef.current as Record<string, unknown>;
      if (body.credential_request_id && !credReceiptRef.current) {
        const credentials =
          kind === "sftp"
            ? { username: username.trim(), ssh_private_key: sshKey }
            : {
                username: username.trim(),
                secret,
                ...(kind === "smb3" && domain.trim() ? { domain: domain.trim() } : {}),
              };
        const sourceFields = Object.fromEntries(
          Object.entries(body).filter(([k]) => k.endsWith("_source")),
        );
        const receiptReply = await apiRef.current<{ receipt: string }>(
          "storage/credentials",
          "POST",
          {
            request_id: body.credential_request_id,
            registration_request_id: `backup-credential:${String(body.kind)}:${String(body.request_id)}`,
            cluster_id: cluster.id,
            host_id: cluster.master_host_id,
            repository_id: body.id,
            credentials,
            repository: { name: body.name, ...sourceFields },
          },
        );
        credReceiptRef.current = receiptReply.receipt;
        body.credential_ref = receiptReply.receipt;
        // Clear secrets immediately from browser state once Core issues the receipt.
        setSecret("");
        setSshKey("");
      }
      const reply = await apiRef.current<{ operation?: { id?: string } }>(
        `clusters/${encodeURIComponent(cluster.id)}/backup-repositories`,
        "POST",
        body,
      );
      const opID = backupOpID(reply);
      onNotify(`Backup repository ${String(body.name)}: registration requested`, {
        tone: "success",
        operationID: opID || undefined,
      });
      resetHeld();
      onClose();
      await onSaved();
    } catch (err) {
      const status = (err as { status?: number } | null)?.status;
      if (typeof status === "number" && status >= 400 && status < 500 && status !== 409) {
        resetHeld();
      } else {
        setUncertain(true);
      }
      setError(errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  const fieldsDisabled = submitting || uncertain;

  return (
    <Modal
      opened={opened}
      onClose={fieldsDisabled ? () => {} : onClose}
      title={
        <Group gap="xs">
          <IconCloudRepository size={22} />
          <Text fw={700} size="sm">
            {replacing
              ? `Update credentials / pin: ${replacing.name}`
              : "Add backup repository"}
          </Text>
        </Group>
      }
      size="lg"
      centered
      radius="md"
      closeOnClickOutside={!fieldsDisabled}
      closeOnEscape={!fieldsDisabled}
    >
      <form onSubmit={handleSubmit}>
        <Stack gap="md">
          {uncertain && (
            <InlineAlert tone="warn">
              It is not known whether the registration arrived. Retrying is safe; it is applied only once.
            </InlineAlert>
          )}

          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
            <TextInput
              label="Repository name"
              required
              maxLength={100}
              value={name}
              disabled={fieldsDisabled}
              onChange={(e) => {
                resetHeld();
                setName(e.currentTarget.value);
              }}
            />
            <TextInput
              label="Repository ID (optional)"
              placeholder="Generated automatically when empty"
              description="Enter an existing ID only to replace its saved credentials, SFTP host key, or S3 certificate pin."
              inputWrapperOrder={["label", "input", "description", "error"]}
              value={repoID}
              maxLength={64}
              disabled={fieldsDisabled || Boolean(replacing)}
              onChange={(e) => {
                resetHeld();
                setRepoID(e.currentTarget.value);
              }}
            />
          </SimpleGrid>

          <Input.Wrapper label="Destination type" labelElement="div">
            <SimpleGrid cols={{ base: 2, xs: 5 }} spacing="xs" role="group" aria-label="Destination type">
              {destinations.map(({ kind: k, label, Icon }) => {
                const why = k === "gdrive" && !canSubmitCreds ? refusal("submit storage credentials") : "";
                return (
                  <Tooltip key={k} label={why} disabled={!why}>
                    <button
                      type="button"
                      className="gd-kind"
                      aria-pressed={kind === k}
                      aria-disabled={Boolean(why) || undefined}
                      disabled={fieldsDisabled || Boolean(replacing)}
                      onClick={() => {
                        if (why || k === kind) return;
                        if (k === "gdrive") {
                          onGoogleDrive();
                          return;
                        }
                        resetHeld();
                        shareBrowser.close();
                        setDirectory("");
                        setKind(k);
                      }}
                    >
                      {Icon ? <Icon size={22} /> : <GoogleDriveIcon size={22} />}
                      {label}
                    </button>
                  </Tooltip>
                );
              })}
            </SimpleGrid>
          </Input.Wrapper>

          {existing && (
            <InlineAlert
              tone="warn"
              title={`Replacing credentials on ${existing.name}`}
            >
              <Stack gap="xs">
                <Text size="xs">
                  The destination must match the registered location. Type{" "}
                  <Code fz="xs">{existing.id}</Code> below to confirm.
                </Text>
                <TextInput
                  aria-label={`Type ${existing.id} to confirm replacing credentials`}
                  size="xs"
                  placeholder={existing.id}
                  value={replaceConfirm}
                  disabled={fieldsDisabled}
                  onChange={(e) => setReplaceConfirm(e.currentTarget.value)}
                  autoComplete="off"
                />
              </Stack>
            </InlineAlert>
          )}

          {kind === "nfs" && (
            <Stack gap="sm">
              <Group align="flex-end" gap="sm" wrap="wrap">
                <TextInput
                  label="NFS server"
                  required
                  placeholder="backup.example.test"
                  style={{ flex: "1 1 200px" }}
                  value={server}
                  disabled={fieldsDisabled}
                  onChange={(e) => {
                    resetHeld();
                    shareBrowser.close();
                    setServer(e.currentTarget.value);
                  }}
                />
                <Tooltip label={browseWhy} disabled={!browseWhy} withArrow>
                  <Button
                    type="button"
                    size="sm"
                    variant="light"
                    color="nexBlue"
                    leftSection={<IconFolderOpen size={14} />}
                    disabled={fieldsDisabled || Boolean(browseWhy) || !server.trim()}
                    onClick={() => void shareBrowser.browse("nfs")}
                  >
                    Browse exports
                  </Button>
                </Tooltip>
              </Group>
              <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
                <TextInput
                  label="Export path"
                  required
                  placeholder="/exports/backups"
                  value={exportPath}
                  disabled={fieldsDisabled}
                  onChange={(e) => {
                    resetHeld();
                    setExportPath(e.currentTarget.value);
                  }}
                />
                <TextInput
                  label="Directory within export (optional)"
                  placeholder="cluster-a"
                  value={directory}
                  disabled={fieldsDisabled}
                  onChange={(e) => {
                    resetHeld();
                    setDirectory(e.currentTarget.value);
                  }}
                />
              </SimpleGrid>
            </Stack>
          )}

          {kind === "smb3" && (
            <Stack gap="sm">
              <TextInput
                label="SMB server"
                required
                placeholder="nas.example.test"
                value={server}
                disabled={fieldsDisabled}
                onChange={(e) => {
                  resetHeld();
                  shareBrowser.close();
                  setServer(e.currentTarget.value);
                }}
              />
              <Text size="xs" c="dimmed" mt={-4}>
                Credentials are delivered directly to the Nex Core cluster master, never stored in
                Controller.
              </Text>
              <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
                <TextInput
                  label="Username"
                  required
                  autoComplete="username"
                  value={username}
                  disabled={fieldsDisabled}
                  onChange={(e) => {
                    resetHeld();
                    setUsername(e.currentTarget.value);
                  }}
                />
                <PasswordInput
                  label="Password"
                  required={!credReceiptRef.current}
                  autoComplete="new-password"
                  value={secret}
                  disabled={fieldsDisabled}
                  onChange={(e) => {
                    resetHeld();
                    setSecret(e.currentTarget.value);
                  }}
                />
                <TextInput
                  label="Domain (optional)"
                  placeholder="Leave blank for local accounts"
                  value={domain}
                  disabled={fieldsDisabled}
                  onChange={(e) => {
                    resetHeld();
                    setDomain(e.currentTarget.value);
                  }}
                />
                <Box style={{ display: "flex", alignItems: "flex-end" }}>
                  <Tooltip label={browseWhy} disabled={!browseWhy} withArrow>
                    <Button
                      type="button"
                      size="sm"
                      variant="light"
                      color="nexBlue"
                      fullWidth
                      leftSection={<IconFolderOpen size={14} />}
                      disabled={
                        fieldsDisabled ||
                        Boolean(browseWhy) ||
                        !server.trim() ||
                        !username.trim() ||
                        !secret
                      }
                      onClick={() => void shareBrowser.browse("smb")}
                    >
                      Browse shared folders
                    </Button>
                  </Tooltip>
                </Box>
              </SimpleGrid>
              <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
                <TextInput
                  label="Share"
                  required
                  placeholder="backups"
                  value={share}
                  disabled={fieldsDisabled}
                  onChange={(e) => {
                    resetHeld();
                    setShare(e.currentTarget.value);
                  }}
                />
                <TextInput
                  label="Directory within share (optional)"
                  value={directory}
                  disabled={fieldsDisabled}
                  onChange={(e) => {
                    resetHeld();
                    setDirectory(e.currentTarget.value);
                  }}
                />
              </SimpleGrid>
            </Stack>
          )}

          {shareBrowser.panel}

          {kind === "s3" && (
            <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
              <TextInput
                label="HTTPS endpoint"
                required
                placeholder="https://objects.example.test"
                value={endpoint}
                disabled={fieldsDisabled}
                onPaste={handleS3Paste}
                onChange={(e) => {
                  resetHeld();
                  setEndpoint(e.currentTarget.value);
                }}
                description="Paste a path-style URL to autofill bucket and prefix."
                inputWrapperOrder={["label", "input", "description", "error"]}
              />
              <TextInput
                label="Bucket"
                required
                value={bucket}
                disabled={fieldsDisabled}
                onChange={(e) => {
                  resetHeld();
                  setBucket(e.currentTarget.value);
                }}
              />
              <TextInput
                label="Prefix (optional)"
                value={prefix}
                disabled={fieldsDisabled}
                onChange={(e) => {
                  resetHeld();
                  setPrefix(e.currentTarget.value);
                }}
              />
              <TextInput
                label="Region (optional)"
                placeholder="us-east-1"
                value={region}
                disabled={fieldsDisabled}
                onChange={(e) => {
                  resetHeld();
                  setRegion(e.currentTarget.value);
                }}
              />
              <TextInput
                label="Certificate SHA-256 pin (optional)"
                placeholder="64 hex chars for self-signed endpoints"
                value={certificate}
                disabled={fieldsDisabled}
                onChange={(e) => {
                  resetHeld();
                  setCertificate(e.currentTarget.value);
                }}
              />
            </SimpleGrid>
          )}

          {kind === "sftp" && (
            <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
              <TextInput
                label="SFTP host"
                required
                placeholder="backup.example.test"
                value={server}
                disabled={fieldsDisabled}
                onChange={(e) => {
                  resetHeld();
                  setServer(e.currentTarget.value);
                }}
              />
              <TextInput
                label="Port (optional)"
                placeholder="22"
                value={port}
                disabled={fieldsDisabled}
                onChange={(e) => {
                  resetHeld();
                  setPort(e.currentTarget.value);
                }}
              />
              <TextInput
                label="Repository root path"
                required
                placeholder="/backups"
                value={root}
                disabled={fieldsDisabled}
                onChange={(e) => {
                  resetHeld();
                  setRoot(e.currentTarget.value);
                }}
              />
              <TextInput
                label="Pinned SSH host key fingerprint"
                required
                placeholder="SHA256:..."
                value={hostKey}
                disabled={fieldsDisabled}
                onChange={(e) => {
                  resetHeld();
                  setHostKey(e.currentTarget.value);
                }}
              />
            </SimpleGrid>
          )}

          {(kind === "s3" || kind === "sftp") && (
            <>
              <Divider label="Credentials (delivered directly to Nex Core master, never stored in Controller)" labelPosition="left" />
              <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
                <TextInput
                  label={kind === "s3" ? "Access key ID" : "Username"}
                  required
                  autoComplete="username"
                  value={username}
                  disabled={fieldsDisabled}
                  onChange={(e) => {
                    resetHeld();
                    setUsername(e.currentTarget.value);
                  }}
                />
                {kind === "sftp" ? (
                  <Textarea
                    label="SSH private key"
                    required={!credReceiptRef.current}
                    minRows={3}
                    autosize
                    maxRows={6}
                    value={sshKey}
                    disabled={fieldsDisabled}
                    onChange={(e) => {
                      resetHeld();
                      setSshKey(e.currentTarget.value);
                    }}
                    placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                  />
                ) : (
                  <PasswordInput
                    label={kind === "s3" ? "Secret access key" : "Password"}
                    required={!credReceiptRef.current}
                    autoComplete="new-password"
                    value={secret}
                    disabled={fieldsDisabled}
                    onChange={(e) => {
                      resetHeld();
                      setSecret(e.currentTarget.value);
                    }}
                  />
                )}
              </SimpleGrid>
            </>
          )}

          {blocker && (
            <InlineAlert tone="warn" py="xs">
              {blocker}
            </InlineAlert>
          )}
          {error && (
            <InlineAlert tone="error" py="xs">
              {error}
            </InlineAlert>
          )}

          <Group justify="flex-end" gap="sm" mt="xs">
            <Button variant="default" onClick={onClose} disabled={fieldsDisabled}>
              Cancel
            </Button>
            <Button
              type="submit"
              color="nexBlue"
              loading={submitting}
              disabled={Boolean(blocker) || submitting}
            >
              {uncertain ? "Retry registration" : replacing ? "Save credentials" : "Register repository"}
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

// On-demand backups can run with or without a policy.

type BackupCapacity = {
  snapshot: { volumes: { available_bytes?: number; required_bytes?: number }[]; error?: string };
};

export type BackupNowModalProps = {
  opened: boolean;
  onClose: () => void;
  api: API;
  cluster: Cluster;
  data: Data;
  access: Access;
  repos: BackupRepository[];
  policies: BackupPolicy[];
  initialTarget?: string;
  appReport?: AppsReport;
  busy: boolean;
  unavailable: boolean;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
  onSubmitted: () => Promise<void>;
};

export function BackupNowModal({
  opened,
  onClose,
  api,
  cluster,
  data,
  access,
  repos,
  policies,
  initialTarget = "",
  appReport,
  busy,
  unavailable,
  onNotify,
  onSubmitted,
}: BackupNowModalProps) {
  const apiRef = useRef(api);
  apiRef.current = api;

  const place = useMemo(() => clusterPlace(data, cluster.id), [data, cluster.id]);
  const canRunStandalone = allows(access, "backup.run", place);
  const canRunPolicy = allows(access, "backup.configure", place);
  const held = heldFor(cluster.id);

  const clusterVMs = useMemo(
    () => data.vms.filter((v) => v.cluster_id === cluster.id && !v.protected),
    [data.vms, cluster.id],
  );

  const [target, setTarget] = useState(initialTarget);
  const vmID = target.startsWith("vm:") ? target.slice(3) : "";
  const appID = target.startsWith("app:") ? target.slice(4) : "";
  const targetApp = appReport?.applications.find(a => a.application.id === appID);
  const canReadApps = allows(access, "app.read", place);
  const appPolicy = policies.find(p => p.apps?.some(a => a.app_id === appID));
  const [appCapture, setAppCapture] = useState("crash");
  const [ticks, setTicks] = useState<Record<string, boolean>>();
  const folders = useBackupFolders(api, cluster.id, opened && canReadApps && targetApp && !appReport?.stale ? [appID] : []);
  const appFolders = folders.lists?.[appID];
  const appTicks = ticks ?? backUpNowTicks(appFolders ?? [], appPolicy?.apps?.find(a => a.app_id === appID)?.folders);
  const [policyID, setPolicyID] = useState("");
  const [repoID, setRepoID] = useState("");
  const [consistency, setConsistency] = useState<"auto" | "stopped" | "crash" | "quiesced">("auto");
  const [capacity, setCapacity] = useState<BackupCapacity | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  function chooseTarget(key: string) {
    setError("");
    setTarget(key);
    setPolicyID("");
    const policy = key.startsWith("app:") && policies.find(p => p.apps?.some(a => a.app_id === key.slice(4)));
    setRepoID((policy && policy.repository_id) || (repos.length === 1 ? repos[0].id : ""));
    setConsistency("auto");
    setAppCapture("crash");
    setTicks(undefined);
    setCapacity(null);
  }

  useEffect(() => {
    if (opened) chooseTarget(initialTarget);
  }, [opened]);

  const applicablePolicies = useMemo(
    () => policies.filter((p) => vmID && p.vm_ids?.includes(vmID)),
    [policies, vmID],
  );
  const chosenPolicy = applicablePolicies.find((p) => p.id === policyID);
  const effectiveRepoID = chosenPolicy ? chosenPolicy.repository_id : repoID;
  const effectiveRepo = repos.find((r) => r.id === effectiveRepoID);
  const targetVM = clusterVMs.find((v) => v.id === vmID);
  const targetHost = data.hosts.find((h) => h.id === targetVM?.host_id);

  // Show shared storage needed for the snapshot before an S3 backup.
  useEffect(() => {
    if (!opened || !vmID || effectiveRepo?.kind !== "s3" || targetVM?.freshness !== "fresh") {
      setCapacity(null);
      return;
    }
    const controller = new AbortController();
    void apiRef
      .current<BackupCapacity>(
        `vms/${encodeURIComponent(vmID)}/backup-capacity`,
        "GET",
        undefined,
        undefined,
        undefined,
        controller.signal,
      )
      .then((res) => {
        if (!controller.signal.aborted) setCapacity(res);
      })
      .catch(() => {
        if (!controller.signal.aborted) setCapacity(null);
      });
    return () => controller.abort();
  }, [opened, vmID, effectiveRepo?.kind, targetVM?.freshness]);

  const blocker = useMemo(() => {
    if (unavailable) return "Controller inventory could not be loaded.";
    if (busy) return "Another task is already in progress.";
    if (appID) {
      if (!canReadApps || !canRunStandalone) return refusal("back up applications");
      if (!appReport || !targetApp) return "The selected application is unavailable.";
      return appChangeBlock(targetApp, appReport, unavailable) || folders.blocker ||
        (!effectiveRepo ? "Select a backup repository." : "");
    }
    if (!vmID || !targetVM) return "Select a workload in this cluster.";
    if (policyID && !canRunPolicy) return refusal("run a backup policy");
    if (!policyID && !canRunStandalone) return refusal("back up VMs");
    if (!effectiveRepoID) return "Select a backup repository.";
    if (targetVM.state !== "shut off" && targetVM.state !== "running") {
      return `Guest must be running or shut off (observed ${targetVM.state}).`;
    }
    if (targetVM.freshness !== "fresh") return "Current VM state is unknown.";
    if (!targetHost || targetHost.revoked || targetHost.connection !== "fresh") {
      return hostDownReason(targetHost);
    }
    return "";
  }, [unavailable, busy, appID, canReadApps, appReport, targetApp, folders.blocker, effectiveRepo, vmID, targetVM, policyID, canRunPolicy, canRunStandalone, effectiveRepoID, targetHost]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (blocker || submitting || (!targetVM && !targetApp)) return;
    setSubmitting(true);
    setError("");
    try {
      if (targetApp && appFolders) {
        const operationID = await sendApps(apiRef.current, `${appBase(cluster.id, appID)}/backup`, "POST", {
          repository_id: repoID, consistency: appCapture, folders: appTicks,
        });
        onNotify(`Backup requested for ${targetApp.application.settings.name}.`, {
          tone: "info", operationID: operationID || undefined,
        });
      } else if (!targetVM) {
        return;
      } else if (chosenPolicy) {
        const key = `run-${chosenPolicy.id}-${targetVM.id}`;
        const outcome = await sendHeld(
          held,
          key,
          "brun",
          (request_id) => ({ request_id, vm_id: targetVM.id }),
          (body) =>
            apiRef.current<{ operation?: { id?: string } }>(
              `clusters/${encodeURIComponent(cluster.id)}/backup-policies/${encodeURIComponent(chosenPolicy.id)}/run-now`,
              "POST",
              body,
            ),
        );
        if ("error" in outcome) {
          setError(errorMessage(outcome.error));
          return;
        }
        onNotify(`${chosenPolicy.name} (${targetVM.name}): backup requested`, {
          tone: "info",
          operationID: backupOpID(outcome.reply) || undefined,
        });
      } else {
        const key = `backup-now-${targetVM.id}`;
        const outcome = await sendHeld(
          held,
          key,
          "bnow",
          (request_id) => ({ request_id, repository_id: repoID, consistency }),
          (body) =>
            apiRef.current<{ operation?: { id?: string } }>(
              `vms/${encodeURIComponent(targetVM.id)}/backup`,
              "POST",
              body,
            ),
        );
        if ("error" in outcome) {
          setError(errorMessage(outcome.error));
          return;
        }
        onNotify(`${targetVM.name}: standalone backup requested`, {
          tone: "info",
          operationID: backupOpID(outcome.reply) || undefined,
        });
      }
      onClose();
      await onSubmitted();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      opened={opened}
      onClose={submitting ? () => {} : onClose}
      title="Back up now"
      size="md"
      centered
      radius="md"
    >
      <form onSubmit={handleSubmit}>
        <Stack gap="md">
          <Select
            label="Workload"
            required
            searchable
            placeholder="Select a VM or application"
            value={target || null}
            disabled={submitting}
            onChange={val => chooseTarget(val ?? "")}
            data={[
              ...clusterVMs.map(v => ({
                value: `vm:${v.id}`, label: `${v.name} · VM (${v.freshness === "fresh" ? v.state : "unknown"})`,
              })),
              ...(canReadApps ? appReport?.applications ?? [] : []).map(({ application: a }) => ({
                value: `app:${a.id}`, label: `${a.settings.name} · Application`,
              })),
            ]}
          />

          {!appID && <Select
            label="Action"
            value={policyID}
            disabled={submitting || !vmID}
            onChange={(val) => setPolicyID(val ?? "")}
            data={[
              { value: "", label: "Standalone backup (not part of a policy)" },
              ...applicablePolicies.map((p) => ({
                value: p.id,
                label: `Run policy: ${p.name}`,
                disabled: !canRunPolicy,
              })),
            ]}
          />}

          {!policyID && (
            <>
              <Select
                label="Repository"
                required
                placeholder="Select repository"
                value={repoID || null}
                disabled={submitting}
                onChange={(val) => setRepoID(val ?? "")}
                data={repos.map((r) => ({
                  value: r.id,
                  label: `${r.name} (${backupKindLabel(r.kind)} · ${repositoryHealth(r)})`,
                }))}
                leftSection={repos.find((r) => r.id === repoID)?.kind === "gdrive" ? <GoogleDriveIcon size={18} /> : undefined}
                renderOption={repositoryOption(repos)}
              />
              {appID ? (
                <>
                  <AppCapture value={appCapture} disabled={submitting} onChange={setAppCapture} />
                  {appPolicy && (
                    <Text size="xs" c="dimmed">The repository and folders start from {appPolicy.name}. Changes apply only to this backup.</Text>
                  )}
                  {appFolders && <AppFolders repositoryKind={effectiveRepo?.kind} data={data} folders={appFolders} ticks={appTicks}
                    onChange={setTicks} disabled={submitting} />}
                </>
              ) : <Select
                label="Capture consistency"
                value={consistency}
                disabled={submitting}
                onChange={(val) => {
                  if (val) setConsistency(val as typeof consistency);
                }}
                data={[
                  { value: "auto", label: "Automatic (recommended)" },
                  { value: "quiesced", label: "Quiesced (guest agent)" },
                  { value: "crash", label: "Online (crash-consistent)" },
                  { value: "stopped", label: "Stopped only" },
                ]}
              />}
            </>
          )}

          {effectiveRepo?.health?.error && (
            <InlineAlert tone="warn">
              {effectiveRepo.health.error}
            </InlineAlert>
          )}
          {effectiveRepo?.kind === "s3" && capacity && (
            <InlineAlert tone="info" title="VM snapshot space">
              <Text size="xs">Core sends the snapshot directly to S3. The VM needs room for new writes during the backup.</Text>
              {capacity.snapshot.volumes.map((volume, index) => (
                <Text key={index} size="xs">
                  Shared storage {index + 1} · {formatBytes(volume.available_bytes)} free · {formatBytes(volume.required_bytes)} required
                </Text>
              ))}
              {capacity.snapshot.error && <Text size="xs">{capacity.snapshot.error}</Text>}
            </InlineAlert>
          )}

          {blocker && (
            <InlineAlert tone="warn">
              <Text size="xs">{blocker}</Text>
            </InlineAlert>
          )}
          {error && (
            <InlineAlert tone="error">
              {error}
            </InlineAlert>
          )}

          <Group justify="flex-end" gap="sm">
            <Button variant="default" onClick={onClose} disabled={submitting}>
              Cancel
            </Button>
            <Button
              type="submit"
              color="nexBlue"
              leftSection={<IconStart size={14} />}
              loading={submitting}
              disabled={Boolean(blocker) || submitting}
            >
              Start backup
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

// Recovery point details

export type PointExplorerDrawerProps = {
  opened: boolean;
  onClose: () => void;
  api: API;
  cluster: Cluster;
  data: Data;
  access: Access;
  point: BackupRecoveryPoint | null;
  repos: BackupRepository[];
  onOpenRestore: (point: BackupRecoveryPoint, verifyPreset?: boolean) => void;
  onRecreateApp: (point: BackupRecoveryPoint) => void;
  onToggleProtect: (point: BackupRecoveryPoint) => Promise<void>;
  onDeletePoint: (point: BackupRecoveryPoint) => void;
  busy: boolean;
};

export function PointExplorerDrawer({
  opened,
  onClose,
  api,
  cluster,
  data,
  access,
  point,
  repos,
  onOpenRestore,
  onRecreateApp,
  onToggleProtect,
  onDeletePoint,
  busy,
}: PointExplorerDrawerProps) {
  const apiRef = useRef(api);
  apiRef.current = api;

  const place = useMemo(() => clusterPlace(data, cluster.id), [data, cluster.id]);
  const canConfigure = allows(access, "backup.configure", place);
  const canDelete = allows(access, "backup.delete", place);
  const canRestoreNew = allows(access, "restore.new", place);
  const canReadApps = allows(access, "app.read", place);

  const [manifest, setManifest] = useState<BackupManifestDoc | null>(null);
  const [manifestRaw, setManifestRaw] = useState<string>("");
  const [manifestWithheld, setManifestWithheld] = useState("");
  const [manifestLoading, setManifestLoading] = useState(false);
  const [manifestError, setManifestError] = useState("");
  const [showRaw, setShowRaw] = useState(false);
  const [pointRuns, setPointRuns] = useState<BackupRun[] | null>(null);
  const [runsError, setRunsError] = useState("");
  const [appDetail, setAppDetail] = useState<AppBackupPoint | null>(null);
  const [protecting, setProtecting] = useState(false);

  useEffect(() => {
    if (!opened || !point) return;
    const controller = new AbortController();
    setManifest(null);
    setManifestRaw("");
    setManifestWithheld("");
    setManifestError("");
    setShowRaw(false);
    setPointRuns(null);
    setRunsError("");
    setAppDetail(null);

    // Load point-specific run history.
    const runsBase = `clusters/${encodeURIComponent(cluster.id)}/backup-runs?recovery_point_id=${encodeURIComponent(point.id)}`;
    void apiRef
      .current<BackupRunPage>(runsBase, "GET", undefined, undefined, undefined, controller.signal)
      .then((first) =>
        collectBackupPageItems(first, (cursor, gen) =>
          apiRef.current<BackupRunPage>(
            pageURL(runsBase, cursor, gen),
            "GET",
            undefined,
            undefined,
            undefined,
            controller.signal,
          ),
        ),
      )
      .then((list) => {
        if (!controller.signal.aborted) setPointRuns(list);
      })
      .catch((e) => {
        if (!controller.signal.aborted) setRunsError(errorMessage(e));
      });

    // Load manifest.json via repository file explorer.
    if (canConfigure) {
      setManifestLoading(true);
      const query = new URLSearchParams({ path: manifestPathForPoint(point), read: "1" });
      const filePath = `clusters/${encodeURIComponent(cluster.id)}/backup-repositories/${encodeURIComponent(point.repository_id)}/files?${query}`;
      void apiRef
        .current<BackupFilesPage>(filePath, "GET", undefined, undefined, undefined, controller.signal)
        .then((page) => {
          if (controller.signal.aborted) return;
          if (page.withheld) {
            setManifestWithheld(page.withheld);
          } else if (page.content) {
            try {
              const parsed = JSON.parse(page.content) as BackupManifestDoc;
              setManifest(parsed);
              setManifestRaw(JSON.stringify(parsed, null, 2));
            } catch {
              setManifestRaw(page.content);
            }
          }
        })
        .catch((e) => {
          if (!controller.signal.aborted) setManifestError(errorMessage(e));
        })
        .finally(() => {
          if (!controller.signal.aborted) setManifestLoading(false);
        });
    }

    // For application points, load app folder details when permitted.
    if (point.source_kind === "app" && canReadApps) {
      void apiRef
        .current<AppBackupPoint>(
          `clusters/${encodeURIComponent(cluster.id)}/apps/backup-point`,
          "POST",
          { repository_id: point.repository_id, recovery_point_id: point.id },
          undefined,
          undefined,
          controller.signal,
        )
        .then((detail) => {
          if (!controller.signal.aborted) setAppDetail(detail);
        })
        .catch(() => {});
    }

    return () => controller.abort();
  }, [opened, point?.id, point?.repository_id, cluster.id, canConfigure, canReadApps]);

  if (!point) return null;

  const isApp = point.source_kind === "app";
  const editable = pointEditable(point);
  const problem = pointProblem(point);
  const repo = repos.find((r) => r.id === point.repository_id);
  const verification = restoreTestView(point);
  const hostName = (id: string) => data.hosts.find((h) => h.id === id)?.hostname || id;

  return (
    <ResizableDrawer
      opened={opened}
      onClose={onClose}
      position="right"
      size="lg"
      title={
        <Group gap="xs">
          <IconBackups size={22} />
          <Box>
            <Text fw={700} size="sm" lh={1.2}>
              {isApp ? point.source_app_name || point.source_app_id : point.source_vm_name || point.source_vm_id}
            </Text>
            <Text size="11px" c="dimmed">
              Captured {formatDate(point.captured_at)}
            </Text>
          </Box>
        </Group>
      }
    >
      <Stack gap="md">
        {/* Action bar */}
        <Group gap="xs" wrap="wrap">
          {isApp && point.source_app_id && (
            <Button size="xs" color="nexBlue" leftSection={<IconRestore size={14} />}
              disabled={!canRestoreNew || !canReadApps || Boolean(problem) || busy}
              onClick={() => onRecreateApp(point)}>Recreate application…</Button>
          )}
          {!isApp && (
            <>
              <Button
                size="xs"
                color="nexBlue"
                leftSection={<IconRestore size={14} />}
                disabled={!canRestoreNew || Boolean(problem) || busy}
                onClick={() => onOpenRestore(point, false)}
              >
                Restore as new
              </Button>
              <Button
                size="xs"
                variant="light"
                color="teal"
                leftSection={<IconProtected size={14} />}
                disabled={!canRestoreNew || Boolean(problem) || busy}
                onClick={() => onOpenRestore(point, true)}
              >
                Test restore (verify)
              </Button>
            </>
          )}
          {editable && (
            <Button
              size="xs"
              variant="default"
              leftSection={point.protected ? <IconUnlocked size={14} /> : <IconLocked size={14} />}
              loading={protecting}
              disabled={
                busy ||
                protecting ||
                (point.protected ? !canDelete : !canConfigure)
              }
              onClick={async () => {
                setProtecting(true);
                try {
                  await onToggleProtect(point);
                } finally {
                  setProtecting(false);
                }
              }}
            >
              {point.protected ? "Unprotect" : "Protect"}
            </Button>
          )}
          {editable && (
            <Button
              size="xs"
              variant="light"
              color="red"
              leftSection={<IconDelete size={14} />}
              disabled={!canDelete || busy}
              onClick={() => onDeletePoint(point)}
            >
              Delete
            </Button>
          )}
        </Group>

        {problem && <InlineAlert tone="error">{problem}</InlineAlert>}

        {canConfigure && <InlineAlert
          tone={
            verification.status === "verified"
              ? "ok"
              : verification.status === "failed"
                ? "error"
                : verification.status === "covered" ? "info" : "warn"
          }
          title={
            <Group gap="xs">
              <Text size="xs" fw={700}>
                Restore verification:
              </Text>
              <StatusBadge status={verification.status} label={verification.label} size="xs" />
            </Group>
          }
        >
          <Text size="xs">{verification.detail}</Text>
        </InlineAlert>}

        {/* Point metadata */}
        <Card className="nex-card" padding="sm" radius="md">
          <Text size="xs" fw={700} mb="xs">
            Recovery point metadata
          </Text>
          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="xs">
            <Box>
              <Text size="11px" c="dimmed">Point ID</Text>
              <Code fz="xs">{point.id}</Code>
            </Box>
            <Box>
              <Text size="11px" c="dimmed">Repository</Text>
              <Text size="xs" fw={600}>{repo?.name || point.repository_id}</Text>
            </Box>
            <Box>
              <Text size="11px" c="dimmed">Type &amp; consistency</Text>
              <Group gap={4} mt={2}>
                <Badge size="xs" variant="light" color="nexBlue">
                  {point.backup_type === "incremental" ? "Incremental" : "Full"}
                </Badge>
                <Badge size="xs" variant="light" color="gray">
                  {isApp ? captureWords(point.consistency) : point.consistency}
                </Badge>
                {point.protected && (
                  <Badge size="xs" variant="light" color="teal">
                    Protected
                  </Badge>
                )}
              </Group>
            </Box>
            {canConfigure && <>
            <Box>
              <Text size="11px" c="dimmed">Recorded size</Text>
              <Text size="xs" fw={600}>{formatBytes(point.size_bytes)}</Text>
            </Box>
            <Box>
              <Text size="11px" c="dimmed">Repository folder</Text>
              <Code fz="xs">{point.path}</Code>
            </Box>
            <Box>
              <Text size="11px" c="dimmed">Manifest SHA-256</Text>
              <Code fz="xs">{point.manifest_sha256.slice(0, 20)}…</Code>
            </Box>
            </>}
            {point.chain && (
              <>
                <Box>
                  <Text size="11px" c="dimmed">CBT chain depth</Text>
                  <Text size="xs" fw={600}>
                    Depth {point.chain.depth} (root {point.chain.root_id.slice(0, 12)}…)
                  </Text>
                </Box>
                {point.chain.parent_id && (
                  <Box>
                    <Text size="11px" c="dimmed">Parent point</Text>
                    <Code fz="xs">{point.chain.parent_id}</Code>
                  </Box>
                )}
              </>
            )}
          </SimpleGrid>
        </Card>

        {/* Manifest disks & VM config */}
        {canConfigure && !isApp && (
          <Card className="nex-card" padding="sm" radius="md">
            <Group justify="space-between" mb="xs">
              <Text size="xs" fw={700}>
                Manifest disks &amp; captured configuration
              </Text>
              {manifestRaw && (
                <Button size="compact-xs" variant="subtle" onClick={() => setShowRaw((v) => !v)}>
                  {showRaw ? "Hide JSON" : "Raw manifest.json"}
                </Button>
              )}
            </Group>
            {manifestLoading && (
              <Group gap="xs">
                <Loader size="xs" color="nexBlue" />
                <Text size="xs" c="dimmed">Reading manifest.json from repository…</Text>
              </Group>
            )}
            {manifestError && (
              <Text size="xs" c="dimmed">Manifest unavailable: {manifestError}</Text>
            )}
            {manifestWithheld && (
              <Text size="xs" c="dimmed">Withheld by Core: {manifestWithheld}</Text>
            )}
            {manifest && !showRaw && (
              <Stack gap="sm">
                {manifest.captured_spec && (
                  <Group gap="xs" wrap="wrap">
                    {manifest.captured_spec.cpu ? (
                      <Badge size="xs" variant="light" color="nexBlue">
                        {manifest.captured_spec.cpu.count} vCPU
                      </Badge>
                    ) : null}
                    {manifest.captured_spec.memory ? (
                      <Badge size="xs" variant="light" color="nexBlue">
                        {manifest.captured_spec.memory.size_mib} MiB RAM
                      </Badge>
                    ) : null}
                    {manifest.captured_spec.boot ? (
                      <Badge size="xs" variant="light" color="gray">
                        {manifest.captured_spec.boot.firmware.toUpperCase()}
                      </Badge>
                    ) : null}
                    {manifest.captured_spec.guest_os ? (
                      <Badge size="xs" variant="light" color="gray">
                        {manifest.captured_spec.guest_os}
                      </Badge>
                    ) : null}
                    {manifest.cbt?.checkpoint ? (
                      <Badge size="xs" variant="light" color="violet">
                        CBT: {manifest.cbt.checkpoint}
                      </Badge>
                    ) : null}
                  </Group>
                )}

                {manifest.disks && manifest.disks.length > 0 && (
                  <Table.ScrollContainer minWidth={420}>
                    <Table className="nex-table" fz="xs" verticalSpacing={4}>
                      <Table.Thead>
                        <Table.Tr>
                          <Table.Th>Target</Table.Th>
                          <Table.Th>File</Table.Th>
                          <Table.Th>Format</Table.Th>
                          <Table.Th>Disk size</Table.Th>
                          <Table.Th>Backup size</Table.Th>
                        </Table.Tr>
                      </Table.Thead>
                      <Table.Tbody>
                        {manifest.disks.map((d, i) => (
                          <Table.Tr key={d.target}>
                            <Table.Td><Code fz="xs">{d.target}</Code></Table.Td>
                            <Table.Td><Code fz="xs">{d.filename}</Code></Table.Td>
                            <Table.Td>{d.format || "qcow2"}</Table.Td>
                            <Table.Td>{manifest.captured_spec?.disks?.[i] ? `${manifest.captured_spec.disks[i].size_gib} GiB` : "—"}</Table.Td>
                            <Table.Td>{formatBytes(d.size)}</Table.Td>
                          </Table.Tr>
                        ))}
                      </Table.Tbody>
                    </Table>
                  </Table.ScrollContainer>
                )}

                {manifest.firmware && manifest.firmware.length > 0 && (
                  <Text size="xs" c="dimmed">
                    Firmware artifacts: {manifest.firmware.map((f) => f.filename).join(", ")}
                  </Text>
                )}
              </Stack>
            )}
            {showRaw && manifestRaw && (
              <ScrollArea.Autosize mah={260}>
                <Code block fz="xs">{manifestRaw}</Code>
              </ScrollArea.Autosize>
            )}
          </Card>
        )}

        {/* Application point folders */}
        {isApp && appDetail && (
          <Card className="nex-card" padding="sm" radius="md">
            <Text size="xs" fw={700} mb="xs">
              Application folders ({appDetail.volumes?.length ?? 0} backed up)
            </Text>
            {appDetail.volumes && appDetail.volumes.length > 0 ? (
              <Table.ScrollContainer minWidth={420}>
                <Table className="nex-table" fz="xs" verticalSpacing={4}>
                  <Table.Thead>
                    <Table.Tr>
                      <Table.Th>Folder</Table.Th>
                      <Table.Th>Location</Table.Th>
                      <Table.Th>Files</Table.Th>
                      <Table.Th>Size</Table.Th>
                    </Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {appDetail.volumes.map((v) => (
                      <Table.Tr key={v.variable}>
                        <Table.Td fw={600}>{v.label || v.variable}</Table.Td>
                        <Table.Td>{folderLocation(v, hostName)}</Table.Td>
                        <Table.Td>{v.files}</Table.Td>
                        <Table.Td>{formatBytes(v.size)}</Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              </Table.ScrollContainer>
            ) : (
              <Text size="xs" c="dimmed">Settings only (no volume archives).</Text>
            )}
          </Card>
        )}

        {/* Point run history */}
        <Card className="nex-card" padding="sm" radius="md">
          <Text size="xs" fw={700} mb="xs">
            Core run history for this point
          </Text>
          {runsError && <Text size="xs" c="red">{runsError}</Text>}
          {pointRuns === null && !runsError && (
            <Group gap="xs">
              <Loader size="xs" color="nexBlue" />
              <Text size="xs" c="dimmed">Loading point runs…</Text>
            </Group>
          )}
          {pointRuns && pointRuns.length === 0 && (
            <Text size="xs" c="dimmed">No runs recorded on this cluster for this point.</Text>
          )}
          {pointRuns && pointRuns.length > 0 && (
            <Stack gap="xs">
              {pointRuns.map((run) => {
                const snap = backupSnapshotNotes(run);
                const appNotes = appRunNotes(run);
                return (
                  <Box
                    key={run.operation_id}
                    p="xs"
                    style={{
                      backgroundColor: "var(--nex-surface-subtle)",
                      borderRadius: "var(--mantine-radius-sm)",
                      border: "1px solid var(--nex-border-subtle)",
                    }}
                  >
                    <Group justify="space-between" gap="xs">
                      <Text size="xs" fw={600}>{runLabel(run)}</Text>
                      <StatusBadge
                        status={run.status === "succeeded" && run.error ? "warning" : run.status}
                        size="xs"
                      />
                    </Group>
                    <Text size="11px" c="dimmed">
                      {formatDate(run.updated_at)} · Op <Code fz="10px">{run.operation_id}</Code>
                    </Text>
                    {run.error && (
                      <Text size="xs" c={run.status === "pending" ? "dimmed" : "red"} mt={2}>{run.error}</Text>
                    )}
                    {run.full_reason && <Text size="11px" c="dimmed">Full backup: {run.full_reason}</Text>}
                    <RestoreAdvisories items={run.advisories} />
                    {snap.taken && <Text size="11px" c="dimmed">{snap.taken}</Text>}
                    {snap.warning && <Text size="11px" c="orange">{snap.warning}</Text>}
                    {appNotes.length > 0 && (
                      <Text size="11px" c="dimmed">{appNotes.join(" · ")}</Text>
                    )}
                  </Box>
                );
              })}
            </Stack>
          )}
        </Card>
      </Stack>
    </ResizableDrawer>
  );
}

// Read-only repository browser

export type RepositoryExplorerDrawerProps = {
  opened: boolean;
  onClose: () => void;
  api: API;
  clusterID: string;
  repo: BackupRepository | null;
};

export function RepositoryExplorerDrawer({
  opened,
  onClose,
  api,
  clusterID,
  repo,
}: RepositoryExplorerDrawerProps) {
  const apiRef = useRef(api);
  apiRef.current = api;

  const [path, setPath] = useState("");
  const [readingFile, setReadingFile] = useState(false);
  const [page, setPage] = useState<BackupFilesPage | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const abortRef = useRef<AbortController | null>(null);

  const loadPath = async (nextPath: string, read: boolean, after = "") => {
    if (!repo) return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setPath(nextPath);
    setReadingFile(read);
    setLoading(true);
    setError("");
    if (!after) setPage(null);
    const query = new URLSearchParams({ path: nextPath });
    if (after) query.set("after", after);
    if (read) query.set("read", "1");
    const url = `clusters/${encodeURIComponent(clusterID)}/backup-repositories/${encodeURIComponent(repo.id)}/files?${query}`;
    try {
      const reply = await apiRef.current<BackupFilesPage>(
        url,
        "GET",
        undefined,
        undefined,
        undefined,
        controller.signal,
      );
      if (controller.signal.aborted) return;
      setPage((cur) =>
        after && cur ? { ...reply, entries: [...cur.entries, ...reply.entries] } : reply,
      );
    } catch (e) {
      if (!controller.signal.aborted) setError(errorMessage(e));
    } finally {
      if (abortRef.current === controller) setLoading(false);
    }
  };

  useEffect(() => {
    if (!opened || !repo) return;
    void loadPath("", false);
    return () => abortRef.current?.abort();
  }, [opened, repo?.id, clusterID]);

  if (!repo) return null;

  const segments = path ? path.split("/") : [];
  const fileEntry = readingFile ? page?.entries[0] : undefined;
  const pretty = (content: string) => {
    try {
      return JSON.stringify(JSON.parse(content), null, 2);
    } catch {
      return content;
    }
  };

  return (
    <ResizableDrawer
      opened={opened}
      onClose={onClose}
      position="right"
      size="lg"
      title={
        <Group gap="xs">
          <IconFolder size={22} />
          <Text fw={700} size="sm">
            Backup Explorer: {repo.name}
          </Text>
        </Group>
      }
    >
      <Stack gap="md">
        <Text size="xs" c="dimmed">
          Read-only view of files stored on this repository as reported by the cluster master
          (including other clusters&apos; folders, manifests, and control files).
        </Text>

        <Breadcrumbs separator="/">
          <Anchor
            size="xs"
            fw={600}
            component="button"
            type="button"
            onClick={() => void loadPath("", false)}
          >
            {repo.name}
          </Anchor>
          {segments.map((seg, idx) => {
            const target = segments.slice(0, idx + 1).join("/");
            const isLast = idx === segments.length - 1;
            return isLast ? (
              <Text key={target} size="xs" fw={600} ff="monospace">
                {seg}
              </Text>
            ) : (
              <Anchor
                key={target}
                size="xs"
                ff="monospace"
                component="button"
                type="button"
                onClick={() => void loadPath(target, false)}
              >
                {seg}
              </Anchor>
            );
          })}
        </Breadcrumbs>

        {loading && (
          <Group gap="xs">
            <Loader size="xs" color="nexBlue" />
            <Text size="xs" c="dimmed">Loading repository listing…</Text>
          </Group>
        )}

        {error && (
          <InlineAlert tone="error">
            <Group justify="space-between">
              <Text size="xs">{error}</Text>
              <Button size="compact-xs" variant="light" color="red" onClick={() => void loadPath(path, readingFile)}>
                Retry
              </Button>
            </Group>
          </InlineAlert>
        )}

        {page && !readingFile && (
          page.entries.length === 0 ? (
            <Text size="xs" c="dimmed">This folder is empty.</Text>
          ) : (
            <Table.ScrollContainer minWidth={420}>
              <Table className="nex-table" highlightOnHover verticalSpacing="xs">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Name</Table.Th>
                    <Table.Th>Type</Table.Th>
                    <Table.Th>Size</Table.Th>
                    <Table.Th>Modified</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {page.entries.map((entry) => (
                    <Table.Tr key={`${entry.type}:${entry.name}`}>
                      <Table.Td>
                        <Group gap={6} wrap="nowrap">
                          {entry.type === "dir" ? <IconFolder size={14} /> : <IconFile size={14} />}
                          {entry.type === "other" ? (
                            <Text size="xs" ff="monospace">{entry.name}</Text>
                          ) : (
                            <Anchor
                              size="xs"
                              ff="monospace"
                              component="button"
                              type="button"
                              onClick={() =>
                                void loadPath(
                                  path ? `${path}/${entry.name}` : entry.name,
                                  entry.type === "file",
                                )
                              }
                            >
                              {entry.name}
                            </Anchor>
                          )}
                        </Group>
                      </Table.Td>
                      <Table.Td>
                        <Badge size="xs" variant="light" color={entry.type === "dir" ? "nexBlue" : "gray"}>
                          {entry.type === "dir" ? "Folder" : entry.type === "file" ? "File" : "Other"}
                        </Badge>
                      </Table.Td>
                      <Table.Td>{entry.type === "dir" ? "-" : formatBytes(entry.size)}</Table.Td>
                      <Table.Td>{entry.modified ? formatDate(entry.modified) : "-"}</Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </Table.ScrollContainer>
          )
        )}

        {page && !readingFile && page.next && (
          <Button
            size="xs"
            variant="light"
            loading={loading}
            onClick={() => void loadPath(path, false, page.next)}
          >
            Load more
          </Button>
        )}

        {fileEntry && page && (
          <Stack gap="xs">
            <Group gap="md">
              <Text size="xs" c="dimmed">Size: <strong>{formatBytes(fileEntry.size)}</strong></Text>
              <Text size="xs" c="dimmed">Modified: <strong>{formatDate(fileEntry.modified)}</strong></Text>
            </Group>
            {page.withheld ? (
              <InlineAlert tone="warn">
                Withheld by Core: {page.withheld}
              </InlineAlert>
            ) : page.content !== undefined ? (
              <ScrollArea.Autosize mah={440}>
                <Code block fz="xs">{pretty(page.content)}</Code>
              </ScrollArea.Autosize>
            ) : (
              <InlineAlert tone="info" color="gray">
                Binary or non-metadata file ({formatBytes(fileEntry.size)}). Nex Core only previews
                its own small manifests and control files.
              </InlineAlert>
            )}
          </Stack>
        )}
      </Stack>
    </ResizableDrawer>
  );
}

// Recovery point deletion requires an exact confirmation.

// Every backup by name up to ten; past that, one line per workload with its count and time range.
export function deletionTargets(points: BackupRecoveryPoint[]): string[] {
  const name = (p: BackupRecoveryPoint) =>
    p.source_app_name || p.source_vm_name || p.source_app_id || p.source_vm_id || p.id;
  if (points.length <= 10) return points.map((p) => `${name(p)} · ${formatDate(p.captured_at)} · ${p.id}`);
  const groups = new Map<string, BackupRecoveryPoint[]>();
  for (const p of points) groups.set(pointGroup(p), [...(groups.get(pointGroup(p)) ?? []), p]);
  return [...groups.values()].map((list) => {
    const times = list.map((p) => p.captured_at).sort();
    const id = list[0].source_app_id || list[0].source_vm_id || list[0].id;
    return `${name(list[0])} (${id.slice(0, 8)}): ${list.length} ${list.length === 1 ? "backup" : "backups"}, ${formatDate(times[0])}${list.length > 1 ? ` to ${formatDate(times[times.length - 1])}` : ""}`;
  });
}

export type DeletePointsModalProps = {
  opened: boolean;
  disabled: boolean;
  onClose: () => void;
  api: API;
  clusterID: string;
  points: BackupRecoveryPoint[];
  repos: BackupRepository[];
  onSettled: () => Promise<void>;
};

export function DeletePointsModal({
  opened,
  disabled,
  onClose,
  api,
  clusterID,
  points,
  repos,
  onSettled,
}: DeletePointsModalProps) {
  const apiRef = useRef(api);
  apiRef.current = api;
  const held = heldFor(clusterID);

  const [includeProtected, setIncludeProtected] = useState(false);
  const [typed, setTyped] = useState("");
  const [working, setWorking] = useState(false);
  const [error, setError] = useState("");
  const [results, setResults] = useState<
    { repoID: string; requestID?: string; status: string; error?: string; poll?: CleanupPoll }[]
  >([]);

  useEffect(() => {
    if (!opened) return;
    setIncludeProtected(false);
    setTyped("");
    setWorking(false);
    setError("");
    setResults([]);
  }, [opened, points.length]);

  const toDelete = useMemo(
    () => points.filter((p) => includeProtected || !p.protected),
    [points, includeProtected],
  );
  const protectedTotal = useMemo(() => points.filter((p) => p.protected).length, [points]);
  const confirmation = orphanConfirmation(
    toDelete.length,
    includeProtected ? protectedTotal : 0,
    includeProtected,
  );
  const repoName = (id: string) => repos.find((r) => r.id === id)?.name || id;

  // Poll queued cleanups until settled.
  const activeKey = results
    .filter(
      (r) =>
        r.status === "queued" &&
        r.requestID &&
        !(r.poll && ("refusal" in r.poll || "stalled" in r.poll || r.poll.record.status !== "running")),
    )
    .map((r) => `${r.repoID}:${r.requestID}`)
    .join("|");

  useEffect(() => {
    if (!activeKey) return;
    const timer = window.setInterval(() => {
      void Promise.all(
        results.map(async (item) => {
          if (item.status !== "queued" || !item.requestID) return item;
          if (
            item.poll &&
            ("refusal" in item.poll || "stalled" in item.poll || item.poll.record.status !== "running")
          ) {
            return item;
          }
          const base = `clusters/${encodeURIComponent(clusterID)}/backup-repositories/${encodeURIComponent(item.repoID)}`;
          try {
            const poll = await pollCleanup(apiRef.current, base, item.requestID);
            return poll ? { ...item, poll } : item;
          } catch {
            return item;
          }
        }),
      ).then((updated) => {
        setResults(updated);
        const allSettled = updated.every(
          (r) =>
            r.status !== "queued" ||
            (r.poll &&
              ("refusal" in r.poll || "stalled" in r.poll || r.poll.record.status !== "running")),
        );
        if (allSettled) void onSettled();
      });
    }, 2000);
    return () => window.clearInterval(timer);
  }, [activeKey, clusterID]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (disabled || working || !toDelete.length || !confirmMatches(typed, confirmation)) return;
    setWorking(true);
    setError("");
    const byRepo = new Map<string, BackupRecoveryPoint[]>();
    for (const p of toDelete) {
      byRepo.set(p.repository_id, [...(byRepo.get(p.repository_id) ?? []), p]);
    }
    try {
      const entries = await Promise.all(
        [...byRepo.entries()].map(async ([repoID, list]) => {
          const ids = list.map((p) => p.id);
          const prot = list.filter((p) => p.protected).length;
          const key = `delete-points-${repoID}-${includeProtected}-${ids.join(",")}`;
          const base = `clusters/${encodeURIComponent(clusterID)}/backup-repositories/${encodeURIComponent(repoID)}`;
          const outcome = await sendHeld(
            held,
            key,
            "bdel",
            (request_id) => ({
              request_id,
              recovery_point_ids: ids,
              include_protected: includeProtected,
              confirmation: orphanConfirmation(ids.length, prot, includeProtected),
              recovery_points: ids.length,
              protected_points: prot,
            }),
            (body) => apiRef.current(`${base}/orphan-cleanups`, "POST", body),
          );
          if ("error" in outcome) {
            return {
              repoID,
              status: outcome.definitive ? "refused" : "uncertain",
              error: errorMessage(outcome.error),
            };
          }
          return { repoID, requestID: outcome.body.request_id, status: "queued" };
        }),
      );
      setResults(entries);
    } finally {
      setWorking(false);
    }
  };

  return (
    <Modal
      opened={opened}
      onClose={working ? () => {} : onClose}
      title={`Delete ${points.length} backup${points.length === 1 ? "" : "s"}?`}
      size="md"
      centered
      radius="md"
      closeOnClickOutside={!working}
      closeOnEscape={!working}
    >
      <form onSubmit={handleSubmit}>
        <Stack gap="md">
          <InlineAlert tone="error">
            Deleting removes backup data from the repository permanently and cannot be undone.
          </InlineAlert>

          {!results.length ? (
            <>
              {toDelete.length > 0 && (
                <Box component="ul" my={0} pl="md" style={{ maxHeight: 180, overflowY: "auto" }} tabIndex={0} aria-label="Backups to delete">
                  {deletionTargets(toDelete).map((line) => <Text component="li" size="xs" key={line}>{line}</Text>)}
                </Box>
              )}
              {protectedTotal > 0 && (
                <Checkbox
                  label={`Include ${protectedTotal} protected backup${protectedTotal === 1 ? "" : "s"}`}
                  checked={includeProtected}
                  disabled={working}
                  onChange={(e) => {
                    setIncludeProtected(e.currentTarget.checked);
                    setTyped("");
                  }}
                />
              )}
              {toDelete.length === 0 ? (
                <Text size="xs" c="dimmed">
                  Every selected backup is protected. Tick &ldquo;Include protected backups&rdquo; to
                  delete them.
                </Text>
              ) : (
                <Stack gap={6}>
                  <Group gap="xs" wrap="wrap">
                    <Text size="xs" fw={600}>Type exact text to confirm:</Text>
                    <Code fz="xs">{confirmation}</Code>
                    <CopyButton value={confirmation} timeout={1800}>
                      {({ copied, copy }) => (
                        <Tooltip label={copied ? "Copied" : "Copy"} withArrow>
                          <ActionIcon size="sm" variant="subtle" onClick={copy} aria-label="Copy confirmation">
                            {copied ? (
                              <IconSuccess size={14} aria-hidden="true" />
                            ) : (
                              <IconCopy size={14} aria-hidden="true" />
                            )}
                          </ActionIcon>
                        </Tooltip>
                      )}
                    </CopyButton>
                  </Group>
                  <TextInput
                    aria-label={`Type ${confirmation} to confirm deletion`}
                    value={typed}
                    onChange={(e) => setTyped(e.currentTarget.value)}
                    placeholder={confirmation}
                    autoComplete="off"
                    disabled={working}
                  />
                </Stack>
              )}
            </>
          ) : (
            <Stack gap="xs">
              {results.map((r) => (
                <Card key={r.repoID} className="nex-card" padding="xs" radius="md">
                  <Group justify="space-between">
                    <Text size="xs" fw={600}>{repoName(r.repoID)}</Text>
                    <StatusBadge
                      status={
                        r.poll
                          ? "refusal" in r.poll
                            ? "failed"
                            : "stalled" in r.poll
                              ? "needs_attention"
                              : r.poll.record.status
                          : r.status
                      }
                      size="xs"
                    />
                  </Group>
                  {r.error && <Text size="xs" c="red">{r.error}</Text>}
                  {r.poll && "refusal" in r.poll && <Text size="xs" c="red">{r.poll.refusal}</Text>}
                  {r.poll && "record" in r.poll && r.poll.record.error && (
                    <Text size="xs" c="red">{r.poll.record.error}</Text>
                  )}
                </Card>
              ))}
            </Stack>
          )}

          {error && <InlineAlert tone="error">{error}</InlineAlert>}

          <Group justify="flex-end" gap="sm">
            <Button variant="default" onClick={onClose} disabled={working}>
              {results.length ? "Close" : "Cancel"}
            </Button>
            {!results.length && (
              <Button
                type="submit"
                color="red"
                loading={working}
                disabled={disabled || working || !toDelete.length || !confirmMatches(typed, confirmation)}
              >
                Delete {toDelete.length} backup{toDelete.length === 1 ? "" : "s"}
              </Button>
            )}
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

// Orphaned VM backups

export type OrphanCleanupModalProps = {
  opened: boolean;
  disabled: boolean;
  onClose: () => void;
  api: API;
  clusterID: string;
  repo: BackupRepository | null;
  canRecreateApp: boolean;
  onRecreateApp: (appID: string, name: string, repositoryID: string) => void;
  onSettled: () => Promise<void>;
};

export function OrphanCleanupModal({
  opened,
  disabled,
  onClose,
  api,
  clusterID,
  repo,
  onSettled,
  canRecreateApp,
  onRecreateApp,
}: OrphanCleanupModalProps) {
  const apiRef = useRef(api);
  apiRef.current = api;

  const [query, setQuery] = useState<OrphanQuery | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [includeProtected, setIncludeProtected] = useState(false);
  const [typed, setTyped] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [submittedID, setSubmittedID] = useState("");
  const [record, setRecord] = useState<CleanupRecord | null>(null);
  const [refusalMsg, setRefusalMsg] = useState("");
  const [stalled, setStalled] = useState(false);
  const requestIDRef = useRef(rid("borphans"));

  const base = repo
    ? `clusters/${encodeURIComponent(clusterID)}/backup-repositories/${encodeURIComponent(repo.id)}`
    : "";

  const scanRef = useRef<AbortController | null>(null);
  const scan = async () => {
    if (!base) return;
    scanRef.current?.abort();
    const controller = new AbortController();
    scanRef.current = controller;
    const { signal } = controller;
    setLoading(true);
    setError("");
    setQuery(null);
    setPicked([]);
    setTyped("");
    setIncludeProtected(false);
    setSubmittedID("");
    setRecord(null);
    setRefusalMsg("");
    setStalled(false);
    try {
      const res = await apiRef.current<OrphanQuery>(`${base}/orphans`, "GET", undefined, undefined, undefined, signal);
      if (!signal.aborted) setQuery(res);
    } catch (e) {
      if (!signal.aborted) setError(errorMessage(e));
    } finally {
      if (!signal.aborted) setLoading(false);
    }
  };

  useEffect(() => {
    if (!opened || !repo) return;
    void scan();
    return () => scanRef.current?.abort();
  }, [opened, repo?.id, clusterID]);

  useEffect(() => {
    requestIDRef.current = rid("borphans");
  }, [picked, includeProtected, typed]);

  useEffect(() => {
    if (!submittedID || !base || record?.status === "succeeded" || record?.status === "failed" || refusalMsg || stalled) {
      return;
    }
    const timer = window.setInterval(() => {
      void pollCleanup(apiRef.current, base, submittedID)
        .then((res) => {
          if (!res) return;
          if ("refusal" in res) setRefusalMsg(res.refusal);
          else if ("stalled" in res) {
            setRecord(res.stalled);
            setStalled(true);
          } else {
            setRecord(res.record);
            if (res.record.status !== "running") void onSettled();
          }
        })
        .catch(() => {});
    }, 2000);
    return () => window.clearInterval(timer);
  }, [submittedID, base, record?.status, refusalMsg, stalled]);

  if (!repo) return null;

  const vmGroups: OrphanGroup[] = (query?.groups ?? []).filter((g) => !g.app_id);
  const appGroups: OrphanGroup[] = (query?.groups ?? []).filter((g) => Boolean(g.app_id));
  const chosen = vmGroups.filter((g) => picked.includes(g.vm_id));
  const totalPoints = chosen.reduce((n, g) => n + g.recovery_points, 0);
  const totalProtected = chosen.reduce((n, g) => n + g.protected_points, 0);
  const want = orphanConfirmation(totalPoints, totalProtected, includeProtected);

  const handleCleanup = async (e: FormEvent) => {
    e.preventDefault();
    if (disabled || submitting || !chosen.length || !confirmMatches(typed, want)) return;
    setSubmitting(true);
    setError("");
    const body = {
      request_id: requestIDRef.current,
      vm_ids: chosen.map((g) => g.vm_id),
      include_protected: includeProtected,
      confirmation: typed,
      recovery_points: totalPoints,
      protected_points: totalProtected,
    };
    try {
      await apiRef.current(`${base}/orphan-cleanups`, "POST", body);
      setSubmittedID(body.request_id);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      opened={opened}
      onClose={submitting ? () => {} : onClose}
      title={
        <span className="bk-orphan-title">
          <IconBackups size={36} />
          <span>Orphaned backups<small>{repo.name}</small></span>
        </span>
      }
      classNames={{ content: "bk-orphans", header: "bk-orphan-head" }}
      size={660}
      centered
      radius="lg"
      padding="lg"
    >
      <Stack gap="md">
        <Text size="sm" c="dimmed">
          These backups belong to VMs or applications removed from this cluster.
        </Text>

        {loading && (
          <Group gap="xs">
            <Loader size="xs" color="nexBlue" />
            <Text size="xs" c="dimmed">Scanning repository against cluster inventory…</Text>
          </Group>
        )}

        {error && (
          <InlineAlert tone="error">
            {error}
          </InlineAlert>
        )}

        {query?.warnings?.map((w) => (
          <InlineAlert key={w} tone="warn">
            <Text size="xs">{w}</Text>
          </InlineAlert>
        ))}

        {query && query.groups.length === 0 && (
          <InlineAlert tone="ok">
            No orphaned backups from this cluster were found in {repo.name}.
          </InlineAlert>
        )}

        {query && appGroups.length > 0 && !submittedID && (
          <InlineAlert tone="info" title={`Removed applications (${appGroups.length})`}>
            <Stack gap="xs">
              {appGroups.map((g) => (
                <Group key={g.app_id} justify="space-between">
                  <Text size="xs">{g.app_name || g.app_id} · {g.app_id} · {g.recovery_points} {g.recovery_points === 1 ? "backup" : "backups"}</Text>
                  <Button size="compact-xs" variant="light" disabled={!canRecreateApp || submitting}
                    onClick={() => g.app_id && onRecreateApp(g.app_id, g.app_name || g.app_id, repo.id)}>Recreate…</Button>
                </Group>
              ))}
            </Stack>
          </InlineAlert>
        )}

        {query && vmGroups.length > 0 && !submittedID && (
          <form onSubmit={handleCleanup}>
            <Stack gap="md">
              <Stack gap="xs">
                <Group justify="space-between" gap="xs">
                  <Text size="sm" fw={700}>Removed VMs</Text>
                  <Text size="xs" c="dimmed">{chosen.length} of {vmGroups.length} selected</Text>
                </Group>
                <div className="bk-orphan-list">
                  {vmGroups.map((g) => (
                    <Checkbox
                      key={g.vm_id}
                      className="bk-orphan-vm"
                      checked={picked.includes(g.vm_id)}
                      disabled={submitting}
                      onChange={() =>
                        setPicked((cur) =>
                          cur.includes(g.vm_id) ? cur.filter((x) => x !== g.vm_id) : [...cur, g.vm_id],
                        )
                      }
                      label={
                        <>
                          <span className="bk-orphan-name">
                            <IconVm size={22} />
                            <strong>{g.vm_name || "Unnamed VM"}</strong>
                            <b>{formatBytes(g.size_bytes)}</b>
                          </span>
                          <code>{g.vm_id}</code>
                          <span className="bk-orphan-details">
                            <span>{g.recovery_points} {g.recovery_points === 1 ? "backup" : "backups"}</span>
                            <span><IconProtected size={16} /> {g.protected_points} protected</span>
                            <span>Newest {formatDate(g.newest)}</span>
                          </span>
                        </>
                      }
                    />
                  ))}
                </div>
              </Stack>

              <Checkbox
                label="Include protected backups"
                checked={includeProtected}
                disabled={submitting}
                onChange={(e) => setIncludeProtected(e.currentTarget.checked)}
              />

              <div className="bk-orphan-warning">
                <IconWarning size={20} />
                <span>
                  Deleting backups permanently removes their data from <strong>{repo.name}</strong>.
                  {totalProtected > 0 && !includeProtected && (
                    <> Core will keep the protected backups ({totalProtected} of {totalPoints}) even though they count toward confirmation.</>
                  )}
                </span>
              </div>

              {chosen.length > 0 && (
                <Stack gap={6}>
                  <Group gap="xs" wrap="wrap">
                    <Text size="sm" fw={600}>Type this text to confirm</Text>
                    <Code fz="xs">{want}</Code>
                    <CopyButton value={want} timeout={1800}>
                      {({ copied, copy }) => (
                        <ActionIcon size="sm" variant="subtle" onClick={copy} aria-label="Copy confirmation">
                          {copied ? (
                            <IconSuccess size={14} aria-hidden="true" />
                          ) : (
                            <IconCopy size={14} aria-hidden="true" />
                          )}
                        </ActionIcon>
                      )}
                    </CopyButton>
                  </Group>
                  <TextInput
                    aria-label={`Type ${want} to confirm deleting orphaned backups`}
                    value={typed}
                    onChange={(e) => setTyped(e.currentTarget.value)}
                    placeholder={want}
                    autoComplete="off"
                    disabled={submitting}
                  />
                </Stack>
              )}

              <Group className="bk-orphan-actions" justify="flex-end" gap="sm">
                <Button variant="default" onClick={onClose} disabled={submitting}>
                  Cancel
                </Button>
                <Button
                  type="submit"
                  color="red"
                  leftSection={<IconDelete size={14} />}
                  loading={submitting}
                  disabled={disabled || submitting || !chosen.length || !confirmMatches(typed, want)}
                >
                  Delete orphaned backups
                </Button>
              </Group>
            </Stack>
          </form>
        )}

        {submittedID && (
          <Stack gap="sm">
            {refusalMsg && <InlineAlert tone="error">{refusalMsg}</InlineAlert>}
            {stalled && (
              <InlineAlert tone="warn">
                This cleanup task failed or needs attention, but the repository still shows it as
                running. Check Activity or rescan the repository.
              </InlineAlert>
            )}
            {!record && !refusalMsg && (
              <Group gap="xs">
                <Loader size="xs" color="nexBlue" />
                <Text size="xs" c="dimmed">Waiting for the cleanup to run…</Text>
              </Group>
            )}
            {record && (
              <>
                <Group gap="xs">
                  <StatusBadge status={record.status} size="sm" />
                  <Text size="xs" c="dimmed">
                    {record.points.filter((p) => p.status === "deleted").length} deleted ·{" "}
                    {record.points.filter((p) => p.status === "skipped").length} skipped ·{" "}
                    {record.points.filter((p) => p.status === "failed").length} failed
                  </Text>
                </Group>
                {record.error && <InlineAlert tone="error">{record.error}</InlineAlert>}
              </>
            )}
            <Group justify="flex-end" gap="sm">
              <Button variant="light" leftSection={<IconRefresh size={14} />} onClick={() => void scan()}>
                Scan again
              </Button>
              <Button variant="default" onClick={onClose}>
                Close
              </Button>
            </Group>
          </Stack>
        )}
      </Stack>
    </Modal>
  );
}

// Re-export helper so BackupsPage doesn't duplicate host access rendering.
export { repositoryHostAccess };
