// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useContext, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import {
  Accordion,
  ActionIcon,
  Anchor,
  Badge,
  Box,
  Button,
  Card,
  Checkbox,
  Code,
  CopyButton,
  Divider,
  Group,
  Modal,
  Paper,
  PasswordInput,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Table,
  Tabs,
  Text,
  Textarea,
  TextInput,
  Title,
  Tooltip,
} from "@mantine/core";
import {
  IconAccount,
  IconAccountDisable,
  IconAccountEnable,
  IconActivity,
  IconApiDocs,
  IconController,
  IconCopy,
  IconDelete,
  IconDeploy,
  IconDiagnostics,
  IconDownload,
  IconEdit,
  IconHostUpdate,
  IconHosts,
  IconInformation,
  IconKey,
  IconLocked,
  IconPlus,
  IconProtected,
  IconRefresh,
  IconRoles,
  IconSite,
  IconSuccess,
} from "../../../icons";
import {
  ConfirmModal,
  EmptyOrStaleState,
  InlineAlert,
  StatusBadge,
  type ControllerPageProps,
} from "../..";
import {
  allows,
  canDeleteSite,
  clusterPlace,
  PermissionsContext,
  refusal,
  vmAllows,
} from "../../../access";
import { unfinished } from "../../../dock";
import { heldRequestID, relativeTime, statusLabel } from "../../../labels";
import { errorMessage, formatDate } from "../../format";
import type {
  AccessEntry,
  AccessScope,
  Account,
  API,
  ApiToken,
  Cluster,
  Data,
  Host,
  Permission,
} from "../../../types";

type SettingsSection = "sites" | "users" | "tokens" | "updates" | "diagnostics" | "about";

type BundleOperation = {
  id: string;
  action: "check" | "apply";
  state: "pending" | "running" | "succeeded" | "failed" | "rolled_back";
  stage?: string;
  detail?: string;
  error?: string;
  from_version?: string;
  to_version?: string;
  started_at?: string | null;
  finished_at?: string | null;
};

type BundleStatus = {
  version: string;
  channel: string;
  available: { version: string; sequence: number } | null;
  checked_at: string | null;
  operation: BundleOperation | null;
};

type UpdateProbe =
  | { kind: "loading" }
  | { kind: "appliance" }
  | { kind: "unavailable" }
  | { kind: "error"; message: string }
  | { kind: "bundle"; bundle: BundleStatus };

type ImageRelease = { label: string; sequence: number; root_hash?: string; slot?: string };
type ImageError = { code: string; message: string };
type ImageOperation = {
  id: string;
  kind: string;
  phase: string;
  sequence?: number;
  error?: ImageError;
  started_at: string;
  finished_at?: string;
};
type ImageStatus = {
  booted: ImageRelease;
  staged?: ImageRelease;
  previous?: ImageRelease;
  available?: ImageRelease;
  channel?: string;
  base_url?: string;
  phase: string;
  rollback_floor: number;
  state_format: number;
  secure_boot?: boolean;
  operation?: ImageOperation;
  failure?: ImageError;
  controller?: {
    status: "unknown" | "up_to_date" | "update_available" | "no_image";
    current_sha256?: string;
    available?: { label: string; sequence: number; sha256?: string };
    checked_at?: string;
  };
};
type ImageView = { host_id: string; connection: string; supported: boolean; image?: ImageStatus };
type UpdateTask = { id: string; status: string; error?: string };

type DiagnosticSignal = {
  id: string;
  code: string;
  resource_id: string;
  severity: string;
  action: string;
  observed_at: string;
};
type DiagnosticBundle = {
  id: string;
  status: string;
  created_at: string;
  signals: DiagnosticSignal[];
  truncated: boolean;
};
type OperationalHealthView = {
  freshness: string;
  observed_at: string;
  signals: DiagnosticSignal[];
  diagnostics: DiagnosticBundle[];
  truncated: boolean;
};

const MIN_PASSWORD_LENGTH = 12;
const MAX_PASSWORD_BYTES = 1024;
const MAX_TOKENS = 25;
const IMAGE_UPDATE_CAPABILITY = "image-update-v1";

const TOKEN_EXPIRIES = [
  { value: "", label: "Never expires" },
  { value: "30", label: "30 days" },
  { value: "90", label: "90 days" },
  { value: "365", label: "365 days" },
];

const IMAGE_PHASES: Record<string, string> = {
  idle: "Up to date",
  checking: "Checking",
  downloading: "Downloading",
  writing: "Writing unused slot",
  staged: "Staged (next boot unchanged)",
  armed: "Armed (reboot pending)",
  booted: "Booted (health check)",
  committed: "Committed",
  rolled_back: "Rolled back",
  swapping: "Swapping Controller image",
};

function channelLabel(id?: string): string {
  if (id === "stable") return "Stable";
  if (id === "dev") return "Development";
  return id || "-";
}

function hostImage(host: Host): ImageStatus | undefined {
  return (host.inventory as { image?: ImageStatus } | null)?.image;
}

function normalizeSection(raw: string | null): SettingsSection {
  if (raw === "users" || raw === "accounts") return "users";
  if (raw === "tokens") return "tokens";
  if (raw === "updates") return "updates";
  if (raw === "diagnostics" || raw === "operations") return "diagnostics";
  if (raw === "about") return "about";
  return "sites";
}

function formatUnixSeconds(seconds: number | null, fallback: string): string {
  if (seconds === null || seconds === undefined) return fallback;
  return new Date(seconds * 1000).toLocaleString();
}

function scopeKind(scope: AccessScope): "global" | "site" | "cluster" | "" {
  if (scope.global) return "global";
  if (scope.site_id) return "site";
  if (scope.cluster_id) return "cluster";
  return "";
}

function scopeValue(scope: AccessScope): string {
  if (scope.global) return "global";
  if (scope.site_id) return `site:${scope.site_id}`;
  if (scope.cluster_id) return `cluster:${scope.cluster_id}`;
  return "";
}

function scopeFrom(value: string): AccessScope {
  if (value === "global") return { global: true };
  if (value.startsWith("site:")) return { site_id: value.slice(5) };
  if (value.startsWith("cluster:")) return { cluster_id: value.slice(8) };
  return {};
}

function scopeLabel(scope: AccessScope, data: Pick<Data, "sites" | "clusters">): string {
  if (scope.global) return "Global";
  if (scope.site_id) {
    const site = data.sites.find((s) => s.id === scope.site_id);
    return site ? `Site: ${site.name}` : `Unavailable site (${scope.site_id})`;
  }
  if (scope.cluster_id) {
    const cluster = data.clusters.find((c) => c.id === scope.cluster_id);
    return cluster ? `Cluster: ${cluster.name}` : `Unavailable cluster (${scope.cluster_id})`;
  }
  return "No scope chosen";
}

function accessSummary(account: Account, data: Pick<Data, "sites" | "clusters">): string {
  if (account.full_access) return "Full access";
  const scopes = account.access.map((entry) => scopeLabel(entry.scope, data));
  if (!scopes.length) return "No access";
  return scopes.slice(0, 2).join(" · ") + (scopes.length > 2 ? ` +${scopes.length - 2}` : "");
}

function requiredBy(permissions: string[], id: string, catalogue: Permission[]): string[] {
  return catalogue
    .filter((p) => permissions.includes(p.id) && p.requires.includes(id))
    .map((p) => p.label);
}

function withRequirements(permissions: string[], id: string, catalogue: Permission[]): string[] {
  const ticked = new Set(permissions);
  const tick = (permID: string) => {
    if (ticked.has(permID)) return;
    ticked.add(permID);
    catalogue.find((p) => p.id === permID)?.requires.forEach(tick);
  };
  tick(id);
  return catalogue.map((p) => p.id).filter((pid) => ticked.has(pid));
}

function withoutPermission(permissions: string[], id: string, catalogue: Permission[]): string[] {
  if (id === "inventory.read" || requiredBy(permissions, id, catalogue).length > 0) {
    return permissions;
  }
  return permissions.filter((pid) => pid !== id);
}

function entryIssue(entry: AccessEntry, catalogue: Permission[]): string {
  const kind = scopeKind(entry.scope);
  if (!kind) return "Choose where each access entry applies.";
  for (const perm of catalogue.filter((p) => entry.permissions.includes(p.id))) {
    if (!perm.scopes.includes(kind)) {
      return perm.scopes.length === 1
        ? `${perm.label} needs a global entry.`
        : `${perm.label} cannot be granted for a ${kind}.`;
    }
    const missing = catalogue.find(
      (req) => perm.requires.includes(req.id) && !entry.permissions.includes(req.id),
    );
    if (missing) return `${perm.label} needs ${missing.label}.`;
  }
  return "";
}

function passwordIssue(password: string, confirm: string, required: boolean): string {
  if (!required && !password && !confirm) return "";
  if ([...password].length < MIN_PASSWORD_LENGTH) {
    return `Use a password of at least ${MIN_PASSWORD_LENGTH} characters.`;
  }
  if (new TextEncoder().encode(password).length > MAX_PASSWORD_BYTES) {
    return `Use a password of at most ${MAX_PASSWORD_BYTES} bytes in UTF-8.`;
  }
  if (/[\0\r\n]/.test(password)) {
    return "A password cannot contain line breaks or NUL.";
  }
  if (password !== confirm) {
    return "The passwords do not match.";
  }
  return "";
}

function accountIssue(creating: boolean, username: string, password: string, confirm: string): string {
  if (creating && !/^[A-Za-z0-9._-]+$/.test(username)) {
    return "Use only letters, digits, dot, dash, and underscore in the username.";
  }
  return passwordIssue(password, confirm, creating);
}

function tokenIssue(name: string, existing: ApiToken[]): string {
  if (!name.trim()) return "Enter a name for the token.";
  if ([...name].length > 64) return "Use a name of at most 64 characters.";
  if (existing.some((t) => t.name === name)) return "A token with this name already exists.";
  if (existing.length >= MAX_TOKENS) {
    return `An account can hold at most ${MAX_TOKENS} tokens. Revoke one first.`;
  }
  return "";
}

function diagnosticRejected(err: unknown): boolean {
  const status = Number((err as { status?: number } | null)?.status);
  return [400, 401, 403, 404, 409, 413, 422].includes(status);
}

function bundleActive(op: BundleOperation | null | undefined): boolean {
  return op?.state === "pending" || op?.state === "running";
}

function bundleOutcome(op: BundleOperation | null | undefined): string {
  if (!op) return "";
  const reason = op.error ? `: ${op.error}` : "";
  if (op.state === "failed") {
    return `The ${op.action === "apply" ? "update" : "check"} failed${reason}`;
  }
  if (op.state === "rolled_back") {
    return `The update${op.to_version ? ` to ${op.to_version}` : ""} failed and the previous version was restored${reason}`;
  }
  if (op.state === "succeeded") {
    return op.action === "apply"
      ? `The Controller was updated${op.to_version ? ` to ${op.to_version}` : ""}.`
      : "The update check finished.";
  }
  return "";
}

function releaseBlocker(vm: Data["vms"][number], host?: Host): string {
  if (!host) return "The host running this VM is not known to Nex Controller.";
  if (host.revoked) return `Host ${host.hostname} has been revoked.`;
  if (host.connection !== "fresh") return `Host ${host.hostname} is ${host.connection}. Wait for it to report again.`;
  if (vm.freshness !== "fresh") return "The VM's current state is unknown. Wait for its host to report again.";
  if (vm.state !== "shut off") return "Shut the VM down first, then delete its old disks.";
  return "";
}

// Account creation and editing share the same grant editor.

function AccessGrantsBuilder({
  data,
  catalogue,
  fullAccess,
  entries,
  onFullAccess,
  onEntries,
}: {
  data: Pick<Data, "sites" | "clusters">;
  catalogue: Permission[];
  fullAccess: boolean;
  entries: AccessEntry[];
  onFullAccess: (next: boolean) => void;
  onEntries: (next: AccessEntry[]) => void;
}) {
  const [editingIndex, setEditingIndex] = useState<number | null>(null);
  const groups = useMemo(() => [...new Set(catalogue.map((p) => p.group))], [catalogue]);

  const allScopeOptions = useMemo(() => {
    const opts: { group: string; items: { value: string; label: string }[] }[] = [
      {
        group: "Global",
        items: [{ value: "global", label: "Global: every site, cluster, and host" }],
      },
    ];
    if (data.sites.length > 0) {
      opts.push({
        group: "Sites",
        items: data.sites.map((s) => ({ value: `site:${s.id}`, label: `Site: ${s.name}` })),
      });
    }
    if (data.clusters.length > 0) {
      opts.push({
        group: "Clusters",
        items: data.clusters.map((c) => ({ value: `cluster:${c.id}`, label: `Cluster: ${c.name}` })),
      });
    }
    return opts;
  }, [data.sites, data.clusters]);

  const totalAvailableScopes = 1 + data.sites.length + data.clusters.length;
  const canAddScope = entries.length < totalAvailableScopes;

  return (
    <Stack gap="sm">
      <Switch
        checked={fullAccess}
        onChange={(e) => onFullAccess(e.currentTarget.checked)}
        label="Full access"
        description="Every permission everywhere, including account management and future permissions."
      />

      {fullAccess && entries.length > 0 && (
        <Text size="xs" c="orange">
          Saving with Full access removes this account&apos;s {entries.length} scoped access{" "}
          {entries.length === 1 ? "entry" : "entries"}.
        </Text>
      )}

      {!fullAccess && (
        <Stack gap="xs">
          {entries.length === 0 ? (
            <InlineAlert tone="info" color="gray">
              No scoped entries yet. An account with no entries can sign in but sees nothing.
            </InlineAlert>
          ) : (
            entries.map((entry, idx) => {
              const kind = scopeKind(entry.scope);
              const issue = entryIssue(entry, catalogue);
              const isOpen = editingIndex === idx;
              const takenValues = new Set(
                entries.filter((_, j) => j !== idx).map((other) => scopeValue(other.scope)),
              );
              const selectData = allScopeOptions.map((g) => ({
                group: g.group,
                items: g.items.map((item) => ({
                  ...item,
                  disabled: takenValues.has(item.value),
                })),
              }));
              const curVal = scopeValue(entry.scope);
              const tickedCount = entry.permissions.filter((p) => p !== "inventory.read").length;

              return (
                <Paper
                  key={idx}
                  p="sm"
                  radius="md"
                  className="nex-subtle-box"
                  style={issue ? { borderColor: "var(--mantine-color-red-5)" } : undefined}
                >
                  <Stack gap="xs">
                    <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                      <Box>
                        <Text size="xs" fw={700}>
                          {scopeLabel(entry.scope, data)}
                        </Text>
                        <Text size="11px" c="dimmed">
                          {tickedCount === 0
                            ? "Read inventory only"
                            : `${tickedCount} granted permission${tickedCount === 1 ? "" : "s"}`}
                        </Text>
                      </Box>
                      <Group gap={6}>
                        <Button
                          size="compact-xs"
                          variant="light"
                          color="nexBlue"
                          onClick={() => setEditingIndex(isOpen ? null : idx)}
                        >
                          {isOpen ? "Done" : "Edit permissions"}
                        </Button>
                        <ActionIcon
                          size="sm"
                          variant="subtle"
                          color="red"
                          aria-label={`Remove ${scopeLabel(entry.scope, data)}`}
                          onClick={() => {
                            onEntries(entries.filter((_, j) => j !== idx));
                            setEditingIndex(null);
                          }}
                        >
                          <IconDelete size={14} aria-hidden="true" />
                        </ActionIcon>
                      </Group>
                    </Group>

                    {issue && (
                      <Text size="xs" c="red">
                        {issue}
                      </Text>
                    )}

                    {isOpen && (
                      <Stack gap="xs" pt="xs">
                        <Select
                          size="xs"
                          label="Applies to"
                          placeholder="Choose a scope"
                          data={selectData}
                          value={curVal || null}
                          onChange={(val) => {
                            if (!val) return;
                            const nextScope = scopeFrom(val);
                            const nextKind = scopeKind(nextScope);
                            const pruned = entry.permissions.filter(
                              (pid) =>
                                nextKind &&
                                (catalogue.find((p) => p.id === pid)?.scopes.includes(nextKind) ??
                                  true),
                            );
                            const nextPerms = pruned.includes("inventory.read")
                              ? pruned
                              : ["inventory.read", ...pruned];
                            onEntries(
                              entries.map((old, j) =>
                                j === idx ? { scope: nextScope, permissions: nextPerms } : old,
                              ),
                            );
                          }}
                        />

                        <Accordion variant="separated" radius="sm" multiple>
                          {groups.map((group) => {
                            const items = catalogue.filter((p) => p.group === group);
                            const grantable = items.filter(
                              (p) => p.id !== "inventory.read" && kind && p.scopes.includes(kind),
                            );
                            const allTicked =
                              grantable.length > 0 &&
                              grantable.every((p) => entry.permissions.includes(p.id));
                            const someTicked = grantable.some((p) =>
                              entry.permissions.includes(p.id),
                            );
                            const groupTickedCount = items.filter(
                              (p) =>
                                p.id === "inventory.read" || entry.permissions.includes(p.id),
                            ).length;

                            const updatePermissions = (nextPerms: string[]) => {
                              onEntries(
                                entries.map((old, j) =>
                                  j === idx ? { ...old, permissions: nextPerms } : old,
                                ),
                              );
                            };

                            return (
                              <Accordion.Item key={group} value={group}>
                                <Accordion.Control>
                                  <Group justify="space-between" pr="xs">
                                    <Text size="xs" fw={600}>
                                      {group}
                                    </Text>
                                    <Badge size="xs" variant="light" color="nexBlue">
                                      {groupTickedCount} / {items.length}
                                    </Badge>
                                  </Group>
                                </Accordion.Control>
                                <Accordion.Panel>
                                  <Stack gap="xs">
                                    <Checkbox
                                      size="xs"
                                      fw={600}
                                      checked={allTicked}
                                      indeterminate={someTicked && !allTicked}
                                      disabled={grantable.length === 0}
                                      label={`Select all ${group}`}
                                      onChange={(e) => {
                                        const next = e.currentTarget.checked
                                          ? grantable.reduce(
                                              (acc, p) => withRequirements(acc, p.id, catalogue),
                                              entry.permissions,
                                            )
                                          : [...grantable]
                                              .reverse()
                                              .reduce(
                                                (acc, p) => withoutPermission(acc, p.id, catalogue),
                                                entry.permissions,
                                              );
                                        updatePermissions(next);
                                      }}
                                    />
                                    <Divider color="var(--nex-border-subtle)" />
                                    {items.map((perm) => {
                                      const isBase = perm.id === "inventory.read";
                                      const checked =
                                        isBase || entry.permissions.includes(perm.id);
                                      const scopeBlocked = !kind
                                        ? "Choose a scope first."
                                        : !perm.scopes.includes(kind)
                                          ? perm.scopes.length === 1
                                            ? "Only a global entry can grant this."
                                            : `A ${kind} entry cannot grant this.`
                                          : "";
                                      const dependents = requiredBy(
                                        entry.permissions,
                                        perm.id,
                                        catalogue,
                                      );
                                      const why = isBase
                                        ? "Every entry includes Read inventory."
                                        : scopeBlocked ||
                                          (dependents.length
                                            ? `Required by ${dependents.join(", ")}.`
                                            : "");

                                      return (
                                        <Box key={perm.id}>
                                          <Checkbox
                                            size="xs"
                                            checked={checked}
                                            disabled={Boolean(why)}
                                            onChange={(e) => {
                                              const next = e.currentTarget.checked
                                                ? withRequirements(
                                                    entry.permissions,
                                                    perm.id,
                                                    catalogue,
                                                  )
                                                : withoutPermission(
                                                    entry.permissions,
                                                    perm.id,
                                                    catalogue,
                                                  );
                                              updatePermissions(next);
                                            }}
                                            label={
                                              <Group gap={6} wrap="wrap">
                                                <Text size="xs" fw={500}>
                                                  {perm.label}
                                                </Text>
                                                {perm.dangerous && (
                                                  <Badge size="xs" variant="light" color="orange">
                                                    Dangerous
                                                  </Badge>
                                                )}
                                              </Group>
                                            }
                                          />
                                          {(perm.dangerous || why) && (
                                            <Text
                                              size="11px"
                                              ml={24}
                                              mt={2}
                                              c="dimmed"
                                            >
                                              {why || perm.description}
                                            </Text>
                                          )}
                                        </Box>
                                      );
                                    })}
                                  </Stack>
                                </Accordion.Panel>
                              </Accordion.Item>
                            );
                          })}
                        </Accordion>
                      </Stack>
                    )}
                  </Stack>
                </Paper>
              );
            })
          )}

          <Group>
            <Button
              size="xs"
              variant="light"
              color="nexBlue"
              leftSection={<IconPlus size={13} />}
              disabled={!canAddScope}
              onClick={() => {
                const nextIndex = entries.length;
                onEntries([...entries, { scope: {}, permissions: ["inventory.read"] }]);
                setEditingIndex(nextIndex);
              }}
            >
              Add scope entry
            </Button>
          </Group>
        </Stack>
      )}
    </Stack>
  );
}

// Controller updates, host image slots and retained disks

export function ApplianceUpdates({
  api,
  applianceHost,
  operations,
  multipleControllerVMs,
  canReadStatus,
  busy,
  unavailable,
  onNotify,
}: {
  api: API;
  applianceHost: Host;
  operations: UpdateTask[];
  multipleControllerVMs: boolean;
  canReadStatus: boolean;
  busy: boolean;
  unavailable: boolean;
  onNotify: ControllerPageProps["onNotify"];
}) {
  const apiRef = useRef(api);
  apiRef.current = api;
  const [fetched, setFetched] = useState<{ stamp: string; view: ImageView } | null>(null);
  const [task, setTask] = useState<UpdateTask | null>(null);
  const [applianceBusy, setApplianceBusy] = useState(false);
  const [applianceError, setApplianceError] = useState("");
  const [applianceConfirmOpen, setApplianceConfirmOpen] = useState(false);
  const held = useRef({ id: "", signature: "" });

  const hostID = applianceHost.id;
  const stamp = `${hostID}|${applianceHost.last_seen ?? ""}|${applianceHost.connection}`;
  const currentStamp = useRef(stamp);
  currentStamp.current = stamp;
  const current = canReadStatus && fetched?.stamp === stamp ? fetched.view : undefined;
  const applianceImage = current?.image ?? hostImage(applianceHost);
  const applianceConn = unavailable ? "unknown" : current?.connection ?? applianceHost.connection;
  const supported = Boolean(applianceHost.capabilities?.includes(IMAGE_UPDATE_CAPABILITY));
  const active = Boolean(applianceImage?.operation && !applianceImage.operation.finished_at);
  const taskFromInventory = task && operations.find((op) => op.id === task.id);
  const liveTask = task && taskFromInventory && (unfinished.has(task.status) || !unfinished.has(taskFromInventory.status))
    ? taskFromInventory
    : task;
  const taskRunning = Boolean(liveTask && unfinished.has(liveTask.status));
  const following = active || taskRunning;

  useEffect(() => {
    if (!following && !liveTask) return;
    let mounted = true;
    let reading = false;
    const read = async () => {
      if (reading || document.visibilityState !== "visible") return;
      reading = true;
      const requested = currentStamp.current;
      try {
        const [view, recent] = await Promise.all([
          canReadStatus ? apiRef.current<ImageView>(`hosts/${encodeURIComponent(hostID)}/updates`).catch(() => null) : null,
          taskRunning ? apiRef.current<UpdateTask[]>("operations").catch(() => null) : null,
        ]);
        if (!mounted) return;
        if (view?.host_id === hostID && requested === currentStamp.current) {
          setFetched({ stamp: requested, view });
        }
        const next = recent?.find((op) => op.id === liveTask?.id);
        if (next) setTask(next);
      } finally {
        reading = false;
      }
    };
    void read();
    const timer = following ? window.setInterval(() => void read(), 3000) : undefined;
    return () => {
      mounted = false;
      window.clearInterval(timer);
    };
  }, [hostID, canReadStatus, following, taskRunning, liveTask?.id, liveTask?.status]);

  const ctrl = applianceImage?.controller;
  const freshness = applianceConn === "fresh" && supported ? ctrl?.status ?? "unknown" : "unknown";
  const freshnessLabels = {
    unknown: "Unknown",
    up_to_date: "Up to date",
    update_available: "Update available",
    no_image: "No Controller image",
  };
  const baseBlocker = !supported
    ? "This host cannot update its image."
    : applianceConn !== "fresh"
      ? `Host ${applianceHost.hostname} is ${applianceConn}; it must be connected.`
      : active ? "This host is currently running an update operation." : "";
  const applyBlocker = baseBlocker ||
    (freshness === "no_image" ? "The newest release on this channel has no Controller image." : "");
  const checkDisabled = busy || unavailable || applianceBusy || following || Boolean(baseBlocker);
  const applyDisabled = checkDisabled || Boolean(applyBlocker);

  async function runApplianceAction(action: "check" | "apply") {
    if (action === "apply" ? !applianceConfirmOpen || applyDisabled : checkDisabled) return;
    setApplianceConfirmOpen(false);
    setApplianceError("");
    setApplianceBusy(true);
    try {
      const request_id = heldRequestID(held.current, `${hostID}:controller:${action}`);
      const body = { request_id, ...(multipleControllerVMs ? { host_id: hostID } : {}) };
      const res = await apiRef.current<{ operation: UpdateTask }>(
        `controller/updates/${action}`, "POST", body,
      );
      held.current = { id: "", signature: "" };
      setTask(res.operation);
      onNotify(
        action === "apply"
          ? `Controller appliance update requested on ${applianceHost.hostname}.`
          : `Checking for Controller updates via ${applianceHost.hostname}.`,
        { operationID: res.operation?.id },
      );
    } catch (err) {
      setApplianceError(errorMessage(err));
    } finally {
      setApplianceBusy(false);
    }
  }

  const taskError = liveTask &&
    ["failed", "needs_attention"].includes(liveTask.status) ? liveTask.error : "";
  return (
    <Stack gap="sm">
      <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="xs">
        <Paper p="xs" radius="sm" withBorder style={{ borderColor: "var(--nex-border)" }}>
          <Text size="xs" fw={600} c="dimmed">
            Appliance host
          </Text>
          <Text size="xs" fw={600} ff="monospace">
            {applianceHost.hostname}
          </Text>
        </Paper>
        <Paper p="xs" radius="sm" withBorder style={{ borderColor: "var(--nex-border)" }}>
          <Text size="xs" fw={600} c="dimmed">
            Status
          </Text>
          <StatusBadge
            status={
              freshness === "up_to_date"
                ? "ok"
                : freshness === "update_available"
                  ? "in_progress"
                  : freshness === "no_image"
                    ? "warning"
                    : "unknown"
            }
            label={freshnessLabels[freshness]}
            size="xs"
          />
        </Paper>
        <Paper p="xs" radius="sm" withBorder style={{ borderColor: "var(--nex-border)" }}>
          <Text size="xs" fw={600} c="dimmed">
            Latest release{applianceConn !== "fresh" ? " (last report)" : ""}
          </Text>
          <Text size="xs" fw={600}>
            {ctrl?.available?.label || "Not reported"}
          </Text>
        </Paper>
      </SimpleGrid>

      <Group gap="xs" wrap="wrap">
        <Button
          size="xs"
          variant="light"
          color="nexBlue"
          leftSection={<IconRefresh size={14} />}
          loading={applianceBusy}
          disabled={checkDisabled}
          onClick={() => void runApplianceAction("check")}
        >
          Check for updates
        </Button>
        <Button
          size="xs"
          color="nexBlue"
          leftSection={<IconDownload size={14} />}
          disabled={applyDisabled}
          onClick={() => setApplianceConfirmOpen(true)}
        >
          Update Controller
        </Button>
      </Group>

      {(baseBlocker || applyBlocker) && (
        <Text size="xs" c="dimmed">
          {baseBlocker || applyBlocker}
        </Text>
      )}

      {(applianceError || taskError) && (
        <InlineAlert tone="error">{applianceError || taskError}</InlineAlert>
      )}

      <Modal
        opened={applianceConfirmOpen}
        onClose={() => setApplianceConfirmOpen(false)}
        title="Update Controller appliance?"
        centered
        radius="md"
      >
        <Stack gap="md">
          <Text size="sm" c="dimmed">
            {applianceHost.hostname} shuts the Controller down cleanly, installs its
            new image, and starts it again. This console is unavailable for a few minutes; virtual
            machines keep running. If the new image does not become ready, the previous image and
            its data are restored automatically.
          </Text>
          <Group justify="flex-end" gap="sm">
            <Button variant="default" onClick={() => setApplianceConfirmOpen(false)}>
              Cancel
            </Button>
            <Button
              color="nexBlue"
              loading={applianceBusy}
              disabled={applyDisabled}
              onClick={() => void runApplianceAction("apply")}
            >
              Update Controller
            </Button>
          </Group>
        </Stack>
      </Modal>
    </Stack>
  );
}

function UpdatesSection({
  ctx,
  onNotify,
  onNavigate,
}: {
  ctx: ControllerPageProps["ctx"];
  onNotify: ControllerPageProps["onNotify"];
  onNavigate: ControllerPageProps["onNavigate"];
}) {
  const { data, access, busy, unavailable } = ctx;
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  const canControllerUpdate = allows(access, "controller.update", {});
  const canReadConfig = allows(access, "config.read");

  const [controllerVersion, setControllerVersion] = useState<string | null>(null);
  const [probe, setProbe] = useState<UpdateProbe>({ kind: "loading" });
  const [probeAttempt, setProbeAttempt] = useState(0);

  // Bundle update state.
  const [bundleStatus, setBundleStatus] = useState<BundleStatus | null>(null);
  const [bundleSubmitting, setBundleSubmitting] = useState(false);
  const [bundleWaiting, setBundleWaiting] = useState(false);
  const [bundleError, setBundleError] = useState("");
  const [bundleUncertain, setBundleUncertain] = useState<"check" | "apply" | null>(null);
  const [bundleConfirmOpen, setBundleConfirmOpen] = useState(false);
  const bundleHeldRef = useRef({ id: "", signature: "" });

  // Retained host rollback / cancel-staged action confirmation.
  const [hostActionTarget, setHostActionTarget] = useState<{
    host: Host;
    action: "cancel" | "rollback";
    label: string;
  } | null>(null);
  const [hostActionBusy, setHostActionBusy] = useState(false);
  const [hostActionError, setHostActionError] = useState("");
  const hostActionHeldRef = useRef({ id: "", signature: "" });
  const [shutdownVMs, setShutdownVMs] = useState(false);

  // Retained VM old disks release confirmation.
  const [releaseVMTarget, setReleaseVMTarget] = useState<Data["vms"][number] | null>(null);
  const [releaseBusy, setReleaseBusy] = useState(false);
  const [releaseError, setReleaseError] = useState("");
  const releaseReqRef = useRef("");

  useEffect(() => {
    let active = true;
    void apiRef
      .current<{ version: string }>("controller/version")
      .then((res) => {
        if (active) setControllerVersion(res.version || "");
      })
      .catch(() => {
        if (active) setControllerVersion("");
      });
    return () => {
      active = false;
    };
  }, []);

  // Probe GET controller/updates when permitted.
  useEffect(() => {
    if (!canControllerUpdate) return;
    let active = true;
    let timer: number | undefined;
    const read = async () => {
      try {
        const body = await apiRef.current<{ mode?: string; bundle?: BundleStatus }>(
          "controller/updates",
        );
        if (!active) return;
        if (body.mode === "bundle" && body.bundle) {
          setProbe({ kind: "bundle", bundle: body.bundle });
          setBundleStatus(body.bundle);
        } else if (body.mode === "unavailable") {
          setProbe({ kind: "unavailable" });
        } else {
          setProbe({ kind: "appliance" });
        }
      } catch (err) {
        if (!active) return;
        const status = (err as { status?: number })?.status;
        if (status === 404 || status === 409) {
          setProbe({ kind: "appliance" });
        } else if (typeof status === "number" && status < 500) {
          setProbe({ kind: "error", message: errorMessage(err) });
        } else {
          timer = window.setTimeout(() => void read(), 3000);
        }
      }
    };
    void read();
    return () => {
      active = false;
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [canControllerUpdate, probeAttempt]);

  // Poll bundle operation while running or uncertain.
  const isBundleActive = bundleActive(bundleStatus?.operation);
  useEffect(() => {
    if (probe.kind !== "bundle" || (!isBundleActive && !bundleUncertain)) {
      setBundleWaiting(false);
      return;
    }
    let active = true;
    const timer = window.setInterval(async () => {
      if (!active || document.visibilityState !== "visible") return;
      try {
        const body = await apiRef.current<{ mode?: string; bundle?: BundleStatus }>(
          "controller/updates",
        );
        if (!active) return;
        if (body.mode === "bundle" && body.bundle) {
          setBundleStatus(body.bundle);
          setBundleWaiting(false);
          if (
            bundleUncertain &&
            bundleHeldRef.current.id &&
            body.bundle.operation?.id === bundleHeldRef.current.id
          ) {
            bundleHeldRef.current = { id: "", signature: "" };
            setBundleUncertain(null);
            setBundleError("");
          }
        }
      } catch {
        if (active) setBundleWaiting(true);
      }
    }, 3000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [probe.kind, isBundleActive, bundleUncertain]);

  const runBundleAction = async (action: "check" | "apply") => {
    setBundleConfirmOpen(false);
    setBundleError("");
    setBundleSubmitting(true);
    try {
      const request_id = heldRequestID(bundleHeldRef.current, `controller-bundle:${action}`);
      const res = await apiRef.current<{ operation: BundleOperation }>(
        `controller/updates/${action}`,
        "POST",
        { request_id },
      );
      bundleHeldRef.current = { id: "", signature: "" };
      setBundleUncertain(null);
      setBundleStatus((cur) => (cur ? { ...cur, operation: res.operation } : cur));
      onNotify(
        action === "apply"
          ? "Controller update started. The console will reconnect after restart."
          : "Checking for Controller updates.",
      );
    } catch (err) {
      const code = (err as { status?: number })?.status;
      if (!bundleUncertain && typeof code === "number" && code >= 400 && code < 500 && code !== 408) {
        bundleHeldRef.current = { id: "", signature: "" };
        setBundleError(errorMessage(err));
      } else {
        setBundleUncertain(action);
        setBundleError(
          "It is not known whether the request arrived. Checking the Controller's update status; retrying is safe.",
        );
      }
    } finally {
      setBundleSubmitting(false);
    }
  };

  // Appliance host resolution.
  const liveAppliances = useMemo(
    () =>
      data.vms.filter(
        (v) =>
          v.role === "controller" &&
          v.state !== "shut off" &&
          data.hosts.some((h) => h.id === v.host_id && !h.revoked),
      ),
    [data.vms, data.hosts],
  );
  const applianceVM = liveAppliances.length === 1 ? liveAppliances[0] : undefined;
  const applianceHost = applianceVM
    ? data.hosts.find((h) => h.id === applianceVM.host_id && !h.revoked)
    : undefined;
  const multipleControllerVMs = data.vms.filter((v) => v.role === "controller").length > 1;

  // Host image slots & retained previous slots.
  const imageHosts = useMemo(
    () =>
      data.hosts.filter(
        (h) => !h.revoked && (h.capabilities?.includes(IMAGE_UPDATE_CAPABILITY) || Boolean(hostImage(h))),
      ),
    [data.hosts],
  );

  const handleConfirmHostAction = async () => {
    if (!hostActionTarget) return;
    const { host, action } = hostActionTarget;
    setHostActionBusy(true);
    setHostActionError("");
    try {
      const body: Record<string, unknown> =
        action === "rollback" ? { running_vms: shutdownVMs ? "shutdown" : "refuse" } : {};
      body.request_id = heldRequestID(
        hostActionHeldRef.current,
        `${host.id}:${action}:${JSON.stringify(body)}`,
      );
      const res = await apiRef.current<{ operation: UpdateTask }>(
        `hosts/${encodeURIComponent(host.id)}/updates/${action}`,
        "POST",
        body,
      );
      hostActionHeldRef.current = { id: "", signature: "" };
      setHostActionTarget(null);
      onNotify(
        action === "rollback"
          ? `Rollback requested on ${host.hostname || host.id}.`
          : `Staged release cancelled on ${host.hostname || host.id}.`,
        { operationID: res.operation?.id },
      );
      await ctx.reload();
    } catch (err) {
      setHostActionError(errorMessage(err));
    } finally {
      setHostActionBusy(false);
    }
  };

  // VMs with retained old disks (from overwrite restore or disk removal).
  const retainedDiskVMs = useMemo(
    () =>
      data.vms.filter((vm) => !vm.protected && vm.retained_originals),
    [data.vms],
  );

  const handleReleaseRetainedDisks = async () => {
    if (!releaseVMTarget) return;
    setReleaseBusy(true);
    setReleaseError("");
    try {
      releaseReqRef.current ||= crypto.randomUUID();
      const res = await apiRef.current<{ operation: { id: string } }>(
        `vms/${encodeURIComponent(releaseVMTarget.id)}/release-retained`,
        "POST",
        { request_id: releaseReqRef.current, confirmation: releaseVMTarget.name },
      );
      releaseReqRef.current = "";
      setReleaseVMTarget(null);
      onNotify(`Deleting retained old disks of ${releaseVMTarget.name}.`, {
        operationID: res.operation?.id,
      });
      await ctx.reload();
    } catch (err) {
      setReleaseError(errorMessage(err));
    } finally {
      setReleaseBusy(false);
    }
  };

  return (
    <Stack gap="md">
      {/* Card 1: Controller Update */}
      <Card className="nex-card" radius="md" padding="md">
        <Stack gap="sm">
          <Group justify="space-between" align="flex-start" wrap="wrap" gap="sm">
            <Group gap="sm" wrap="nowrap">
              <IconDeploy size={38} />
              <Box>
                <Text size="sm" fw={700}>
                  Nex Controller updates
                </Text>
                <Text size="xs" c="dimmed">
                  Running version: {controllerVersion === null ? "Reading…" : controllerVersion || "Unavailable"}
                </Text>
              </Box>
            </Group>
            {canControllerUpdate && (
              <Button
                size="xs"
                variant="subtle"
                color="gray"
                leftSection={<IconRefresh size={14} />}
                onClick={() => {
                  setProbe({ kind: "loading" });
                  setProbeAttempt((n) => n + 1);
                }}
              >
                Recheck state
              </Button>
            )}
          </Group>

          {!canControllerUpdate ? (
            <InlineAlert tone="warn" icon={<IconLocked size={16} />}>
              {refusal("view or apply Controller updates")} (requires global{" "}
              <Code fz="xs">controller.update</Code>).
            </InlineAlert>
          ) : probe.kind === "loading" ? (
            <EmptyOrStaleState
              variant="loading"
              compact
              title="Reading Controller update status…"
            />
          ) : probe.kind === "error" ? (
            <EmptyOrStaleState
              variant="error"
              compact
              title="Could not read Controller update status"
              description={probe.message}
              actionLabel="Retry"
              onAction={() => {
                setProbe({ kind: "loading" });
                setProbeAttempt((n) => n + 1);
              }}
            />
          ) : probe.kind === "unavailable" ? (
            <InlineAlert tone="info" color="gray">
              No enrolled host is known to run this Controller appliance. Update the Controller
              where it is deployed.
            </InlineAlert>
          ) : probe.kind === "bundle" && bundleStatus ? (
            <Stack gap="sm">
              <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="xs">
                <Paper p="xs" radius="sm" withBorder style={{ borderColor: "var(--nex-border)" }}>
                  <Text size="xs" fw={600} c="dimmed">
                    Channel
                  </Text>
                  <Text size="xs" fw={600}>
                    {channelLabel(bundleStatus.channel)}
                  </Text>
                </Paper>
                <Paper p="xs" radius="sm" withBorder style={{ borderColor: "var(--nex-border)" }}>
                  <Text size="xs" fw={600} c="dimmed">
                    Available release
                  </Text>
                  <Text size="xs" fw={600}>
                    {bundleStatus.available ? bundleStatus.available.version : "None"}
                  </Text>
                </Paper>
                <Paper p="xs" radius="sm" withBorder style={{ borderColor: "var(--nex-border)" }}>
                  <Text size="xs" fw={600} c="dimmed">
                    Last checked
                  </Text>
                  <Text size="xs">
                    {bundleStatus.checked_at ? relativeTime(bundleStatus.checked_at) : "Not checked"}
                  </Text>
                </Paper>
              </SimpleGrid>

              <Group gap="xs" wrap="wrap">
                <Button
                  size="xs"
                  variant="light"
                  color="nexBlue"
                  leftSection={<IconRefresh size={14} />}
                  loading={bundleSubmitting || (isBundleActive && bundleStatus.operation?.action === "check")}
                  disabled={busy || isBundleActive || bundleUncertain === "apply"}
                  onClick={() => void runBundleAction("check")}
                >
                  Check for updates
                </Button>
                <Button
                  size="xs"
                  color="nexBlue"
                  leftSection={<IconDownload size={14} />}
                  disabled={
                    busy ||
                    bundleSubmitting ||
                    isBundleActive ||
                    bundleUncertain === "check" ||
                    !bundleStatus.available
                  }
                  onClick={() => setBundleConfirmOpen(true)}
                >
                  Update Controller
                </Button>
              </Group>

              {isBundleActive && bundleStatus.operation && (
                <InlineAlert tone="info" icon={<IconRefresh size={16} />}>
                  {bundleStatus.operation.action === "apply"
                    ? "Updating the Controller"
                    : "Checking for updates"}
                  {bundleStatus.operation.stage ? ` · ${bundleStatus.operation.stage}` : ""}
                  {bundleStatus.operation.detail ? ` · ${bundleStatus.operation.detail}` : ""}
                </InlineAlert>
              )}

              {bundleWaiting && (
                <InlineAlert tone="warn" icon={<IconInformation size={16} />}>
                  Waiting for the Controller to restart…
                </InlineAlert>
              )}

              {!isBundleActive && bundleOutcome(bundleStatus.operation) && (
                <InlineAlert
                  tone={
                    bundleStatus.operation?.state === "succeeded"
                      ? "ok"
                      : bundleStatus.operation?.state === "rolled_back"
                        ? "warn"
                        : "error"
                  }
                >
                  {bundleOutcome(bundleStatus.operation)}
                </InlineAlert>
              )}

              {bundleError && (
                <InlineAlert tone="error">{bundleError}</InlineAlert>
              )}
            </Stack>
          ) : applianceHost && applianceVM ? (
            <ApplianceUpdates
              key={`${applianceHost.id}/${applianceVM.id}`}
              api={ctx.api}
              applianceHost={applianceHost}
              operations={data.operations}
              multipleControllerVMs={multipleControllerVMs}
              canReadStatus={allows(access, "config.read", clusterPlace(data, applianceHost.cluster_id))}
              busy={busy}
              unavailable={unavailable}
              onNotify={onNotify}
            />
          ) : (
            <InlineAlert tone="info" color="gray">
              {liveAppliances.length > 1
                ? "Multiple live Controller appliances were detected; update the Controller from the host running it."
                : "This Controller is not running as an adopted appliance on a host in this inventory. Update it where it is deployed."}
            </InlineAlert>
          )}
        </Stack>
      </Card>

      {/* Card 2: Host Image Slots & Retained Previous Releases */}
      <Card className="nex-card" radius="md" padding="md">
        <Stack gap="sm">
          <Group justify="space-between" align="center" wrap="wrap" gap="sm">
            <Box>
              <Text size="sm" fw={700}>
                Host image slots &amp; retained previous releases
              </Text>
              <Text size="xs" c="dimmed">
                Each Nex Core host keeps its booted release, any staged update, and its previous A/B
                rollback slot locally.
              </Text>
            </Box>
            <Button
              size="xs"
              variant="light"
              color="nexBlue"
              leftSection={<IconHosts size={14} />}
              onClick={() => onNavigate("hosts")}
            >
              Open Hosts &amp; cluster
            </Button>
          </Group>

          {!canReadConfig ? (
            <InlineAlert tone="warn" icon={<IconLocked size={16} />}>
              {refusal("read host update status")}
            </InlineAlert>
          ) : imageHosts.length === 0 ? (
            <EmptyOrStaleState
              variant="empty"
              compact
              title="No host image status reported"
              description="Enrolled hosts reporting Nex Core A/B image slots appear here."
            />
          ) : (
            <Table.ScrollContainer minWidth={660}>
              <Table className="nex-table" highlightOnHover verticalSpacing="xs">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Host</Table.Th>
                    <Table.Th>Channel</Table.Th>
                    <Table.Th>Booted</Table.Th>
                    <Table.Th>Staged</Table.Th>
                    <Table.Th>Previous (Rollback)</Table.Th>
                    <Table.Th>Phase</Table.Th>
                    <Table.Th ta="right">Actions</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {imageHosts.map((host) => {
                    const img = hostImage(host);
                    const fresh = !unavailable && host.connection === "fresh";
                    const canApply = allows(access, "updates.apply", clusterPlace(data, host.cluster_id));
                    const opRunning = Boolean(img?.operation && !img.operation.finished_at);
                    const canCancelStaged =
                      fresh && canApply && !opRunning && img?.phase === "staged" && Boolean(img.staged);
                    const canRollback =
                      fresh &&
                      canApply &&
                      !opRunning &&
                      Boolean(img?.previous) &&
                      (img?.phase === "committed" || img?.phase === "booted");

                    return (
                      <Table.Tr key={host.id}>
                        <Table.Td>
                          <Text size="xs" fw={600} ff="monospace">
                            {host.hostname}
                          </Text>
                        </Table.Td>
                        <Table.Td>
                          <Badge size="xs" variant="light" color="nexBlue">
                            {channelLabel(img?.channel)}
                          </Badge>
                        </Table.Td>
                        <Table.Td>
                          <Text size="xs" ff="monospace">
                            {img?.booted ? `${img.booted.label} (#${img.booted.sequence})` : "-"}
                          </Text>
                        </Table.Td>
                        <Table.Td>
                          <Text size="xs" ff="monospace" c="dimmed">
                            {img?.staged ? `${img.staged.label} (#${img.staged.sequence})` : "-"}
                          </Text>
                        </Table.Td>
                        <Table.Td>
                          <Text size="xs" ff="monospace" c="dimmed">
                            {img?.previous
                              ? `${img.previous.label} (#${img.previous.sequence})`
                              : "-"}
                          </Text>
                        </Table.Td>
                        <Table.Td>
                          <StatusBadge
                            status={!fresh ? "stale" : img?.phase || "unknown"}
                            label={
                              !fresh
                                ? `${IMAGE_PHASES[img?.phase || ""] || img?.phase || "Unknown"} (stale)`
                                : IMAGE_PHASES[img?.phase || ""] || img?.phase || "Unknown"
                            }
                            size="xs"
                          />
                        </Table.Td>
                        <Table.Td ta="right">
                          <Group gap={6} justify="flex-end" wrap="nowrap">
                            {canCancelStaged && (
                              <Button
                                size="compact-xs"
                                variant="light"
                                color="orange"
                                onClick={() => {
                                  setHostActionError("");
                                  setHostActionTarget({
                                    host,
                                    action: "cancel",
                                    label: `Discard staged release ${img?.staged?.label || ""}`,
                                  });
                                }}
                              >
                                Discard staged
                              </Button>
                            )}
                            {canRollback && (
                              <Button
                                size="compact-xs"
                                variant="light"
                                color="red"
                                onClick={() => {
                                  setHostActionError("");
                                  setShutdownVMs(false);
                                  setHostActionTarget({
                                    host,
                                    action: "rollback",
                                    label: `Roll back to ${img?.previous?.label || "previous release"}`,
                                  });
                                }}
                              >
                                Roll back…
                              </Button>
                            )}
                            {!canCancelStaged && !canRollback && (
                              <Text size="xs" c="dimmed">
                                -
                              </Text>
                            )}
                          </Group>
                        </Table.Td>
                      </Table.Tr>
                    );
                  })}
                </Table.Tbody>
              </Table>
            </Table.ScrollContainer>
          )}
        </Stack>
      </Card>

      {/* Card 3: VMs with Retained Old Disks */}
      {retainedDiskVMs.length > 0 && (
        <Card className="nex-card" radius="md" padding="md">
          <Stack gap="sm">
            <Box>
              <Text size="sm" fw={700}>
                Retained VM old disks ({retainedDiskVMs.length})
              </Text>
              <Text size="xs" c="dimmed">
                Previous disk copies kept on hosts after overwrite restores or disk edits. Deleting
                old copies frees storage once you confirm the current VM is good.
              </Text>
            </Box>

            <Table.ScrollContainer minWidth={540}>
              <Table className="nex-table" verticalSpacing="xs">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>VM</Table.Th>
                    <Table.Th>Host</Table.Th>
                    <Table.Th>State</Table.Th>
                    <Table.Th>Status</Table.Th>
                    <Table.Th ta="right">Action</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {retainedDiskVMs.map((vm) => {
                    const host = data.hosts.find((h) => h.id === vm.host_id);
                    const allowed = vmAllows(
                      access,
                      "vm.delete",
                      clusterPlace(data, vm.cluster_id),
                      vm.protected,
                    );
                    const blocker = !allowed
                      ? refusal("delete retained old disks for this VM")
                      : releaseBlocker(vm, host);
                    return (
                      <Table.Tr key={vm.id}>
                        <Table.Td>
                          <Text size="xs" fw={600}>
                            {vm.name}
                          </Text>
                        </Table.Td>
                        <Table.Td>
                          <Text size="xs" ff="monospace">
                            {host?.hostname || vm.host_id}
                          </Text>
                        </Table.Td>
                        <Table.Td>
                          <StatusBadge status={vm.state} size="xs" />
                        </Table.Td>
                        <Table.Td>
                          <Text size="xs" c="dimmed">
                            Old disks retained
                          </Text>
                        </Table.Td>
                        <Table.Td ta="right">
                          <Tooltip label={blocker} disabled={!blocker} withArrow>
                            <span>
                              <Button
                                size="compact-xs"
                                variant="light"
                                color="red"
                                disabled={busy || unavailable || Boolean(blocker)}
                                onClick={() => {
                                  setReleaseError("");
                                  releaseReqRef.current = "";
                                  setReleaseVMTarget(vm);
                                }}
                              >
                                Delete old disks…
                              </Button>
                            </span>
                          </Tooltip>
                        </Table.Td>
                      </Table.Tr>
                    );
                  })}
                </Table.Tbody>
              </Table>
            </Table.ScrollContainer>
          </Stack>
        </Card>
      )}

      {/* Bundle Controller Update Confirmation */}
      <Modal
        opened={bundleConfirmOpen}
        onClose={() => setBundleConfirmOpen(false)}
        title="Update Nex Controller?"
        centered
        radius="md"
      >
        <Stack gap="md">
          <Text size="sm" c="dimmed">
            The Controller restarts and this console is unavailable for about a minute. Virtual
            machines and hosts keep running. If the new version fails to start, the previous version
            and its data are restored automatically.
          </Text>
          <Group justify="flex-end" gap="sm">
            <Button variant="default" onClick={() => setBundleConfirmOpen(false)}>
              Cancel
            </Button>
            <Button
              color="nexBlue"
              loading={bundleSubmitting}
              onClick={() => void runBundleAction("apply")}
            >
              Update Controller
            </Button>
          </Group>
        </Stack>
      </Modal>

      {/* Host Rollback / Discard Staged ConfirmModal */}
      <ConfirmModal
        opened={Boolean(hostActionTarget)}
        onClose={() => setHostActionTarget(null)}
        onConfirm={handleConfirmHostAction}
        title={
          hostActionTarget
            ? `${hostActionTarget.action === "rollback" ? "Roll back" : "Discard staged release on"} ${hostActionTarget.host.hostname || hostActionTarget.host.id}?`
            : ""
        }
        description={
          hostActionTarget?.action === "rollback"
            ? "The host will reboot into its previous A/B slot."
            : "Discards the staged update in the unused slot. The currently booted release is unchanged."
        }
        targetName={hostActionTarget?.host.hostname || hostActionTarget?.host.id || ""}
        targetNoun="host"
        confirmLabel={
          hostActionTarget?.action === "rollback" ? "Roll back host" : "Discard staged"
        }
        confirmColor={hostActionTarget?.action === "rollback" ? "red" : "orange"}
        busy={hostActionBusy}
        error={hostActionError}
      >
        {hostActionTarget?.action === "rollback" && (
          <Checkbox label="Shut down running VMs first" checked={shutdownVMs} disabled={hostActionBusy}
            onChange={event => setShutdownVMs(event.currentTarget.checked)} />
        )}
      </ConfirmModal>

      {/* VM Retained Old Disks ConfirmModal */}
      <ConfirmModal
        opened={Boolean(releaseVMTarget)}
        onClose={() => setReleaseVMTarget(null)}
        onConfirm={handleReleaseRetainedDisks}
        title={releaseVMTarget ? `Delete old disks of ${releaseVMTarget.name}?` : ""}
        description="Deletes the previous disks, firmware variables, and vTPM state retained from an earlier restore or edit. The VM's current disks are untouched. This cannot be undone."
        targetName={releaseVMTarget?.name || ""}
        targetNoun="VM"
        confirmLabel="Delete old disks"
        confirmColor="red"
        busy={releaseBusy}
        error={releaseError}
      />
    </Stack>
  );
}

// Cluster diagnostics and host bundle export

function DiagnosticsSection({
  ctx,
  clusterID,
  onNotify,
}: {
  ctx: ControllerPageProps["ctx"];
  clusterID: string;
  onNotify: ControllerPageProps["onNotify"];
}) {
  const { data, access } = ctx;
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  const diagnosticClusters = useMemo(
    () =>
      data.clusters.filter((c) => allows(access, "host.diagnostics", clusterPlace(data, c.id))),
    [data, access],
  );

  const diagnosticHosts = useMemo(
    () =>
      data.hosts.filter(
        (h) => !h.revoked && allows(access, "host.diagnostics", clusterPlace(data, h.cluster_id)),
      ),
    [data, access],
  );

  const [selectedClusterID, setSelectedClusterID] = useState(() =>
    clusterID && clusterID !== "*" && diagnosticClusters.some((c) => c.id === clusterID)
      ? clusterID
      : diagnosticClusters[0]?.id || "",
  );
  const [selectedHostID, setSelectedHostID] = useState(() => diagnosticHosts[0]?.id || "");

  useEffect(() => {
    if (clusterID && clusterID !== "*" && diagnosticClusters.some((c) => c.id === clusterID)) {
      setSelectedClusterID(clusterID);
    } else if (!diagnosticClusters.some((c) => c.id === selectedClusterID)) {
      setSelectedClusterID(diagnosticClusters[0]?.id || "");
    }
  }, [clusterID, diagnosticClusters, selectedClusterID]);

  useEffect(() => {
    if (!diagnosticHosts.some((h) => h.id === selectedHostID) && diagnosticHosts.length > 0) {
      setSelectedHostID(diagnosticHosts[0].id);
    }
  }, [diagnosticHosts, selectedHostID]);

  const [healthView, setHealthView] = useState<OperationalHealthView | null>(null);
  const [healthLoading, setHealthLoading] = useState(false);
  const [healthError, setHealthError] = useState("");
  const [now, setNow] = useState(() => Date.now());

  const [capturing, setCapturing] = useState(false);
  const [bundle, setBundle] = useState<DiagnosticBundle | null>(null);
  const [captureError, setCaptureError] = useState("");
  const pendingCaptureRef = useRef<{ host: string; request_id: string } | null>(null);

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 5000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    setHealthView(null);
    setHealthError("");
    setHealthLoading(false);
  }, [selectedClusterID]);

  const healthRequest = useRef(0);
  const loadHealth = useCallback(async (cid: string) => {
    const request = ++healthRequest.current;
    if (!cid) return;
    setHealthLoading(true);
    try {
      const res = await apiRef.current<OperationalHealthView>(
        `clusters/${encodeURIComponent(cid)}/operations`,
      );
      if (request !== healthRequest.current) return;
      setHealthView(res);
      setHealthError("");
    } catch (err) {
      if (request === healthRequest.current) setHealthError(errorMessage(err));
    } finally {
      if (request === healthRequest.current) setHealthLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadHealth(selectedClusterID);
  }, [selectedClusterID, loadHealth, ctx.sseVersion]);

  const captureBundle = async () => {
    if (!selectedHostID) return;
    pendingCaptureRef.current ||= {
      host: selectedHostID,
      request_id: `diagnostic-${crypto.randomUUID()}`,
    };
    const req = pendingCaptureRef.current;
    setCapturing(true);
    setCaptureError("");
    try {
      const result = await apiRef.current<DiagnosticBundle>(
        `hosts/${encodeURIComponent(req.host)}/diagnostics`,
        "POST",
        { request_id: req.request_id },
      );
      setBundle(result);
      pendingCaptureRef.current = null;
      onNotify("Diagnostic bundle captured.");
    } catch (err) {
      const rejected = diagnosticRejected(err);
      if (rejected) pendingCaptureRef.current = null;
      setCaptureError(
        `${errorMessage(err)}${rejected ? "" : " Retry capture for the same host and request."}`,
      );
    } finally {
      setCapturing(false);
    }
  };

  const downloadBundle = () => {
    if (!bundle) return;
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `nex-diagnostics-${bundle.id}.json`;
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  if (diagnosticHosts.length === 0 && diagnosticClusters.length === 0) {
    if (!allows(access, "host.diagnostics")) {
      return (
        <EmptyOrStaleState
          variant="stale"
          title="Diagnostics permission required"
          description={refusal("read operational logs or capture diagnostic bundles")}
        />
      );
    }
    return (
      <EmptyOrStaleState
        variant="empty"
        title="No hosts enrolled yet"
        description="Enroll a Nex Core host before capturing host diagnostics or reading cluster operational health."
      />
    );
  }

  const observedMs = Date.parse(healthView?.observed_at || "");
  const isStale =
    !healthView ||
    healthView.freshness !== "fresh" ||
    Boolean(healthError) ||
    !Number.isFinite(observedMs) ||
    now - observedMs > 120_000 ||
    observedMs > now + 60_000;

  return (
    <Stack gap="md">
      {/* Host Diagnostic Bundle Export */}
      <Card className="nex-card" radius="md" padding="md">
        <Stack gap="sm">
          <Group gap="sm" wrap="nowrap">
            <IconDiagnostics size={38} />
            <Box>
              <Text size="sm" fw={700}>
                Host diagnostic bundle export
              </Text>
              <Text size="xs" c="dimmed">
                Capture an allowlisted JSON bundle of host-reported signals and observations.
              </Text>
            </Box>
          </Group>

          <InlineAlert tone="ok" icon={<IconProtected size={16} />}>
            <Text size="xs">
              <strong>Secrets excluded:</strong> Diagnostic bundles include only allowlisted
              operational signals and observations. Raw logs, workload configuration, credentials,
              and private keys are never included.
            </Text>
          </InlineAlert>

          {captureError && (
            <InlineAlert tone="error">{captureError}</InlineAlert>
          )}

          <Group align="flex-end" gap="sm" wrap="wrap">
            <Select
              size="xs"
              label="Target host"
              w={260}
              maw="100%"
              disabled={capturing || Boolean(pendingCaptureRef.current)}
              data={diagnosticHosts.map((h) => ({
                value: h.id,
                label: `${h.hostname} (${h.connection})`,
              }))}
              value={selectedHostID || null}
              onChange={(val) => {
                if (!val) return;
                setSelectedHostID(val);
                setBundle(null);
              }}
            />
            <Button
              size="xs"
              color="nexBlue"
              loading={capturing}
              disabled={!selectedHostID}
              leftSection={<IconDownload size={14} />}
              onClick={() => void captureBundle()}
            >
              {pendingCaptureRef.current ? "Retry capture" : "Capture diagnostics"}
            </Button>
          </Group>

          {bundle && (
            <Paper
              p="sm"
              radius="md"
              className="nex-subtle-box"
            >
              <Group justify="space-between" align="center" wrap="wrap" gap="sm">
                <Box>
                  <Text size="xs" fw={700}>
                    Bundle <Code fz="xs">{bundle.id}</Code> ready
                  </Text>
                  <Text size="xs" c="dimmed">
                    Captured {formatDate(bundle.created_at)} · {bundle.signals?.length ?? 0} signal
                    {(bundle.signals?.length ?? 0) === 1 ? "" : "s"}
                    {bundle.truncated ? " (truncated)" : ""}
                  </Text>
                </Box>
                <Button
                  size="xs"
                  variant="light"
                  color="pastelMint"
                  leftSection={<IconDownload size={14} />}
                  onClick={downloadBundle}
                >
                  Download JSON
                </Button>
              </Group>
            </Paper>
          )}
        </Stack>
      </Card>

      {/* Cluster Operational Health Signals */}
      {diagnosticClusters.length > 0 && (
        <Card className="nex-card" radius="md" padding="md">
          <Stack gap="sm">
            <Group justify="space-between" align="center" wrap="wrap" gap="sm">
              <Box>
                <Text size="sm" fw={700}>
                  Cluster operational signals
                </Text>
                <Text size="xs" c="dimmed">
                  Actionable operational signals reported directly by the cluster master.
                </Text>
              </Box>
              <Group gap="xs" wrap="wrap">
                {diagnosticClusters.length > 1 && (
                  <>
                    <Text
                      component="label"
                      htmlFor="diagnostics-signals-cluster"
                      size="xs"
                      c="dimmed"
                    >
                      Cluster
                    </Text>
                    <Select
                      id="diagnostics-signals-cluster"
                      size="xs"
                      w={220}
                      maw="100%"
                      aria-label="Select cluster for operational signals"
                      data={diagnosticClusters.map((c) => ({ value: c.id, label: c.name }))}
                      value={selectedClusterID || null}
                      onChange={(val) => {
                        if (val) setSelectedClusterID(val);
                      }}
                    />
                  </>
                )}
                <Button
                  size="xs"
                  variant="default"
                  loading={healthLoading}
                  leftSection={<IconRefresh size={14} />}
                  onClick={() => void loadHealth(selectedClusterID)}
                >
                  Refresh
                </Button>
              </Group>
            </Group>

            {healthError && (
              <InlineAlert tone="error">{healthError}</InlineAlert>
            )}

            {healthLoading && !healthView && (
              <EmptyOrStaleState
                variant="loading"
                compact
                title="Reading cluster health signals…"
              />
            )}

            {healthView && (
              <>
                <Group gap="xs" wrap="wrap">
                  <StatusBadge
                    status={isStale ? "stale" : "fresh"}
                    label={isStale ? "Stale or unavailable" : "Current host report"}
                    size="xs"
                  />
                  <Text size="xs" c="dimmed">
                    Observed: {formatDate(healthView.observed_at)}
                  </Text>
                  {healthView.truncated && (
                    <Badge size="xs" variant="light" color="orange">
                      Signal list truncated
                    </Badge>
                  )}
                </Group>

                {healthView.signals.length === 0 ? (
                  <Text size="xs" c="dimmed">
                    {isStale
                      ? "No current signal report is available."
                      : "No actionable signals in the current report."}
                  </Text>
                ) : (
                  <Table.ScrollContainer minWidth={500}>
                    <Table className="nex-table" verticalSpacing="xs">
                      <Table.Thead>
                        <Table.Tr>
                          <Table.Th>Signal</Table.Th>
                          <Table.Th>Resource</Table.Th>
                          <Table.Th>Recommended action</Table.Th>
                        </Table.Tr>
                      </Table.Thead>
                      <Table.Tbody>
                        {healthView.signals.map((sig) => (
                          <Table.Tr key={sig.id}>
                            <Table.Td>
                              <StatusBadge
                                status={sig.severity}
                                label={sig.code.replaceAll("-", " ")}
                                size="xs"
                              />
                            </Table.Td>
                            <Table.Td>
                              <Text size="xs" ff="monospace">
                                {sig.resource_id}
                              </Text>
                            </Table.Td>
                            <Table.Td>
                              <Text size="xs">{sig.action}</Text>
                            </Table.Td>
                          </Table.Tr>
                        ))}
                      </Table.Tbody>
                    </Table>
                  </Table.ScrollContainer>
                )}
              </>
            )}
          </Stack>
        </Card>
      )}
    </Stack>
  );
}


export function SettingsPage({
  ctx,
  clusterID,
  searchQuery,
  routeParams,
  onNavigate,
  onNotify,
}: ControllerPageProps) {
  const { data, access, session, busy } = ctx;
  const catalogue = useContext(PermissionsContext);
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  const activeSection = normalizeSection(routeParams.get("section"));
  const canManageAccounts = allows(access, "full_access");
  const canUseTokens = allows(access, "api.tokens");
  const canCreateSite = allows(access, "site.manage", {});

  // Accounts and permissions
  const [accounts, setAccounts] = useState<Account[]>([]);
  const [tokenCounts, setTokenCounts] = useState<Record<string, number>>({});
  const [accountsLoading, setAccountsLoading] = useState(false);
  const [accountsError, setAccountsError] = useState("");
  const [accountActionBusy, setAccountActionBusy] = useState(false);
  const [accountFilter, setAccountFilter] = useState("");

  // Create Account Modal
  const [createAccountOpen, setCreateAccountOpen] = useState(false);
  const prevCreateAccountOpenRef = useRef(false);
  const [newUsername, setNewUsername] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newConfirm, setNewConfirm] = useState("");
  const [newFullAccess, setNewFullAccess] = useState(false);
  const [newEntries, setNewEntries] = useState<AccessEntry[]>([]);
  const [createAccountError, setCreateAccountError] = useState("");

  // Edit Grants Modal
  const [editAccountTarget, setEditAccountTarget] = useState<Account | null>(null);
  const prevEditAccountOpenRef = useRef(false);
  const [editFullAccess, setEditFullAccess] = useState(false);
  const [editEntries, setEditEntries] = useState<AccessEntry[]>([]);
  const [editAccountError, setEditAccountError] = useState("");

  // Reset Password Modal
  const [resetPwdTarget, setResetPwdTarget] = useState<Account | null>(null);
  const prevResetPwdOpenRef = useRef(false);
  const [resetPwd, setResetPwd] = useState("");
  const [resetPwdConfirm, setResetPwdConfirm] = useState("");
  const [resetPwdError, setResetPwdError] = useState("");

  // Delete Account ConfirmModal
  const [deleteAccountTarget, setDeleteAccountTarget] = useState<Account | null>(null);
  const [deleteAccountError, setDeleteAccountError] = useState("");

  // API tokens
  const [tokenOwner, setTokenOwner] = useState(session.username);
  const [tokens, setTokens] = useState<ApiToken[] | null>(null);
  const [tokensLoading, setTokensLoading] = useState(false);
  const [tokensError, setTokensError] = useState("");
  const [tokenBusy, setTokenBusy] = useState(false);

  // Create Token Modal (with one-time secret reveal)
  const [createTokenOpen, setCreateTokenOpen] = useState(false);
  const prevCreateTokenOpenRef = useRef(false);
  const [tokenName, setTokenName] = useState("");
  const [tokenDays, setTokenDays] = useState("");
  const [createTokenError, setCreateTokenError] = useState("");
  const [revealedTokenSecret, setRevealedTokenSecret] = useState<string | null>(null);

  // Revoke Token ConfirmModal
  const [revokeTarget, setRevokeTarget] = useState<ApiToken | "all" | null>(null);
  const [revokeError, setRevokeError] = useState("");

  const [aboutVersion, setAboutVersion] = useState<string | null>(null);

  // Keep tokenOwner valid if session changes.
  useEffect(() => {
    if (!canManageAccounts) {
      setTokenOwner(session.username);
    }
  }, [canManageAccounts, session.username]);

  // Reset dialogs only on open so SSE refreshes preserve edits.
  useEffect(() => {
    if (createAccountOpen && !prevCreateAccountOpenRef.current) {
      setNewUsername("");
      setNewPassword("");
      setNewConfirm("");
      setNewFullAccess(false);
      setNewEntries([]);
      setCreateAccountError("");
    }
    prevCreateAccountOpenRef.current = createAccountOpen;
  }, [createAccountOpen]);

  useEffect(() => {
    const opened = Boolean(editAccountTarget);
    if (opened && !prevEditAccountOpenRef.current && editAccountTarget) {
      setEditFullAccess(editAccountTarget.full_access);
      setEditEntries(
        editAccountTarget.access.map((e) => ({
          scope: { ...e.scope },
          permissions: [...e.permissions],
        })),
      );
      setEditAccountError("");
    }
    prevEditAccountOpenRef.current = opened;
  }, [editAccountTarget]);

  useEffect(() => {
    const opened = Boolean(resetPwdTarget);
    if (opened && !prevResetPwdOpenRef.current) {
      setResetPwd("");
      setResetPwdConfirm("");
      setResetPwdError("");
    }
    prevResetPwdOpenRef.current = opened;
  }, [resetPwdTarget]);

  useEffect(() => {
    if (createTokenOpen && !prevCreateTokenOpenRef.current) {
      setTokenName("");
      setTokenDays("");
      setCreateTokenError("");
      setRevealedTokenSecret(null);
    }
    prevCreateTokenOpenRef.current = createTokenOpen;
  }, [createTokenOpen]);

  // Load accounts list (when Users tab or full-access Tokens switcher opens).
  const loadAccounts = useCallback(async () => {
    if (!canManageAccounts) return;
    setAccountsLoading(true);
    try {
      const list = await apiRef.current<Account[]>("accounts");
      setAccounts(Array.isArray(list) ? list : []);
      setAccountsError("");
      await Promise.all(
        (Array.isArray(list) ? list : []).map(async (acc) => {
          try {
            const listTokens = await apiRef.current<ApiToken[]>(
              `accounts/${encodeURIComponent(acc.username)}/tokens`,
            );
            setTokenCounts((prev) => ({ ...prev, [acc.username]: listTokens.length }));
          } catch {
            // Leave unknown count as "-".
          }
        }),
      );
    } catch (err) {
      setAccountsError(errorMessage(err));
    } finally {
      setAccountsLoading(false);
    }
  }, [canManageAccounts]);

  useEffect(() => {
    if ((activeSection === "users" || activeSection === "tokens") && canManageAccounts) {
      void loadAccounts();
    }
  }, [activeSection, canManageAccounts, loadAccounts]);

  // Load API tokens for tokenOwner.
  const tokensReqRef = useRef(0);
  const loadTokens = useCallback(
    async (username: string) => {
      if (!canUseTokens || !username) return;
      const req = ++tokensReqRef.current;
      setTokensLoading(true);
      try {
        const list = await apiRef.current<ApiToken[]>(
          `accounts/${encodeURIComponent(username)}/tokens`,
        );
        if (tokensReqRef.current !== req) return;
        const normalized = Array.isArray(list) ? list : [];
        setTokens(normalized);
        setTokensError("");
        setTokenCounts((prev) => ({ ...prev, [username]: normalized.length }));
      } catch (err) {
        if (tokensReqRef.current !== req) return;
        setTokensError(errorMessage(err));
      } finally {
        if (tokensReqRef.current === req) {
          setTokensLoading(false);
        }
      }
    },
    [canUseTokens],
  );

  useEffect(() => {
    if (activeSection === "tokens" && canUseTokens) {
      setTokens(null);
      setTokensError("");
      void loadTokens(tokenOwner);
    }
  }, [activeSection, canUseTokens, tokenOwner, loadTokens]);

  // Load Controller version for About section.
  useEffect(() => {
    if (activeSection !== "about") return;
    let active = true;
    void apiRef
      .current<{ version: string }>("controller/version")
      .then((res) => {
        if (active) setAboutVersion(res.version || "");
      })
      .catch(() => {
        if (active) setAboutVersion("");
      });
    return () => {
      active = false;
    };
  }, [activeSection]);

  // Account changes
  const createValidationIssue =
    accountIssue(true, newUsername, newPassword, newConfirm) ||
    (newFullAccess ? "" : newEntries.map((e) => entryIssue(e, catalogue)).find(Boolean) || "");

  const handleCreateAccount = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (createValidationIssue) {
      setCreateAccountError(createValidationIssue);
      return;
    }
    setAccountActionBusy(true);
    setCreateAccountError("");
    try {
      await apiRef.current("accounts", "POST", {
        username: newUsername,
        password: newPassword,
        disabled: false,
        full_access: newFullAccess,
        access: newFullAccess ? [] : newEntries,
      });
      setCreateAccountOpen(false);
      onNotify(`Account ${newUsername} created.`);
      await loadAccounts();
    } catch (err) {
      setCreateAccountError(errorMessage(err));
    } finally {
      setAccountActionBusy(false);
    }
  };

  const editValidationIssue = editFullAccess
    ? ""
    : editEntries.map((e) => entryIssue(e, catalogue)).find(Boolean) || "";

  const handleSaveGrants = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!editAccountTarget) return;
    if (editValidationIssue) {
      setEditAccountError(editValidationIssue);
      return;
    }
    setAccountActionBusy(true);
    setEditAccountError("");
    try {
      await apiRef.current(
        `accounts/${encodeURIComponent(editAccountTarget.username)}`,
        "PUT",
        {
          disabled: editAccountTarget.disabled,
          full_access: editFullAccess,
          access: editFullAccess ? [] : editEntries,
        },
      );
      const savedName = editAccountTarget.username;
      setEditAccountTarget(null);
      onNotify(`Updated access for ${savedName}. Existing sessions and consoles were revoked.`);
      await loadAccounts();
    } catch (err) {
      setEditAccountError(errorMessage(err));
    } finally {
      setAccountActionBusy(false);
    }
  };

  const resetPwdIssue = passwordIssue(resetPwd, resetPwdConfirm, true);

  const handleResetPassword = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!resetPwdTarget) return;
    if (resetPwdIssue) {
      setResetPwdError(resetPwdIssue);
      return;
    }
    setAccountActionBusy(true);
    setResetPwdError("");
    try {
      await apiRef.current(
        `accounts/${encodeURIComponent(resetPwdTarget.username)}`,
        "PUT",
        {
          disabled: resetPwdTarget.disabled,
          full_access: resetPwdTarget.full_access,
          access: resetPwdTarget.full_access ? [] : resetPwdTarget.access,
          password: resetPwd,
        },
      );
      const savedName = resetPwdTarget.username;
      setResetPwdTarget(null);
      onNotify(`Password reset for ${savedName}. Existing sessions and consoles were revoked.`);
      await loadAccounts();
    } catch (err) {
      setResetPwdError(errorMessage(err));
    } finally {
      setAccountActionBusy(false);
    }
  };

  const handleToggleAccountDisabled = async (account: Account) => {
    setAccountActionBusy(true);
    setAccountsError("");
    try {
      const nextDisabled = !account.disabled;
      await apiRef.current(`accounts/${encodeURIComponent(account.username)}`, "PUT", {
        disabled: nextDisabled,
        full_access: account.full_access,
        access: account.full_access ? [] : account.access,
      });
      onNotify(
        nextDisabled
          ? `Disabled account ${account.username}; active sessions revoked.`
          : `Enabled account ${account.username}.`,
      );
      await loadAccounts();
    } catch (err) {
      setAccountsError(errorMessage(err));
    } finally {
      setAccountActionBusy(false);
    }
  };

  const handleDeleteAccount = async () => {
    if (!deleteAccountTarget) return;
    setAccountActionBusy(true);
    setDeleteAccountError("");
    try {
      const target = deleteAccountTarget.username;
      await apiRef.current(`accounts/${encodeURIComponent(target)}`, "DELETE");
      setDeleteAccountTarget(null);
      onNotify(`Deleted account ${target}; its sessions and consoles were revoked.`);
      await loadAccounts();
    } catch (err) {
      setDeleteAccountError(errorMessage(err));
    } finally {
      setAccountActionBusy(false);
    }
  };

  // Token changes
  const createTokenValidation = tokens ? tokenIssue(tokenName, tokens) : "";

  const handleCreateToken = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (createTokenValidation) {
      setCreateTokenError(createTokenValidation);
      return;
    }
    setTokenBusy(true);
    setCreateTokenError("");
    try {
      const created = await apiRef.current<ApiToken & { token: string }>(
        `accounts/${encodeURIComponent(tokenOwner)}/tokens`,
        "POST",
        {
          name: tokenName,
          ...(tokenDays ? { expires_in_days: Number(tokenDays) } : {}),
        },
      );
      setRevealedTokenSecret(created.token);
      setTokenName("");
      setTokenDays("");
      await loadTokens(tokenOwner);
    } catch (err) {
      setCreateTokenError(errorMessage(err));
    } finally {
      setTokenBusy(false);
    }
  };

  const handleCloseCreateTokenModal = () => {
    setRevealedTokenSecret(null);
    setCreateTokenOpen(false);
  };

  const handleRevokeToken = async () => {
    if (!revokeTarget) return;
    const path = `accounts/${encodeURIComponent(tokenOwner)}/tokens`;
    setTokenBusy(true);
    setRevokeError("");
    let done = 0;
    let doomed: ApiToken[] = [];
    try {
      doomed =
        revokeTarget === "all" ? await apiRef.current<ApiToken[]>(path) : [revokeTarget];
      for (const item of doomed) {
        await apiRef
          .current(`${path}/${encodeURIComponent(item.id)}`, "DELETE")
          .catch((err: Error & { status?: number }) => {
            if (err.status !== 404) throw err;
          });
        done += 1;
      }
      setRevokeTarget(null);
      onNotify(
        revokeTarget === "all"
          ? `Revoked ${done} token${done === 1 ? "" : "s"} for ${tokenOwner}.`
          : `Revoked token ${revokeTarget.name}.`,
      );
      await loadTokens(tokenOwner);
    } catch (err) {
      setRevokeError(
        `${revokeTarget === "all" ? `Revoked ${done} of ${doomed.length} tokens. ` : ""}${errorMessage(err)}`,
      );
    } finally {
      setTokenBusy(false);
    }
  };

  const activeHosts = useMemo(() => data.hosts.filter((h) => !h.revoked), [data.hosts]);

  const combinedAccountQuery = `${searchQuery} ${accountFilter}`.trim().toLowerCase();
  const filteredAccounts = useMemo(() => {
    if (!combinedAccountQuery) return accounts;
    return accounts.filter(
      (a) =>
        a.username.toLowerCase().includes(combinedAccountQuery) ||
        accessSummary(a, data).toLowerCase().includes(combinedAccountQuery),
    );
  }, [accounts, combinedAccountQuery, data]);

  const origin =
    typeof location !== "undefined" && location.origin && location.origin !== "null"
      ? location.origin
      : "Unavailable";
  const apiBaseUrl = origin !== "Unavailable" ? `${origin}/api/v1` : "/api/v1";

  return (
    <Stack gap="md">
      <Group justify="space-between" align="flex-start" wrap="wrap" gap="sm">
        <Box>
          <Title order={3} fz={20} fw={700} lh={1.2}>
            Controller settings
          </Title>
          <Text size="xs" mt={3} c="dimmed">
            Sites &amp; host enrollment, accounts &amp; RBAC, API tokens, updates, diagnostics, and
            Controller info
          </Text>
        </Box>

        <Group gap="xs" wrap="wrap">
          <Button
            size="xs"
            variant="light"
            color="nexBlue"
            leftSection={<IconActivity size={14} />}
            onClick={() => onNavigate("activity")}
          >
            Activity &amp; tasks
          </Button>
          <Button
            size="xs"
            variant="default"
            loading={busy}
            leftSection={<IconRefresh size={14} />}
            onClick={() => void ctx.reload()}
          >
            Refresh
          </Button>
        </Group>
      </Group>

      {/* Main Section Tabs */}
      <Tabs
        keepMounted={false}
        value={activeSection}
        onChange={(val) => {
          if (
            val === "sites" ||
            val === "users" ||
            val === "tokens" ||
            val === "updates" ||
            val === "diagnostics" ||
            val === "about"
          ) {
            onNavigate("settings", { section: val });
          }
        }}
        variant="pills"
        color="nexBlue"
        radius="md"
      >
        <Tabs.List
          w="fit-content"
          maw="100%"
          p={4}
          mb="md"
          style={{
            gap: 4,
            backgroundColor: "var(--nex-surface)",
            border: "1px solid var(--nex-border)",
            borderRadius: "var(--mantine-radius-md)",
          }}
        >
          <Tabs.Tab value="sites" leftSection={<IconSite size={14} />}>
            Sites &amp; enrollment
          </Tabs.Tab>
          <Tabs.Tab value="users" leftSection={<IconRoles size={14} />}>
            Accounts &amp; RBAC
          </Tabs.Tab>
          <Tabs.Tab value="tokens" leftSection={<IconKey size={14} />}>
            API tokens
          </Tabs.Tab>
          <Tabs.Tab value="updates" leftSection={<IconHostUpdate size={14} />}>
            Updates &amp; retained
          </Tabs.Tab>
          <Tabs.Tab value="diagnostics" leftSection={<IconDiagnostics size={14} />}>
            Diagnostics
          </Tabs.Tab>
          <Tabs.Tab value="about" leftSection={<IconInformation size={14} />}>
            About
          </Tabs.Tab>
        </Tabs.List>

        <Tabs.Panel value="sites">
          <Stack gap="md">
            <Card className="nex-card" radius="md" padding="md">
              <Stack gap="sm">
                <Group justify="space-between" align="center" wrap="wrap" gap="sm">
                  <Group gap="sm" wrap="nowrap">
                    <IconSite size={38} />
                    <Box>
                      <Group gap={6}>
                        <Text size="sm" fw={700}>Sites</Text>
                        <Badge size="xs" variant="light" color="nexBlue">
                          {data.sites.length} {data.sites.length === 1 ? "site" : "sites"}
                        </Badge>
                      </Group>
                      <Text size="xs" c="dimmed">
                        Enrollment tokens bind to a site. Enrolling hosts start as cluster masters.
                      </Text>
                    </Box>
                  </Group>
                  <Tooltip
                    label={refusal("create sites")}
                    disabled={canCreateSite}
                    withArrow
                  >
                    <span>
                      <Button
                        size="xs"
                        color="nexBlue"
                        leftSection={<IconPlus size={14} />}
                        disabled={busy || !canCreateSite}
                        onClick={() => ctx.dialogs.createSite()}
                      >
                        Create site
                      </Button>
                    </span>
                  </Tooltip>
                </Group>

                {data.sites.length === 0 ? (
                  <EmptyOrStaleState
                    variant="empty"
                    compact
                    title="No sites yet"
                    description="Create a site before enrolling your first Nex Core host."
                    actionLabel={canCreateSite ? "Create site" : undefined}
                    onAction={canCreateSite ? () => ctx.dialogs.createSite() : undefined}
                  />
                ) : (
                  <Table.ScrollContainer minWidth={560}>
                    <Table className="nex-table" highlightOnHover verticalSpacing="sm">
                      <Table.Thead>
                        <Table.Tr>
                          <Table.Th>Site</Table.Th>
                          <Table.Th>Clusters</Table.Th>
                          <Table.Th>Hosts</Table.Th>
                          <Table.Th ta="right">Actions</Table.Th>
                        </Table.Tr>
                      </Table.Thead>
                      <Table.Tbody>
                        {data.sites.map((site) => {
                          const siteClusters = data.clusters.filter((c) => c.site_id === site.id);
                          const siteHosts = activeHosts.filter((h) =>
                            siteClusters.some((c) => c.id === h.cluster_id),
                          );
                          const freshHosts = siteHosts.filter(
                            (h) => h.connection === "fresh",
                          ).length;
                          const canEnroll = allows(access, "host.enroll", { site_id: site.id });
                          const canDelete = canDeleteSite(access, site.id);

                          return (
                            <Table.Tr key={site.id}>
                              <Table.Td>
                                <Text size="sm" fw={600}>
                                  {site.name}
                                </Text>
                                <Text size="11px" ff="monospace" c="dimmed">
                                  {site.id}
                                </Text>
                              </Table.Td>
                              <Table.Td>
                                <Group gap={4} wrap="wrap">
                                  <Badge size="xs" variant="light" color="nexBlue">
                                    {siteClusters.length} cluster
                                    {siteClusters.length === 1 ? "" : "s"}
                                  </Badge>
                                  {siteClusters.slice(0, 3).map((c) => (
                                    <Anchor
                                      key={c.id}
                                      size="xs"
                                      component="button"
                                      type="button"
                                      onClick={() => onNavigate("hosts", { cluster: c.id })}
                                    >
                                      {c.name}
                                    </Anchor>
                                  ))}
                                </Group>
                              </Table.Td>
                              <Table.Td>
                                <Text size="xs">
                                  {siteHosts.length} host{siteHosts.length === 1 ? "" : "s"}
                                  {siteHosts.length > 0 ? ` (${freshHosts} fresh)` : ""}
                                </Text>
                              </Table.Td>
                              <Table.Td ta="right">
                                <Group gap="xs" justify="flex-end" wrap="nowrap">
                                  <Tooltip
                                    label={refusal("enroll hosts in this site")}
                                    disabled={canEnroll}
                                    withArrow
                                  >
                                    <span>
                                      <Button
                                        size="compact-xs"
                                        variant="light"
                                        color="nexBlue"
                                        leftSection={<IconPlus size={12} />}
                                        disabled={busy || !canEnroll}
                                        onClick={() => ctx.dialogs.addHost(site.id)}
                                      >
                                        Add host
                                      </Button>
                                    </span>
                                  </Tooltip>
                                  <Tooltip
                                    label={refusal("delete this site and its clusters")}
                                    disabled={canDelete}
                                    withArrow
                                  >
                                    <span>
                                      <Button
                                        size="compact-xs"
                                        variant="light"
                                        color="red"
                                        leftSection={<IconDelete size={14} />}
                                        disabled={busy || !canDelete}
                                        onClick={() => ctx.dialogs.deleteSite(site.id)}
                                      >
                                        Delete site
                                      </Button>
                                    </span>
                                  </Tooltip>
                                </Group>
                              </Table.Td>
                            </Table.Tr>
                          );
                        })}
                      </Table.Tbody>
                    </Table>
                  </Table.ScrollContainer>
                )}
              </Stack>
            </Card>

            <Text size="xs" c="dimmed">
              To join another host to an existing cluster, enroll it in the site and open that
              cluster&apos;s Members workflow under Hosts &amp; cluster.
            </Text>
          </Stack>
        </Tabs.Panel>

        <Tabs.Panel value="users">
          {!canManageAccounts ? (
            <EmptyOrStaleState
              variant="stale"
              title="Full access required"
              description="Only accounts with Full access can view, create, edit, or delete Controller accounts."
            />
          ) : (
            <Stack gap="md">
              {accountsError && (
                <InlineAlert tone="error">{accountsError}</InlineAlert>
              )}

              <Card className="nex-card" radius="md" padding="md">
                <Stack gap="sm">
                  <Group justify="space-between" align="center" wrap="wrap" gap="sm">
                    <Box>
                      <Text size="sm" fw={700}>
                        Accounts &amp; RBAC ({accounts.length})
                      </Text>
                      <Text size="xs" c="dimmed">
                        Full-access accounts control everything. Scoped accounts hold explicit
                        grants at Global, Site, or Cluster scope.
                      </Text>
                    </Box>

                    <Group gap="xs" wrap="wrap">
                      <Text
                        component="label"
                        htmlFor="settings-account-filter"
                        size="xs"
                        c="dimmed"
                      >
                        Search
                      </Text>
                      <TextInput
                        id="settings-account-filter"
                        size="xs"
                        placeholder="Filter accounts…"
                        aria-label="Filter accounts"
                        value={accountFilter}
                        onChange={(e) => setAccountFilter(e.currentTarget.value)}
                        w={200}
                        maw="100%"
                      />
                      <Button
                        size="xs"
                        color="nexBlue"
                        leftSection={<IconPlus size={14} />}
                        disabled={accountActionBusy}
                        onClick={() => setCreateAccountOpen(true)}
                      >
                        Create account
                      </Button>
                    </Group>
                  </Group>

                  {accountsLoading && accounts.length === 0 ? (
                    <EmptyOrStaleState variant="loading" compact title="Loading accounts…" />
                  ) : filteredAccounts.length === 0 ? (
                    <EmptyOrStaleState
                      variant="empty"
                      compact
                      title={
                        combinedAccountQuery ? "No matching accounts" : "No accounts found"
                      }
                      description={
                        combinedAccountQuery
                          ? "No accounts match the active filter."
                          : "Create an account to grant operator access to Nex Controller."
                      }
                      actionLabel={
                        accountFilter.trim()
                          ? "Clear filter"
                          : !combinedAccountQuery
                            ? "Create account"
                            : undefined
                      }
                      onAction={
                        accountFilter.trim()
                          ? () => setAccountFilter("")
                          : !combinedAccountQuery
                            ? () => setCreateAccountOpen(true)
                            : undefined
                      }
                    />
                  ) : (
                    <Table.ScrollContainer minWidth={660}>
                      <Table className="nex-table" highlightOnHover verticalSpacing="sm">
                        <Table.Thead>
                          <Table.Tr>
                            <Table.Th>Username</Table.Th>
                            <Table.Th>Access</Table.Th>
                            <Table.Th>API Tokens</Table.Th>
                            <Table.Th>Status</Table.Th>
                            <Table.Th ta="right">Actions</Table.Th>
                          </Table.Tr>
                        </Table.Thead>
                        <Table.Tbody>
                          {filteredAccounts.map((acc) => (
                            <Table.Tr key={acc.username}>
                              <Table.Td>
                                <Group gap={6} wrap="nowrap">
                                  <IconAccount size={14} aria-hidden="true" />
                                  <Text size="xs" fw={600} ff="monospace">
                                    {acc.username}
                                  </Text>
                                  {acc.username === session.username && (
                                    <Badge size="xs" variant="light" color="nexBlue">
                                      You
                                    </Badge>
                                  )}
                                </Group>
                              </Table.Td>
                              <Table.Td>
                                {acc.full_access ? (
                                  <Badge size="xs" variant="filled" color="nexBlue">
                                    Full access
                                  </Badge>
                                ) : (
                                  <Text size="xs">{accessSummary(acc, data)}</Text>
                                )}
                              </Table.Td>
                              <Table.Td>
                                <Text size="xs" ff="monospace">
                                  {tokenCounts[acc.username] ?? "-"}
                                </Text>
                              </Table.Td>
                              <Table.Td>
                                <StatusBadge
                                  status={acc.disabled ? "disabled" : "enabled"}
                                  label={acc.disabled ? "Disabled" : "Enabled"}
                                  size="xs"
                                />
                              </Table.Td>
                              <Table.Td ta="right">
                                <Group gap={6} justify="flex-end" wrap="nowrap">
                                  <Button
                                    size="compact-xs"
                                    variant="light"
                                    color="nexBlue"
                                    leftSection={<IconEdit size={14} />}
                                    disabled={accountActionBusy}
                                    onClick={() => setEditAccountTarget(acc)}
                                  >
                                    Grants
                                  </Button>
                                  <Button
                                    size="compact-xs"
                                    variant="light"
                                    color="gray"
                                    leftSection={<IconLocked size={14} />}
                                    disabled={accountActionBusy}
                                    onClick={() => setResetPwdTarget(acc)}
                                  >
                                    Password
                                  </Button>
                                  <Button
                                    size="compact-xs"
                                    variant="light"
                                    color={acc.disabled ? "teal" : "orange"}
                                    leftSection={
                                      acc.disabled ? (
                                        <IconAccountEnable size={14} />
                                      ) : (
                                        <IconAccountDisable size={14} />
                                      )
                                    }
                                    disabled={accountActionBusy}
                                    onClick={() => void handleToggleAccountDisabled(acc)}
                                  >
                                    {acc.disabled ? "Enable" : "Disable"}
                                  </Button>
                                  <ActionIcon
                                    size="sm"
                                    variant="subtle"
                                    color="red"
                                    aria-label={`Delete account ${acc.username}`}
                                    disabled={accountActionBusy}
                                    onClick={() => {
                                      setDeleteAccountError("");
                                      setDeleteAccountTarget(acc);
                                    }}
                                  >
                                    <IconDelete size={18} aria-hidden="true" />
                                  </ActionIcon>
                                </Group>
                              </Table.Td>
                            </Table.Tr>
                          ))}
                        </Table.Tbody>
                      </Table>
                    </Table.ScrollContainer>
                  )}
                </Stack>
              </Card>
            </Stack>
          )}
        </Tabs.Panel>

        <Tabs.Panel value="tokens">
          {!canUseTokens ? (
            <EmptyOrStaleState
              variant="stale"
              title="API tokens permission required"
              description={refusal("create or manage API tokens")}
            />
          ) : (
            <Stack gap="md">
              {tokensError && (
                <InlineAlert tone="error">{tokensError}</InlineAlert>
              )}

              <Card className="nex-card" radius="md" padding="md">
                <Stack gap="sm">
                  <Group justify="space-between" align="center" wrap="wrap" gap="sm">
                    <Box>
                      <Text size="sm" fw={700}>
                        API tokens for <Code fz="xs">{tokenOwner}</Code>
                      </Text>
                      <Text size="xs" c="dimmed">
                        Bearer tokens act with the permissions of {tokenOwner} (up to {MAX_TOKENS}{" "}
                        per account). Treat tokens like passwords.
                      </Text>
                    </Box>

                    <Group gap="xs" wrap="wrap">
                      {canManageAccounts && accounts.length > 1 && (
                        <>
                          <Text
                            component="label"
                            htmlFor="settings-token-owner"
                            size="xs"
                            c="dimmed"
                          >
                            Account
                          </Text>
                          <Select
                            id="settings-token-owner"
                            size="xs"
                            w={180}
                            maw="100%"
                            aria-label="Account for API tokens"
                            data={accounts.map((a) => ({ value: a.username, label: a.username }))}
                            value={tokenOwner}
                            onChange={(val) => {
                              if (val) setTokenOwner(val);
                            }}
                          />
                        </>
                      )}
                      <Button
                        size="xs"
                        color="nexBlue"
                        leftSection={<IconPlus size={14} />}
                        disabled={tokenBusy || (tokens !== null && tokens.length >= MAX_TOKENS)}
                        onClick={() => setCreateTokenOpen(true)}
                      >
                        Create token
                      </Button>
                      {tokens && tokens.length > 0 && (
                        <Button
                          size="xs"
                          variant="light"
                          color="red"
                          disabled={tokenBusy}
                          onClick={() => {
                            setRevokeError("");
                            setRevokeTarget("all");
                          }}
                        >
                          Revoke all…
                        </Button>
                      )}
                    </Group>
                  </Group>

                  {tokensLoading && tokens === null ? (
                    <EmptyOrStaleState variant="loading" compact title="Loading API tokens…" />
                  ) : tokens === null && tokensError ? (
                    <EmptyOrStaleState
                      variant="error"
                      compact
                      title="Could not read API tokens"
                      description={tokensError}
                      actionLabel="Retry"
                      onAction={() => {
                        void loadTokens(tokenOwner);
                      }}
                      busy={tokensLoading}
                    />
                  ) : !tokens || tokens.length === 0 ? (
                    <EmptyOrStaleState
                      variant="empty"
                      compact
                      title="No API tokens"
                      description="Create a token to authenticate scripts or Nex Commander against /api/v1."
                      actionLabel="Create token"
                      onAction={() => setCreateTokenOpen(true)}
                    />
                  ) : (
                    <Table.ScrollContainer minWidth={560}>
                      <Table className="nex-table" highlightOnHover verticalSpacing="sm">
                        <Table.Thead>
                          <Table.Tr>
                            <Table.Th>Name</Table.Th>
                            <Table.Th>Created</Table.Th>
                            <Table.Th>Expires</Table.Th>
                            <Table.Th>Last used</Table.Th>
                            <Table.Th ta="right">Action</Table.Th>
                          </Table.Tr>
                        </Table.Thead>
                        <Table.Tbody>
                          {tokens.map((tok) => (
                            <Table.Tr key={tok.id}>
                              <Table.Td>
                                <Text size="xs" fw={600} ff="monospace">
                                  {tok.name}
                                </Text>
                              </Table.Td>
                              <Table.Td>
                                <Text size="xs" c="dimmed">
                                  {formatUnixSeconds(tok.created, "-")}
                                </Text>
                              </Table.Td>
                              <Table.Td>
                                <Text size="xs" c="dimmed">
                                  {formatUnixSeconds(tok.expires, "Never")}
                                </Text>
                              </Table.Td>
                              <Table.Td>
                                <Text size="xs" c="dimmed">
                                  {formatUnixSeconds(tok.last_used, "Never used")}
                                </Text>
                              </Table.Td>
                              <Table.Td ta="right">
                                <Button
                                  size="compact-xs"
                                  variant="light"
                                  color="red"
                                  disabled={tokenBusy}
                                  onClick={() => {
                                    setRevokeError("");
                                    setRevokeTarget(tok);
                                  }}
                                >
                                  Revoke…
                                </Button>
                              </Table.Td>
                            </Table.Tr>
                          ))}
                        </Table.Tbody>
                      </Table>
                    </Table.ScrollContainer>
                  )}
                </Stack>
              </Card>
            </Stack>
          )}
        </Tabs.Panel>

        <Tabs.Panel value="updates">
          <UpdatesSection ctx={ctx} onNotify={onNotify} onNavigate={onNavigate} />
        </Tabs.Panel>

        <Tabs.Panel value="diagnostics">
          <DiagnosticsSection ctx={ctx} clusterID={clusterID} onNotify={onNotify} />
        </Tabs.Panel>

        <Tabs.Panel value="about">
          <SimpleGrid cols={{ base: 1, md: 2 }} spacing="md">
            {/* System & Version Card */}
            <Card className="nex-card" radius="md" padding="md">
              <Stack gap="sm">
                <Group gap="sm" wrap="nowrap">
                  <IconInformation size={38} />
                  <Box>
                    <Text size="sm" fw={700}>
                      System &amp; build information
                    </Text>
                    <Text size="xs" c="dimmed">
                      Nex Controller runtime &amp; legal notices
                    </Text>
                  </Box>
                </Group>

                <Table className="nex-table" verticalSpacing="xs">
                  <Table.Tbody>
                    <Table.Tr>
                      <Table.Td fw={600}>Controller version</Table.Td>
                      <Table.Td>
                        <Code fz="xs">
                          {aboutVersion === null ? "Reading…" : aboutVersion || "Unavailable"}
                        </Code>
                      </Table.Td>
                    </Table.Tr>
                    <Table.Tr>
                      <Table.Td fw={600}>Controller address</Table.Td>
                      <Table.Td>
                        <Text size="xs" ff="monospace">
                          {origin}
                        </Text>
                      </Table.Td>
                    </Table.Tr>
                    <Table.Tr>
                      <Table.Td fw={600}>Managed inventory</Table.Td>
                      <Table.Td>
                        <Text size="xs">
                          {data.sites.length} site{data.sites.length === 1 ? "" : "s"} ·{" "}
                          {data.clusters.length} cluster{data.clusters.length === 1 ? "" : "s"} ·{" "}
                          {activeHosts.length} host{activeHosts.length === 1 ? "" : "s"} ·{" "}
                          {data.vms.length} VM{data.vms.length === 1 ? "" : "s"}
                        </Text>
                      </Table.Td>
                    </Table.Tr>
                    <Table.Tr>
                      <Table.Td fw={600}>License</Table.Td>
                      <Table.Td>
                        <Badge size="xs" variant="light" color="nexBlue">
                          AGPL-3.0-only
                        </Badge>
                      </Table.Td>
                    </Table.Tr>
                  </Table.Tbody>
                </Table>

                <Divider color="var(--nex-border-subtle)" />
                <Group gap="md" wrap="wrap">
                  <Anchor href="/api/docs/" target="_blank" rel="noopener noreferrer" size="xs">
                    API documentation (/api/docs/)
                  </Anchor>
                  <Anchor
                    href="https://github.com/nexvirtualization/nex"
                    target="_blank"
                    rel="noopener noreferrer"
                    size="xs"
                  >
                    Source code
                  </Anchor>
                  <Anchor
                    href="/third-party-notices.txt"
                    target="_blank"
                    rel="noopener noreferrer"
                    size="xs"
                  >
                    Third-party notices
                  </Anchor>
                </Group>
              </Stack>
            </Card>

            {/* Replaceability & Desktop/API Card */}
            <Stack gap="md">
              <Card className="nex-card" radius="md" padding="md">
                <Stack gap="sm">
                  <Group gap="sm" wrap="nowrap">
                    <IconController size={38} />
                    <Box>
                      <Text size="sm" fw={700}>
                        Controller replaceability
                      </Text>
                      <Text size="xs" c="dimmed">
                        Nex Core owns all cluster state
                      </Text>
                    </Box>
                  </Group>

                  <Text size="xs" c="dimmed" lh={1.5}>
                    This Controller holds only Controller-scoped data: sites, administrator
                    accounts, permissions, API tokens, enrollment tokens, audit history, and the
                    Controller CA. All cluster settings, VMs, storage registrations, networks, and
                    backup schedules/history stay on Nex Core hosts and re-adopt automatically.
                  </Text>
                </Stack>
              </Card>

              <Card className="nex-card" radius="md" padding="md">
                <Stack gap="sm">
                  <Group justify="space-between" align="flex-start" wrap="nowrap">
                    <Group gap="sm" wrap="nowrap">
                      <IconApiDocs size={38} />
                      <Box>
                        <Text size="sm" fw={700}>
                          Desktop &amp; API
                        </Text>
                        <Text size="xs" c="dimmed">
                          OpenAPI contract &amp; Nex Commander client
                        </Text>
                      </Box>
                    </Group>
                    <Badge size="xs" variant="light" color="nexBlue">
                      /api/v1
                    </Badge>
                  </Group>

                  <Text size="xs" c="dimmed" lh={1.5}>
                    Compatible with <strong>Nex Commander</strong> (Windows &amp; Linux desktop app)
                    using pinned Controller CA certificates and OS keychain API tokens.
                  </Text>

                  <Group gap="xs" wrap="wrap">
                    <CopyButton value={apiBaseUrl} timeout={1800}>
                      {({ copied, copy }) => (
                        <Button
                          size="xs"
                          variant="light"
                          color={copied ? "teal" : "nexBlue"}
                          leftSection={copied ? <IconSuccess size={14} /> : <IconCopy size={14} />}
                          onClick={copy}
                        >
                          {copied ? "Copied /api/v1 URL" : "Copy /api/v1 URL"}
                        </Button>
                      )}
                    </CopyButton>
                    <Button
                      component="a"
                      href="/api/docs/"
                      target="_blank"
                      rel="noopener noreferrer"
                      size="xs"
                      variant="subtle"
                      color="gray"
                      leftSection={<IconApiDocs size={14} />}
                    >
                      Open API docs
                    </Button>
                  </Group>
                </Stack>
              </Card>
            </Stack>
          </SimpleGrid>
        </Tabs.Panel>
      </Tabs>


      <Modal
        opened={createAccountOpen}
        onClose={() => {
          if (!accountActionBusy) setCreateAccountOpen(false);
        }}
        title="Create account"
        size="lg"
        centered
        radius="md"
      >
        <form onSubmit={handleCreateAccount}>
          <Stack gap="md">
            <TextInput
              label="Username"
              description="Letters, digits, dot, dash, and underscore only."
              required
              autoComplete="off"
              maxLength={200}
              value={newUsername}
              onChange={(e) => setNewUsername(e.currentTarget.value)}
            />
            <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
              <PasswordInput
                label="Password"
                description={`At least ${MIN_PASSWORD_LENGTH} characters.`}
                inputWrapperOrder={["label", "input", "description", "error"]}
                required
                autoComplete="new-password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.currentTarget.value)}
              />
              <PasswordInput
                label="Confirm password"
                required
                autoComplete="new-password"
                value={newConfirm}
                onChange={(e) => setNewConfirm(e.currentTarget.value)}
              />
            </SimpleGrid>

            <Divider color="var(--nex-border-subtle)" />

            <AccessGrantsBuilder
              data={data}
              catalogue={catalogue}
              fullAccess={newFullAccess}
              entries={newEntries}
              onFullAccess={setNewFullAccess}
              onEntries={setNewEntries}
            />

            {createAccountError && (
              <InlineAlert tone="error">{createAccountError}</InlineAlert>
            )}

            <Group justify="flex-end" gap="sm">
              <Button
                type="button"
                variant="default"
                disabled={accountActionBusy}
                onClick={() => setCreateAccountOpen(false)}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                color="nexBlue"
                loading={accountActionBusy}
                disabled={Boolean(createValidationIssue)}
              >
                Create account
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      <Modal
        opened={Boolean(editAccountTarget)}
        onClose={() => {
          if (!accountActionBusy) setEditAccountTarget(null);
        }}
        title={editAccountTarget ? `Edit access · ${editAccountTarget.username}` : "Edit access"}
        size="lg"
        centered
        radius="md"
      >
        <form onSubmit={handleSaveGrants}>
          <Stack gap="md">
            <Text size="xs" c="dimmed">
              Saving revokes active browser sessions and consoles for this account. The last enabled
              full-access account cannot lose full access.
            </Text>

            <AccessGrantsBuilder
              data={data}
              catalogue={catalogue}
              fullAccess={editFullAccess}
              entries={editEntries}
              onFullAccess={setEditFullAccess}
              onEntries={setEditEntries}
            />

            {editAccountError && (
              <InlineAlert tone="error">{editAccountError}</InlineAlert>
            )}

            <Group justify="flex-end" gap="sm">
              <Button
                type="button"
                variant="default"
                disabled={accountActionBusy}
                onClick={() => setEditAccountTarget(null)}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                color="nexBlue"
                loading={accountActionBusy}
                disabled={Boolean(editValidationIssue)}
              >
                Save access
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      <Modal
        opened={Boolean(resetPwdTarget)}
        onClose={() => {
          if (!accountActionBusy) setResetPwdTarget(null);
        }}
        title={resetPwdTarget ? `Reset password · ${resetPwdTarget.username}` : "Reset password"}
        centered
        radius="md"
      >
        <form onSubmit={handleResetPassword}>
          <Stack gap="md">
            <Text size="xs" c="dimmed">
              Resetting the password signs {resetPwdTarget?.username} out and closes its active
              consoles immediately.
            </Text>
            <PasswordInput
              label="New password"
              description={`At least ${MIN_PASSWORD_LENGTH} characters.`}
              required
              autoComplete="new-password"
              value={resetPwd}
              onChange={(e) => setResetPwd(e.currentTarget.value)}
            />
            <PasswordInput
              label="Confirm new password"
              required
              autoComplete="new-password"
              value={resetPwdConfirm}
              onChange={(e) => setResetPwdConfirm(e.currentTarget.value)}
            />
            {resetPwdIssue && (resetPwd || resetPwdConfirm) && (
              <Text size="xs" c="orange">
                {resetPwdIssue}
              </Text>
            )}
            {resetPwdError && (
              <InlineAlert tone="error">{resetPwdError}</InlineAlert>
            )}
            <Group justify="flex-end" gap="sm">
              <Button
                type="button"
                variant="default"
                disabled={accountActionBusy}
                onClick={() => setResetPwdTarget(null)}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                color="nexBlue"
                loading={accountActionBusy}
                disabled={Boolean(resetPwdIssue)}
              >
                Update password
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      <ConfirmModal
        opened={Boolean(deleteAccountTarget)}
        onClose={() => setDeleteAccountTarget(null)}
        onConfirm={handleDeleteAccount}
        title={deleteAccountTarget ? `Delete account ${deleteAccountTarget.username}?` : ""}
        description="The account loses access immediately and its sessions and consoles are revoked. Its audit history remains."
        targetName={deleteAccountTarget?.username || ""}
        targetNoun="account"
        confirmLabel="Delete account"
        confirmColor="red"
        busy={accountActionBusy}
        error={deleteAccountError}
      />

      {/* Create API Token Modal (includes one-time secret display, cleared on close) */}
      <Modal
        opened={createTokenOpen}
        onClose={() => {
          if (!tokenBusy) handleCloseCreateTokenModal();
        }}
        title={revealedTokenSecret ? "Your new API token" : `Create API token · ${tokenOwner}`}
        centered
        radius="md"
        closeOnClickOutside={!revealedTokenSecret && !tokenBusy}
        closeOnEscape={!revealedTokenSecret && !tokenBusy}
      >
        {revealedTokenSecret ? (
          <Stack gap="md">
            <InlineAlert tone="warn" title="Shown only once">
              Copy this token now and store it safely. You will not be able to view it again after
              closing this dialog.
            </InlineAlert>

            <Textarea
              label="Bearer token secret"
              readOnly
              autosize
              minRows={2}
              value={revealedTokenSecret}
              onFocus={(e) => e.currentTarget.select()}
              styles={{ input: { fontFamily: "var(--mantine-font-family-monospace)", wordBreak: "break-all" } }}
            />

            <Group justify="space-between" align="center">
              <CopyButton value={revealedTokenSecret} timeout={2000}>
                {({ copied, copy }) => (
                  <Button
                    color={copied ? "teal" : "nexBlue"}
                    leftSection={copied ? <IconSuccess size={14} /> : <IconCopy size={14} />}
                    onClick={copy}
                  >
                    {copied ? "Copied" : "Copy token"}
                  </Button>
                )}
              </CopyButton>
              <Button variant="default" onClick={handleCloseCreateTokenModal}>
                Done
              </Button>
            </Group>
          </Stack>
        ) : (
          <form onSubmit={handleCreateToken}>
            <Stack gap="md">
              <Text size="xs" c="dimmed">
                This token authenticates API calls as <Code fz="xs">{tokenOwner}</Code> with all
                permissions held by that account.
              </Text>
              <TextInput
                label="Token name"
                placeholder="e.g. backup-script"
                required
                autoComplete="off"
                maxLength={64}
                value={tokenName}
                onChange={(e) => setTokenName(e.currentTarget.value)}
              />
              <Select
                label="Expiration"
                data={TOKEN_EXPIRIES}
                value={tokenDays}
                onChange={(val) => setTokenDays(val ?? "")}
              />
              {tokenName && createTokenValidation && (
                <Text size="xs" c="orange">
                  {createTokenValidation}
                </Text>
              )}
              {createTokenError && (
                <InlineAlert tone="error">{createTokenError}</InlineAlert>
              )}
              <Group justify="flex-end" gap="sm">
                <Button
                  type="button"
                  variant="default"
                  disabled={tokenBusy}
                  onClick={handleCloseCreateTokenModal}
                >
                  Cancel
                </Button>
                <Button
                  type="submit"
                  color="nexBlue"
                  loading={tokenBusy}
                  disabled={Boolean(createTokenValidation)}
                >
                  Generate token
                </Button>
              </Group>
            </Stack>
          </form>
        )}
      </Modal>

      <ConfirmModal
        opened={Boolean(revokeTarget)}
        onClose={() => setRevokeTarget(null)}
        onConfirm={handleRevokeToken}
        title={
          revokeTarget === "all"
            ? `Revoke all API tokens for ${tokenOwner}?`
            : revokeTarget
              ? `Revoke token ${revokeTarget.name}?`
              : ""
        }
        description={
          revokeTarget === "all"
            ? "Every client or script using any token of this account will stop working immediately."
            : "Anything using this bearer token will stop working immediately."
        }
        targetName={
          revokeTarget === "all" ? tokenOwner : revokeTarget ? revokeTarget.name : ""
        }
        targetNoun={revokeTarget === "all" ? "account" : "token"}
        confirmLabel={revokeTarget === "all" ? "Revoke all tokens" : "Revoke token"}
        confirmColor="red"
        busy={tokenBusy}
        error={revokeError}
      />
    </Stack>
  );
}
