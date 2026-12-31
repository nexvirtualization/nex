// SPDX-License-Identifier: AGPL-3.0-only
// Host System-Disk Mirror status & failed-disk replacement workflow (POST hosts/:id/system-disk).
import { useCallback, useEffect, useRef, useState } from "react";
import {
  ActionIcon,
  Alert,
  Badge,
  Box,
  Button,
  Code,
  Collapse,
  CopyButton,
  Divider,
  Group,
  Loader,
  Modal,
  Progress,
  Radio,
  Stack,
  Table,
  Text,
  TextInput,
  Tooltip,
} from "@mantine/core";
import {
  IconChevronDown,
  IconChevronRight,
  IconCopy,
  IconDisk,
  IconRefresh,
  IconSuccess,
} from "../../../icons";
import { InlineAlert, StatusBadge, type ToastMessage } from "../..";
import { allows, refusal, type Access } from "../../../access";
import type {
  MDArray,
  MDMember,
  SystemDiskReplacement,
  SystemDiskReport,
} from "../../../cluster-types";
import type { API, Place } from "../../../types";
import { formatBytes as formatBytesBase } from "../../format";

export type ReplacementCandidateDevice = {
  by_id: string;
  model?: string;
  serial: string;
  size_bytes: number;
  rotational?: boolean;
  eligibility?: string;
  fingerprint: string;
};

type DiscoveryResponse = {
  status: string;
  error?: string;
  candidates?: { device?: ReplacementCandidateDevice }[];
};

type DiskFact = {
  name: string;
  size_bytes: number;
  rotational: boolean;
  model?: string;
  transport?: string;
};

type ReplaceTask = { id: string; status: string; error?: string };

export type MDArraysSection = {
  unavailable?: boolean;
  available?: boolean;
  reason?: string;
  arrays?: MDArray[] | null;
};

export type MDArraysView = "unavailable" | "empty" | "arrays";

export function mdArraysView(section?: MDArraysSection | null): MDArraysView {
  if (section?.unavailable) return "unavailable";
  return section?.arrays?.length ? "arrays" : "empty";
}

export const mdMemberFailed = (member: MDMember): boolean =>
  /faulty|write_error|want_replacement/.test(member.state);

// recover / resync / reshape copy or rearrange data; a second replacement must wait for them.
// check and repair are reported for the panel but do not block Replace disk….
export const mdArrayRebuilding = (array: MDArray): boolean =>
  /^(recover|resync|reshape)$/.test(array.sync_action || "");

export const mdDeviceDirty = (device: ReplacementCandidateDevice): boolean =>
  device.eligibility === "erase_required";

export const mdDeviceUsable = (device: ReplacementCandidateDevice): boolean =>
  device.eligibility === "blank" || device.eligibility === "erase_required";

export const mdDiskOrder = (
  a: ReplacementCandidateDevice,
  b: ReplacementCandidateDevice,
): number => a.size_bytes - b.size_bytes || a.by_id.localeCompare(b.by_id);

export const mdShortName = (device: ReplacementCandidateDevice): string =>
  device.by_id.replace("/dev/disk/by-id/", "");

export const mdDiskTooSmall = (device: ReplacementCandidateDevice, required: number): boolean =>
  required > 0 && device.size_bytes < required;

export const mdReplaceReady = (
  device: ReplacementCandidateDevice | undefined,
  required: number,
  confirmation: string,
): boolean =>
  Boolean(device) &&
  !mdDiskTooSmall(device!, required) &&
  (!mdDeviceDirty(device!) || confirmation === device!.by_id);

export const mdDeviceBody = (device: ReplacementCandidateDevice, confirmation: string) => ({
  by_id: device.by_id,
  serial: device.serial,
  size_bytes: device.size_bytes,
  fingerprint: device.fingerprint,
  ...(mdDeviceDirty(device) ? { erase_confirmation: confirmation } : {}),
});

const MD_PHASES: Record<string, string> = {
  accepted: "Accepted by the host",
  laying: "Writing the partition table",
  slots: "Copying the system image",
  boot: "Making the disk bootable",
  data: "Adding the disk to the data mirror",
  complete: "Complete",
};

export const mdPhase = (phase: string): string => MD_PHASES[phase] || phase;

const MD_ACTIONS: Record<string, string> = {
  recover: "Rebuilding",
  resync: "Resyncing",
  check: "Checking",
  repair: "Repairing",
  reshape: "Reshaping",
};

export function mdArrayState(array: MDArray): string {
  const action = MD_ACTIONS[array.sync_action || ""];
  if (action) {
    return array.sync_percent == null ? action : `${action} · ${array.sync_percent.toFixed(1)}%`;
  }
  return array.degraded ? "Degraded" : "Healthy";
}

export function mdArraySummary(array: MDArray): string {
  const known = array.raid_disks > 0;
  const disks = `${array.raid_disks} disks`;
  if (mdArrayRebuilding(array)) {
    const speed = array.sync_speed_kbs ? ` at ${(array.sync_speed_kbs / 1024).toFixed(0)} MB/s` : "";
    return `${mdArrayState(array)}${speed}. The array is rebuilding and is not yet fully redundant.`;
  }
  if (MD_ACTIONS[array.sync_action || ""]) {
    const speed = array.sync_speed_kbs ? ` at ${(array.sync_speed_kbs / 1024).toFixed(0)} MB/s` : "";
    return `${mdArrayState(array)}${speed}. The host keeps running while the kernel copies the data.`;
  }
  if (array.degraded) {
    const missing = array.degraded === 1 ? "One disk" : `${array.degraded} disks`;
    return `${missing}${known ? ` of ${disks}` : ""} is missing or failed. The host keeps running without redundancy.`;
  }
  const what =
    array.level && known
      ? `${array.level} of ${disks}`
      : array.level || (known ? disks : "Array");
  return `${what}${known ? `, ${array.raid_disks === 2 ? "both" : "all"}` : ""} in sync.`;
}

// "/dev/sda2" belongs to "/dev/sda", "/dev/nvme0n1p2" to "/dev/nvme0n1".
export function mdMemberDisk(member: MDMember, disks: DiskFact[]): DiskFact | undefined {
  return disks
    .filter((disk) => member.device.startsWith(disk.name) || member.device.startsWith(`/dev/${disk.name}`))
    .sort((a, b) => b.name.length - a.name.length)[0];
}

export function mdRequiredBytes(array: MDArray, disks: DiskFact[]): number {
  for (const member of array.members) {
    if (mdMemberFailed(member)) continue;
    const disk = mdMemberDisk(member, disks);
    if (disk) return disk.size_bytes;
  }
  return 0;
}

const formatBytes = (bytes: number) => formatBytesBase(bytes, "0 B");

function ReplacementRecordBox({ replacement }: { replacement: SystemDiskReplacement }) {
  const resync = replacement.resync;
  const disk = replacement.by_id.replace("/dev/disk/by-id/", "") || replacement.serial;

  return (
    <Box p="xs" className="nex-subtle-box" bdrs="sm">
      <Stack gap={6}>
        <Group justify="space-between" align="center" wrap="wrap" gap="xs">
          <Group gap={6} wrap="wrap">
            <Text size="xs" fw={700}>
              Disk replacement
            </Text>
            <Text size="xs" ff="monospace" c="dimmed">
              {disk}
            </Text>
          </Group>
          <StatusBadge
            size="xs"
            status={
              replacement.status === "running"
                ? "in_progress"
                : replacement.status === "failed"
                  ? "failed"
                  : "healthy"
            }
            label={
              replacement.status === "running"
                ? `${mdPhase(replacement.phase)}…`
                : replacement.status === "failed"
                  ? "Failed"
                  : "Done"
            }
          />
        </Group>

        {replacement.status === "running" && (
          <Text size="xs" c="dimmed">
            Nex Core is still working on this. The host keeps running.
          </Text>
        )}

        {replacement.status === "failed" && (
          <InlineAlert tone="error" radius="sm" p="xs">
            <Text size="xs">
              The host could not replace the disk: {replacement.error || "no reason reported"} It
              stopped at: {mdPhase(replacement.phase).toLowerCase()}.
            </Text>
          </InlineAlert>
        )}

        {resync?.percent != null && resync.action && (
          <Stack gap={4}>
            <Text size="xs" c="dimmed">
              Rebuilding the data mirror · {resync.percent.toFixed(1)}%
              {resync.speed_kbs ? ` at ${(resync.speed_kbs / 1024).toFixed(0)} MB/s` : ""}
            </Text>
            <Progress
              value={resync.percent}
              size="sm"
              color="nexBlue"
              aria-label={`Rebuilding ${resync.array}`}
            />
          </Stack>
        )}
      </Stack>
    </Box>
  );
}

type ReplaceSystemDiskModalProps = {
  opened: boolean;
  array: MDArray;
  requiredBytes: number;
  hostID: string;
  clusterID: string;
  api: API;
  onClose: () => void;
  onSubmitted: (task: ReplaceTask) => void;
};

function ReplaceSystemDiskModal({
  opened,
  array,
  requiredBytes,
  hostID,
  clusterID,
  api,
  onClose,
  onSubmitted,
}: ReplaceSystemDiskModalProps) {
  const apiRef = useRef(api);
  apiRef.current = api;

  const requestIDRef = useRef("");
  const wasOpenedRef = useRef(false);

  const [devices, setDevices] = useState<ReplacementCandidateDevice[] | null>(null);
  const [selected, setSelected] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [blockedOpen, setBlockedOpen] = useState(false);

  const loadCandidates = useCallback(async () => {
    setLoading(true);
    setError("");
    setDevices(null);
    setSelected("");
    setConfirmation("");
    try {
      const result = await apiRef.current<DiscoveryResponse>("storage/discover", "POST", {
        request_id: crypto.randomUUID(),
        cluster_id: clusterID,
        host_id: hostID,
        kind: "zfs-device",
      });
      if (result.status !== "succeeded") {
        throw new Error(result.error || "Nex Core could not list this host's disks.");
      }
      setDevices((result.candidates || []).flatMap((c) => (c.device ? [c.device] : [])));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [clusterID, hostID]);

  // Reset on open so SSE refreshes preserve the form and request_id.
  useEffect(() => {
    const justOpened = opened && !wasOpenedRef.current;
    wasOpenedRef.current = opened;
    if (!justOpened) return;
    requestIDRef.current = crypto.randomUUID();
    setBlockedOpen(false);
    void loadCandidates();
  }, [opened, loadCandidates]);

  // One held request_id per (selected, confirmation) selection so retries after a lost reply replay safely.
  useEffect(() => {
    if (!opened) return;
    requestIDRef.current = crypto.randomUUID();
  }, [opened, selected, confirmation]);

  const busy = loading || submitting;
  const device = devices?.find((d) => d.by_id === selected);
  const usable = (devices || []).filter(mdDeviceUsable).sort(mdDiskOrder);
  const blocked = (devices || []).filter((d) => !mdDeviceUsable(d)).sort(mdDiskOrder);
  const ready = mdReplaceReady(device, requiredBytes, confirmation);

  const emptyMessage =
    usable.length === 0
      ? "This host reports no disk that can be used. Every disk is in use by the system, a cluster or another array. Fit a spare disk, then refresh."
      : usable.every((d) => mdDiskTooSmall(d, requiredBytes))
        ? `Every spare disk on this host is smaller than the remaining system disk (${formatBytes(requiredBytes)}). Fit a larger disk, then refresh.`
        : "";

  const handleSubmit = async () => {
    if (!device || !ready || busy) return;
    setSubmitting(true);
    setError("");
    try {
      const id = requestIDRef.current || crypto.randomUUID();
      requestIDRef.current = id;
      const accepted = await apiRef.current<{ operation: ReplaceTask }>(
        `hosts/${encodeURIComponent(hostID)}/system-disk`,
        "POST",
        {
          request_id: id,
          device: mdDeviceBody(device, confirmation),
        },
      );
      onSubmitted(accepted.operation);
      onClose();
    } catch (err) {
      const status = (err as Error & { status?: number })?.status;
      if (status && status < 500 && status !== 408) {
        requestIDRef.current = "";
      }
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      opened={opened}
      onClose={busy ? () => {} : onClose}
      title={
        <Group gap="xs" wrap="nowrap">
          <IconDisk size={28} />
          <div>
            <Text fw={700} size="sm">
              Replace a disk of {array.device}
            </Text>
            <Text size="xs" c="dimmed">
              {requiredBytes > 0
                ? `Requires a spare disk of at least ${formatBytes(requiredBytes)}`
                : "Select a replacement spare disk"}
            </Text>
          </div>
        </Group>
      }
      size="xl"
      centered
      radius="md"
      closeOnClickOutside={!busy}
      closeOnEscape={!busy}
      withCloseButton={!busy}
    >
      <Stack gap="md">
        <InlineAlert tone="warn">
          <Text size="xs">
            Everything on the disk you pick is erased. Nex Core lays the same partition table on it,
            copies the verified system image from the disk that is still working, makes it bootable
            and adds it to the data mirror. The host keeps running and its VMs are not interrupted;
            the data mirror then rebuilds in the background.
          </Text>
        </InlineAlert>

        {error && (
          <InlineAlert tone="error">
            <Text size="xs">{error}</Text>
          </InlineAlert>
        )}

        {!devices && !error && (
          <Group
            gap="sm"
            p="md"
            justify="center"
            role="status"
            className="nex-subtle-box"
            bdrs="md"
          >
            <Loader size="sm" color="nexBlue" />
            <Text size="xs" c="dimmed">
              Asking this host for its disks…
            </Text>
          </Group>
        )}

        {devices && emptyMessage && (
          <Alert color="gray" variant="light" radius="md" role="status">
            <Text size="xs">{emptyMessage}</Text>
          </Alert>
        )}

        {usable.length > 0 && (
          <Stack gap="xs">
            <Text size="xs" fw={700} c="dimmed">
              Replacement disk{requiredBytes > 0 ? ` · at least ${formatBytes(requiredBytes)}` : ""}
            </Text>
            <Table.ScrollContainer minWidth={560}>
              <Table className="nex-table" verticalSpacing="xs">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Use</Table.Th>
                    <Table.Th>Size</Table.Th>
                    <Table.Th>Type</Table.Th>
                    <Table.Th>Model</Table.Th>
                    <Table.Th>Serial</Table.Th>
                    <Table.Th>State</Table.Th>
                    <Table.Th>Fit</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {usable.map((d) => {
                    const small = mdDiskTooSmall(d, requiredBytes);
                    const isDirty = mdDeviceDirty(d);
                    return (
                      <Table.Tr
                        key={d.by_id}
                        style={{ cursor: small ? "not-allowed" : "pointer" }}
                        onClick={() => {
                          if (!small && !busy) {
                            setSelected(d.by_id);
                            setConfirmation("");
                          }
                        }}
                      >
                        <Table.Td>
                          <Radio
                            size="xs"
                            name="md-replacement"
                            value={d.by_id}
                            disabled={small || busy}
                            checked={selected === d.by_id}
                            onChange={() => {
                              setSelected(d.by_id);
                              setConfirmation("");
                            }}
                            aria-label={`Use ${d.by_id}`}
                          />
                        </Table.Td>
                        <Table.Td>
                          <Text size="xs" fw={600}>
                            {formatBytes(d.size_bytes)}
                          </Text>
                        </Table.Td>
                        <Table.Td>
                          <Badge size="xs" variant="light" color="gray" radius="sm">
                            {d.rotational ? "HDD" : "SSD"}
                          </Badge>
                        </Table.Td>
                        <Table.Td>
                          <Text size="xs">
                            {d.model || "-"}
                          </Text>
                        </Table.Td>
                        <Table.Td>
                          <Tooltip label={d.by_id}>
                            <Text size="xs" ff="monospace">
                              {d.serial || mdShortName(d)}
                            </Text>
                          </Tooltip>
                        </Table.Td>
                        <Table.Td>
                          <Text
                            size="xs"
                            fw={isDirty ? 600 : 400}
                            style={{
                              color: isDirty
                                ? "var(--nex-delta-negative)"
                                : "var(--nex-text-muted)",
                            }}
                          >
                            {isDirty ? "Has old data: will be erased" : "Blank"}
                          </Text>
                        </Table.Td>
                        <Table.Td>
                          <Text
                            size="xs"
                            style={{
                              color: small ? "var(--nex-delta-negative)" : "var(--nex-text-muted)",
                            }}
                          >
                            {small ? `Too small: needs ${formatBytes(requiredBytes)}` : "Fits"}
                          </Text>
                        </Table.Td>
                      </Table.Tr>
                    );
                  })}
                </Table.Tbody>
              </Table>
            </Table.ScrollContainer>
          </Stack>
        )}

        {blocked.length > 0 && (
          <Box>
            <Button
              type="button"
              size="compact-xs"
              variant="subtle"
              color="gray"
              leftSection={
                blockedOpen ? <IconChevronDown size={13} /> : <IconChevronRight size={13} />
              }
              onClick={() => setBlockedOpen((v) => !v)}
            >
              {blocked.length} unavailable {blocked.length === 1 ? "disk" : "disks"}
            </Button>
            <Collapse in={blockedOpen}>
              <Stack
                gap={4}
                mt="xs"
                p="xs"
                className="nex-subtle-box"
                bdrs="sm"
              >
                {blocked.map((d, idx) => (
                  <Text
                    key={d.by_id || idx}
                    size="xs"
                    c="dimmed"
                  >
                    {formatBytes(d.size_bytes)} ·{" "}
                    <Code>{d.serial || mdShortName(d) || "system or unnamed disk"}</Code> ·{" "}
                    {d.eligibility || "not eligible"}
                  </Text>
                ))}
              </Stack>
            </Collapse>
          </Box>
        )}

        {device && mdDeviceDirty(device) && !mdDiskTooSmall(device, requiredBytes) && (
          <Stack
            gap={6}
            p="sm"
            className="nex-subtle-box"
            bdrs="sm"
          >
            <Group gap="xs" align="center" wrap="wrap">
              <Text size="xs" fw={600}>
                Type this by-id device name to erase its old data:
              </Text>
              <Group gap={4} wrap="nowrap">
                <Code>{device.by_id}</Code>
                <CopyButton value={device.by_id} timeout={1800}>
                  {({ copied, copy }) => (
                    <Tooltip label={copied ? "Copied" : "Copy device by-id"} withArrow>
                      <ActionIcon
                        type="button"
                        variant="subtle"
                        color={copied ? "teal" : "gray"}
                        size="sm"
                        aria-label={copied ? "Copied device by-id" : "Copy device by-id"}
                        onClick={copy}
                      >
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
            </Group>
            <TextInput
              required
              autoComplete="off"
              spellCheck={false}
              disabled={busy}
              value={confirmation}
              placeholder={device.by_id}
              aria-label={`Type ${device.by_id} to confirm erasing old data`}
              onChange={(event) => setConfirmation(event.currentTarget.value)}
            />
          </Stack>
        )}

        <Group justify="space-between" align="center" wrap="wrap" gap="sm" mt={4}>
          <Button
            type="button"
            size="xs"
            variant="default"
            leftSection={<IconRefresh size={14} />}
            loading={loading}
            disabled={submitting}
            onClick={() => void loadCandidates()}
          >
            Refresh disks
          </Button>
          <Group gap="sm">
            <Button type="button" variant="default" disabled={busy} onClick={onClose}>
              Cancel
            </Button>
            <Button
              type="button"
              color="red"
              loading={submitting}
              disabled={busy || !ready}
              onClick={() => void handleSubmit()}
            >
              {submitting
                ? "Submitting…"
                : device
                  ? `Erase ${mdShortName(device)} and rebuild the mirror`
                  : "Erase disk and rebuild the mirror"}
            </Button>
          </Group>
        </Group>
      </Stack>
    </Modal>
  );
}

export type SystemDiskMirrorSectionProps = {
  mdSection?: MDArraysSection | null;
  disks: DiskFact[];
  hostID: string;
  clusterID: string;
  systemDisk?: SystemDiskReport;
  hostOnline?: boolean;
  unavailable?: boolean;
  api: API;
  access: Access;
  place: Place;
  onRefresh: () => void;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
};

export function SystemDiskMirrorSection({
  mdSection,
  disks,
  hostID,
  clusterID,
  systemDisk,
  hostOnline = true,
  unavailable = false,
  api,
  access,
  place,
  onRefresh,
  onNotify,
}: SystemDiskMirrorSectionProps) {
  const apiRef = useRef(api);
  apiRef.current = api;
  const onRefreshRef = useRef(onRefresh);
  onRefreshRef.current = onRefresh;

  const [replacing, setReplacing] = useState<MDArray | null>(null);
  const [task, setTask] = useState<ReplaceTask | null>(null);

  const view = mdArraysView(mdSection);
  const arrays = mdSection?.arrays ?? [];
  const replacement = systemDisk?.replacement;
  const rebuilding =
    arrays.some((array) => Boolean(MD_ACTIONS[array.sync_action || ""])) ||
    replacement?.status === "running";

  // Replacing a disk lists candidates (storage.manage) and erases the replacement (storage.erase).
  const replaceWhy = unavailable
    ? "Controller inventory is currently unavailable."
    : !hostOnline
      ? "Host is offline or not reporting."
      : !allows(access, "storage.erase", place)
        ? refusal("replace system disks")
        : !allows(access, "storage.manage", place)
          ? refusal("list replacement disks")
      : "";

  // Follow a running rebuild while the tab is visible.
  useEffect(() => {
    if (!rebuilding) return;
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") onRefreshRef.current();
    }, 10000);
    return () => window.clearInterval(timer);
  }, [rebuilding]);

  // Follow a submitted replace operation until it leaves queued/dispatched.
  useEffect(() => {
    if (!task || (task.status !== "queued" && task.status !== "dispatched")) return;
    const id = task.id;
    const status = task.status;
    const timer = window.setInterval(async () => {
      try {
        const list = await apiRef.current<ReplaceTask[]>("operations");
        const current = list.find((op) => op.id === id);
        if (current && current.status !== status) {
          setTask(current);
          onRefreshRef.current();
        }
      } catch {
        /* next tick retries; Tasks is the durable record */
      }
    }, 5000);
    return () => window.clearInterval(timer);
  }, [task?.id, task?.status]);

  if (view === "unavailable") {
    return (
      <Stack gap="xs" mt="sm">
        <Divider />
        <Group gap={6}>
          <IconDisk size={14} />
          <Text size="xs" fw={600}>
            System disk
          </Text>
        </Group>
        <Text size="xs" c="dimmed">
          {mdSection?.reason || "This section is not available on this host."}
        </Text>
      </Stack>
    );
  }

  if (view === "empty") {
    return (
      <Stack gap="xs" mt="sm">
        <Divider />
        <Text size="xs" fw={600}>
          System disk
        </Text>
        <Text size="xs" c="dimmed">
          Single system disk, no redundancy. A mirrored system disk is chosen when Nex Core is
          installed.
        </Text>
      </Stack>
    );
  }

  return (
    <Stack gap="xs" mt="sm">
      <Divider />
      <Text size="xs" fw={700} c="dimmed">
        System disk mirror
      </Text>

      {task && task.status === "failed" && (
        <InlineAlert tone="error" radius="sm" p="xs">
          <Text size="xs">The host could not replace the disk: {task.error}</Text>
        </InlineAlert>
      )}

      {replacement && <ReplacementRecordBox replacement={replacement} />}

      {arrays.map((array) => {
        const canOfferReplace =
          array.degraded > 0 && array.level === "raid1" && !mdArrayRebuilding(array);
        const missingCount =
          array.raid_disks > array.members.length ? array.raid_disks - array.members.length : 0;
        const syncActive = Boolean(MD_ACTIONS[array.sync_action || ""]);

        return (
          <Box
            key={array.name}
            p="xs"
            className="nex-subtle-box"
            bdrs="sm"
          >
            <Stack gap={6}>
              <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                <Group gap={6} wrap="wrap">
                  <Text size="xs" ff="monospace" fw={700}>
                    {array.device}
                    {array.level ? ` · ${array.level}` : ""}
                  </Text>
                  <StatusBadge
                    size="xs"
                    status={
                      array.degraded
                        ? "degraded"
                        : syncActive
                          ? "in_progress"
                          : "healthy"
                    }
                    label={mdArrayState(array)}
                  />
                </Group>

                {canOfferReplace && (
                  <Tooltip label={replaceWhy || undefined} disabled={!replaceWhy}>
                    <Button
                      size="compact-xs"
                      color="red"
                      variant="light"
                      disabled={Boolean(replaceWhy)}
                      onClick={() => setReplacing(array)}
                    >
                      Replace disk…
                    </Button>
                  </Tooltip>
                )}
              </Group>

              <Text size="xs" c="dimmed">
                {mdArraySummary(array)}
              </Text>

              {array.sync_percent != null && syncActive && (
                <Progress
                  value={array.sync_percent}
                  size="sm"
                  color="nexBlue"
                  aria-label={`${mdArrayState(array)} ${array.device}`}
                />
              )}

              <Stack gap={4} pl={4}>
                {array.members.map((member) => {
                  const disk = mdMemberDisk(member, disks);
                  const failed = mdMemberFailed(member);
                  const isBooted = Boolean(disk && systemDisk?.booted_disk === `/dev/${disk.name}`);
                  return (
                    <Group key={member.name} gap={6} wrap="wrap">
                      <Text size="xs" ff="monospace" fw={600}>
                        {member.device}
                      </Text>
                      {disk && (
                        <Text size="xs" c="dimmed">
                          · {formatBytes(disk.size_bytes)} {disk.rotational ? "HDD" : "SSD"}
                        </Text>
                      )}
                      <Text size="xs" c="dimmed">
                        · {member.state}
                        {member.slot && member.slot !== "none" ? ` · slot ${member.slot}` : ""}
                      </Text>
                      {failed && (
                        <Badge size="xs" variant="light" color="red" radius="sm">
                          Failed
                        </Badge>
                      )}
                      {isBooted && (
                        <Badge size="xs" variant="light" color="teal" radius="sm">
                          Running system
                        </Badge>
                      )}
                    </Group>
                  );
                })}

                {missingCount > 0 && (
                  <Text size="xs" fw={600} style={{ color: "var(--nex-delta-negative)" }}>
                    {missingCount} {missingCount === 1 ? "disk" : "disks"} missing: the mirror has
                    no copy of this data
                  </Text>
                )}
              </Stack>
            </Stack>
          </Box>
        );
      })}

      {replacing && (
        <ReplaceSystemDiskModal
          opened
          array={replacing}
          requiredBytes={mdRequiredBytes(replacing, disks)}
          hostID={hostID}
          clusterID={clusterID}
          api={api}
          onClose={() => setReplacing(null)}
          onSubmitted={(submitted) => {
            setTask(submitted);
            onNotify(`System-disk replacement requested for ${replacing.device}.`, {
              tone: "info",
              operationID: submitted.id,
            });
            onRefresh();
          }}
        />
      )}
    </Stack>
  );
}
