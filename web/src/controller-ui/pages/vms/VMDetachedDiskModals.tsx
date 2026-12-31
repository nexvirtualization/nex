// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  ActionIcon,
  Box,
  Button,
  Group,
  Loader,
  Modal,
  NumberInput,
  Radio,
  Select,
  SimpleGrid,
  Stack,
  Text,
  TextInput,
  Tooltip,
} from "@mantine/core";
import { IconRefresh } from "../../../icons";
import { ConfirmModal, InlineAlert, type ToastMessage } from "../..";
import { heldRequestID } from "../../../labels";
import { diskProvisioningSupported, storageSharedLVM, storageUsable } from "../../../storage-model";
import { formatBytes } from "../../format";
import type { Host as ManagedHost, Storage, VM } from "../../../managed";
import type { ShellContext } from "../../../shell-types";
import { busNames, type DiskRow } from "../../../vm-create-model";
import {
  detachedDisksHostID,
  isOnlyBootDevice,
  nextAutoDiskName,
  validateAttachDiskInput,
  type DetachedDisk,
} from "../../../vm-edit-model";

type DetachedDisksReply = {
  detached_disks?: DetachedDisk[] | null;
};

type DetachDiskReply = {
  vm_id: string;
  detached_id: string;
  operation?: { id?: string };
};

type AttachDiskReply = {
  vm_id: string;
  operation?: { id?: string };
};

// The VM's snapshot count: null while it is read, "unknown" when it cannot be.
function useSnapshotCount(api: ShellContext["api"], vmID: string, opened: boolean) {
  const [count, setCount] = useState<number | "unknown" | null>(null);
  useEffect(() => {
    if (!opened) return;
    let active = true;
    setCount(null);
    api<unknown[] | null>(`vms/${encodeURIComponent(vmID)}/snapshots`).then(
      (rows) => active && setCount(rows?.length ?? 0),
      () => active && setCount("unknown"),
    );
    return () => {
      active = false;
    };
  }, [vmID, opened]);
  return count;
}

// Core refuses to detach or migrate a disk of a VM with snapshots.
function snapshotReason(vm: VM, count: number | "unknown" | null, action: string): string {
  if (!count || count === "unknown") return "";
  return `${vm.name} has ${count === 1 ? "a snapshot" : `${count} snapshots`}. Delete ${count === 1 ? "it" : "them"} before ${action} this disk.`;
}

function SnapshotCheckNote({ vm, count }: { vm: VM; count: number | "unknown" | null }) {
  if (count === null) return <Text size="xs" c="dimmed">Checking for snapshots…</Text>;
  if (count !== "unknown") return null;
  return (
    <InlineAlert tone="warn">
      Nex could not check {vm.name} for snapshots. If it has any, this task fails and the disk stays as it is.
    </InlineAlert>
  );
}

function detachedDiskReference(id: string) {
  return `…${id.slice(-6)}`;
}

export function AttachDetachedDiskModal({
  opened,
  onClose,
  vm,
  master,
  clusterName,
  hostStorage,
  existingDisks,
  mediaBootOrder,
  apiRef,
  reload,
  onNotify,
}: {
  opened: boolean;
  onClose: () => void;
  vm: VM;
  master?: ManagedHost;
  clusterName: string;
  hostStorage: Storage[];
  existingDisks: DiskRow[];
  mediaBootOrder: number;
  apiRef: React.MutableRefObject<ShellContext["api"]>;
  reload: () => Promise<void>;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
}) {
  const [storageID, setStorageID] = useState("");
  const [result, setResult] = useState<{ key: string; disks: DetachedDisk[] } | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [refreshTick, setRefreshTick] = useState(0);
  const [selectedID, setSelectedID] = useState("");
  const [diskName, setDiskName] = useState("");
  const [bus, setBus] = useState("virtio");
  const [bootOrder, setBootOrder] = useState(0);
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState("");
  const reqRef = useRef({ id: "", signature: "" });

  useEffect(() => {
    if (!opened) return;
    setStorageID(hostStorage[0]?.id ?? "");
    setResult(null);
    setLoadError("");
    setSelectedID("");
    setDiskName(nextAutoDiskName(clusterName, vm.name, existingDisks));
    setBus("virtio");
    setBootOrder(0);
    setSubmitError("");
    reqRef.current = { id: "", signature: "" };
  }, [opened, vm.id]);

  const repository = hostStorage.find((s) => s.id === storageID);
  const targetHostID = repository && detachedDisksHostID(repository, vm.host_id, master?.id);
  const queryKey = JSON.stringify([storageID, targetHostID, refreshTick]);
  const disks = result?.key === queryKey ? result.disks : null;

  useEffect(() => {
    if (!opened || !targetHostID) {
      setResult(null);
      setLoadError("");
      setLoading(false);
      return;
    }
    const controller = new AbortController();
    setLoading(true);
    setLoadError("");
    setSelectedID("");
    apiRef
      .current<DetachedDisksReply>(
        `storage/${encodeURIComponent(storageID)}/files`,
        "POST",
        { host_id: targetHostID, action: "detached-disks", path: "" },
        undefined,
        undefined,
        controller.signal,
      )
      .then((reply) => {
        if (!controller.signal.aborted) {
          setResult({ key: queryKey, disks: reply.detached_disks ?? [] });
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          setResult(null);
          setLoadError(err instanceof Error ? err.message : String(err));
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [opened, storageID, targetHostID, queryKey]);

  const selectedDisk = disks?.find((d) => d.id === selectedID && d.attachable);
  const inputError = validateAttachDiskInput(diskName, bus, bootOrder, existingDisks, mediaBootOrder);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (loading || submitting || !selectedDisk || !storageID || inputError) return;
    setSubmitting(true);
    setSubmitError("");
    const trimmedName = diskName.trim();
    const expectedRevision = vm.spec?.revision ?? 0;
    const sig = JSON.stringify({
      vm: vm.id,
      rev: expectedRevision,
      storageID,
      detachedID: selectedDisk.id,
      identity: selectedDisk.identity,
      name: trimmedName,
      bus,
      bootOrder,
    });
    const request_id = heldRequestID(reqRef.current, sig);
    try {
      const reply = await apiRef.current<AttachDiskReply>(
        `vms/${encodeURIComponent(vm.id)}/disks/attach`,
        "POST",
        {
          request_id,
          storage_id: storageID,
          detached_id: selectedDisk.id,
          source_identity: selectedDisk.identity,
          name: trimmedName,
          bus,
          boot_order: bootOrder,
          expected_revision: expectedRevision,
        },
      );
      reqRef.current = { id: "", signature: "" };
      onNotify(`Attaching disk ${trimmedName} to ${vm.name}.`, {
        tone: "info",
        operationID: reply?.operation?.id,
      });
      onClose();
      await reload().catch(() => {});
    } catch (err) {
      setSubmitError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      opened={opened}
      onClose={submitting ? () => {} : onClose}
      title="Attach disk"
      centered
      radius="md"
      size="lg"
      withCloseButton={!submitting}
      closeOnClickOutside={!submitting}
      closeOnEscape={!submitting}
    >
      {hostStorage.length === 0 ? (
        <Stack gap="md">
          <InlineAlert tone="warn">
            No VM-ready storage repositories are usable on this VM&apos;s host.
          </InlineAlert>
          <Group justify="flex-end">
            <Button variant="default" size="xs" onClick={onClose}>
              Close
            </Button>
          </Group>
        </Stack>
      ) : (
        <form onSubmit={handleSubmit}>
          <Stack gap="sm">
            <Group align="flex-end" gap="xs" wrap="nowrap">
              <Select
                size="xs"
                label="Storage repository"
                style={{ flex: 1 }}
                disabled={submitting}
                value={storageID || null}
                onChange={(val) => {
                  setStorageID(val || "");
                  setSelectedID("");
                  setLoadError("");
                  setSubmitError("");
                }}
                data={hostStorage.map((s) => ({
                  value: s.id,
                  label: `${s.name} · ${s.kind || "local"}`,
                }))}
                allowDeselect={false}
              />
              <Tooltip label="Refresh detached disks" withArrow>
                <ActionIcon
                  type="button"
                  size="input-xs"
                  variant="subtle"
                  aria-label="Refresh detached disks"
                  loading={loading}
                  disabled={submitting || !storageID}
                  onClick={() => setRefreshTick((t) => t + 1)}
                >
                  <IconRefresh size={20} aria-hidden="true" />
                </ActionIcon>
              </Tooltip>
            </Group>

            <Box>
              <Text size="xs" fw={600} mb={6}>
                Detached disks
              </Text>

              {loading && !disks && (
                <Group gap="xs" py="sm">
                  <Loader size="xs" color="nexBlue" />
                  <Text size="xs" c="dimmed">
                    Scanning repository for detached disks…
                  </Text>
                </Group>
              )}

              {loadError && <InlineAlert tone="error">{loadError}</InlineAlert>}
              {disks?.length === 0 && (
                <Text size="xs" c="dimmed">No detached disks found on this repository.</Text>
              )}
              {disks && disks.length > 0 && (
                <Radio.Group
                  aria-label="Detached disk"
                  value={selectedID}
                  onChange={(id) => {
                    setSelectedID(id);
                    setSubmitError("");
                  }}
                >
                  <Stack gap="xs" mah={220} style={{ overflowY: "auto" }}>
                    {disks.map((disk) => {
                      const size = disk.size_gib > 0 ? `${disk.size_gib} GiB disk` : "Disk of unknown size";
                      const sameSize = disks.some((other) => other.id !== disk.id && other.size_gib === disk.size_gib);
                      const reference = detachedDiskReference(disk.id);
                      const collision = sameSize && disks.some((other) => other.id !== disk.id && other.size_gib === disk.size_gib && detachedDiskReference(other.id) === reference);
                      const label = sameSize ? `${size} · ${collision ? disk.id : reference}` : size;
                      return (
                        <Radio
                          key={disk.id}
                          size="xs"
                          value={disk.id}
                          label={<span title={`Disk ID ${disk.id}`}>{label}</span>}
                          description={disk.attachable ? undefined : disk.reason || "Unavailable"}
                          disabled={!disk.attachable || loading || submitting}
                        />
                      );
                    })}
                  </Stack>
                </Radio.Group>
              )}
              {selectedDisk && (
                <Text component="details" size="xs" c="dimmed" mt="xs">
                  <summary>Disk ID</summary>
                  <code>{selectedDisk.id}</code>
                </Text>
              )}
              {selectedDisk && repository && !storageSharedLVM(repository) && (
                <Text size="xs" c="dimmed" mt="xs">
                  The UEFI settings and TPM state kept with this disk stay in nex/detached.
                </Text>
              )}
            </Box>

            <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="xs">
              <TextInput
                size="xs"
                label="Disk name"
                required
                disabled={submitting}
                value={diskName}
                onChange={(e) => {
                  setDiskName(e.currentTarget.value);
                  setSubmitError("");
                }}
              />
              <Select
                size="xs"
                label="Bus"
                disabled={submitting}
                value={bus}
                onChange={(val) => {
                  setBus(val || "virtio");
                  setSubmitError("");
                }}
                data={Object.entries(busNames).map(([value, label]) => ({ value, label }))}
                allowDeselect={false}
              />
              <NumberInput
                size="xs"
                label="Boot order"
                description="0 for none, or unique positive"
                inputWrapperOrder={["label", "input", "description"]}
                min={0}
                max={99}
                allowDecimal={false}
                disabled={submitting}
                value={bootOrder}
                onChange={(val) => {
                  setBootOrder(typeof val === "number" ? val : 0);
                  setSubmitError("");
                }}
              />
            </SimpleGrid>

            {(submitError || (selectedDisk && inputError)) && (
              <InlineAlert tone={submitError ? "error" : "warn"} py="xs">
                <Text size="xs">{submitError || inputError}</Text>
              </InlineAlert>
            )}

            <Group justify="flex-end" gap="xs" mt={4}>
              <Button
                type="button"
                size="xs"
                variant="default"
                disabled={submitting}
                onClick={onClose}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                size="xs"
                color="nexBlue"
                loading={submitting}
                disabled={loading || submitting || !selectedDisk || Boolean(inputError)}
              >
                Attach disk
              </Button>
            </Group>
          </Stack>
        </form>
      )}
    </Modal>
  );
}

export function DetachDiskModal({
  disk,
  onClose,
  vm,
  repoName,
  savedDisks,
  mediaBootOrder,
  apiRef,
  reload,
  onNotify,
}: {
  disk: DiskRow | null;
  onClose: () => void;
  vm: VM;
  repoName: string;
  savedDisks: DiskRow[];
  mediaBootOrder: number;
  apiRef: React.MutableRefObject<ShellContext["api"]>;
  reload: () => Promise<void>;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
}) {
  const [error, setError] = useState("");
  const reqRef = useRef({ id: "", signature: "" });

  useEffect(() => {
    setError("");
    reqRef.current = { id: "", signature: "" };
  }, [disk?.name, vm.id]);

  const snapshots = useSnapshotCount(apiRef.current, vm.id, Boolean(disk));
  const onlyBoot =
    disk && savedDisks.length > 1 ? isOnlyBootDevice(savedDisks, disk.name, mediaBootOrder) : false;
  const reason = snapshotReason(vm, snapshots, "detaching") || (onlyBoot
    ? "Assign a boot order to another disk or the install media before detaching this disk."
    : "");

  const handleConfirm = async () => {
    if (!disk || reason) return;
    setError("");
    const expectedRevision = vm.spec?.revision ?? 0;
    const request_id = heldRequestID(reqRef.current, `${vm.id}:${expectedRevision}:${disk.name}`);
    try {
      const reply = await apiRef.current<DetachDiskReply>(
        `vms/${encodeURIComponent(vm.id)}/disks/detach`,
        "POST",
        {
          request_id,
          disk_name: disk.name,
          expected_revision: expectedRevision,
        },
      );
      reqRef.current = { id: "", signature: "" };
      onNotify(`Detaching disk ${disk.name} from ${vm.name}.`, {
        tone: "info", operationID: reply.operation?.id,
        done: `${disk.name} detached from ${vm.name}. It is kept as detached disk ${reply.detached_id}.`,
      });
      onClose();
      await reload().catch(() => {});
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <ConfirmModal
      opened={Boolean(disk)}
      onClose={onClose}
      onConfirm={handleConfirm}
      targetName={disk?.name ?? ""}
      targetNoun="disk"
      title={`Detach disk ${disk?.name ?? ""}?`}
      description={`Move the disk into detached storage on ${repoName || disk?.storage_id} so it can be attached to another VM.`}
      confirmLabel="Detach disk"
      confirmColor="orange"
      disabled={Boolean(reason) || snapshots === null}
      error={error}
    >
      {reason ? <InlineAlert tone="warn">{reason}</InlineAlert> : <SnapshotCheckNote vm={vm} count={snapshots} />}
    </ConfirmModal>
  );
}

export function MigrateDiskModal({
  disk,
  vm,
  ctx,
  blocker,
  onNotify,
  onClose,
}: {
  disk: DiskRow;
  vm: VM;
  ctx: ShellContext;
  blocker: string;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
  onClose: () => void;
}) {
  const [storageID, setStorageID] = useState("");
  const [error, setError] = useState("");
  const reqRef = useRef({ id: "", signature: "" });
  const source = ctx.data.storage.find(s => s.id === disk.storage_id);
  const destinations = ctx.data.storage.filter(s =>
    s.cluster_id === vm.cluster_id && s.id !== disk.storage_id && !s.tombstone &&
    !storageSharedLVM(s) && storageUsable(s, vm.host_id) && diskProvisioningSupported(s, disk.thin),
  );
  const destination = destinations.find(s => s.id === storageID);
  const snapshots = useSnapshotCount(ctx.api, vm.id, true);
  const reason = blocker || snapshotReason(vm, snapshots, "migrating") || (!source || !storageUsable(source, vm.host_id)
    ? "The source repository is unavailable on this host."
    : !destinations.length
      ? "No other compatible file repository is available on this host."
      : "");

  async function migrate() {
    if (reason || !destination) return;
    setError("");
    const expected_revision = vm.spec?.revision ?? 0;
    const request_id = heldRequestID(reqRef.current, JSON.stringify([vm.id, expected_revision, disk.name, storageID]));
    try {
      const reply = await ctx.api<DetachDiskReply>(`vms/${encodeURIComponent(vm.id)}/disks/migrate`, "POST", {
        request_id, expected_revision, disk_name: disk.name, storage_id: storageID,
      });
      onNotify(`Migrating ${disk.name} of ${vm.name} to ${destination.name}.`, {
        tone: "info", operationID: reply.operation?.id,
        done: `${disk.name} of ${vm.name} is now on ${destination.name}. The original is kept on ${source?.name || "its old storage"} as detached disk ${reply.detached_id}.`,
      });
      onClose();
      await ctx.reload().catch(() => {});
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <ConfirmModal
      opened
      onClose={onClose}
      onConfirm={migrate}
      title={`Migrate disk ${disk.name}?`}
      targetName={disk.name}
      targetNoun="disk"
      confirmLabel="Migrate disk"
      confirmColor="nexBlue"
      disabled={Boolean(reason) || snapshots === null || !destination}
      error={error}
      description={`Nex copies this ${disk.size_gib} GiB disk from ${source?.name || disk.storage_id}. Once Nex verifies the copy, ${vm.name} will use it and stay shut off.`}
    >
      {reason ? (
        <InlineAlert tone="warn">{reason}</InlineAlert>
      ) : (
        <Select
          label="Destination repository"
          placeholder="Choose a repository"
          value={destination?.id || null}
          onChange={(id) => {
            setStorageID(id || "");
            setError("");
          }}
          data={destinations.map(s => {
            const access = s.zfs_provisioned ? s.zfs_host_access?.find(a => a.host_id === vm.host_id) : s.access;
            const free = access?.available_bytes;
            return {
              value: s.id,
              label: [s.name, (s.kind || "local").toUpperCase(), free != null && `${formatBytes(free)} free`]
                .filter(Boolean).join(" · "),
            };
          })}
          allowDeselect={false}
          required
        />
      )}
      {!reason && <SnapshotCheckNote vm={vm} count={snapshots} />}
      <Text size="sm">
        Nex keeps the original as a detached disk. Start the VM and check your data before deleting the original.
      </Text>
    </ConfirmModal>
  );
}
