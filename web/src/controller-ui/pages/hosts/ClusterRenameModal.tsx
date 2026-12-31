// SPDX-License-Identifier: AGPL-3.0-only
// Cluster Rename modal (PUT clusters/:id/name).
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Button, Group, Modal, Stack, Text, TextInput } from "@mantine/core";
import { IconEdit } from "../../../icons";
import { allows, clusterPlace, refusal, type Access } from "../../../access";
import type { API, Cluster, Data, Host, Operation } from "../../../types";
import { hostDownReason } from "../../../vm-state";
import { InlineAlert, type ToastMessage } from "../..";

export function clusterRenameBlocker(
  cluster: Cluster,
  master: Host | undefined,
  access: Access,
  data: Pick<Data, "clusters">,
): string {
  if (!allows(access, "cluster.configure", clusterPlace(data, cluster.id))) {
    return refusal("rename this cluster");
  }
  if (!master) {
    return "The cluster master is not known to Nex Controller.";
  }
  const masterDown = hostDownReason(master);
  return masterDown ? `${masterDown} Renaming needs the cluster master.` : "";
}

export function clusterNameInvalid(raw: string): boolean {
  const candidate = raw.trim();
  return (
    !candidate ||
    new TextEncoder().encode(candidate).length > 200 ||
    /[/\p{Cc}\uFFFE\uFFFF]/u.test(candidate)
  );
}

export type ClusterRenameModalProps = {
  opened: boolean;
  cluster: Cluster;
  master?: Host;
  api: API;
  access: Access;
  data: Pick<Data, "clusters">;
  unavailable: boolean;
  onReload: () => Promise<void>;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
  onClose: () => void;
};

export function ClusterRenameModal({
  opened,
  cluster,
  master,
  api,
  access,
  data,
  unavailable,
  onReload,
  onNotify,
  onClose,
}: ClusterRenameModalProps) {
  const apiRef = useRef(api);
  apiRef.current = api;
  const reloadRef = useRef(onReload);
  reloadRef.current = onReload;
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  const [name, setName] = useState(cluster.name);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const pending = useRef<{ requestID: string; name: string; expectedName: string } | null>(null);
  const wasOpenedRef = useRef(false);

  // Reset on open so SSE refreshes preserve edits and the pending request_id.
  useEffect(() => {
    const justOpened = opened && !wasOpenedRef.current;
    wasOpenedRef.current = opened;
    if (!justOpened) return;
    setName(cluster.name);
    setError("");
    setSaving(false);
    pending.current = null;
  }, [opened, cluster.id, cluster.name]);

  // An SSE update can confirm a pending rename.
  useEffect(() => {
    if (opened && pending.current?.name === cluster.name) {
      pending.current = null;
      setError("");
      onCloseRef.current();
    }
  }, [opened, cluster.name]);

  const blocker = clusterRenameBlocker(cluster, master, access, data);
  const candidate = name.trim();
  const invalid = clusterNameInvalid(name);
  const unchanged = candidate === cluster.name;
  const disabled = saving || unavailable || Boolean(blocker) || invalid || unchanged;

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (disabled) return;
    setSaving(true);
    setError("");
    try {
      pending.current ??= {
        requestID: crypto.randomUUID(),
        name: candidate,
        expectedName: cluster.name,
      };
      const operation = await apiRef.current<Operation>(
        `clusters/${encodeURIComponent(cluster.id)}/name`,
        "PUT",
        {
          request_id: pending.current.requestID,
          name: pending.current.name,
          expected_name: pending.current.expectedName,
        },
      );
      pending.current = null;
      onClose();
      onNotify("Cluster rename requested.", {
        tone: "info",
        operationID: operation.id,
      });
      await reloadRef.current();
    } catch (cause) {
      const status = (cause as Error & { status?: number })?.status;
      if (status && status < 500 && status !== 408) {
        pending.current = null;
      }
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      opened={opened}
      onClose={saving ? () => {} : onClose}
      title={
        <Group gap="xs" wrap="nowrap">
          <IconEdit size={28} />
          <div>
            <Text fw={700} size="sm">
              Rename cluster
            </Text>
            <Text size="xs" c="dimmed">
              Stored on the cluster master · {cluster.name}
            </Text>
          </div>
        </Group>
      }
      centered
      radius="md"
      closeOnClickOutside={!saving}
      closeOnEscape={!saving}
      withCloseButton={!saving}
    >
      <form onSubmit={handleSubmit}>
        <Stack gap="md">
          <Text size="xs" c="dimmed">
            The cluster name is stored on the cluster master and comes back automatically if a fresh
            Nex Controller adopts this cluster.
          </Text>

          {(blocker || unavailable) && (
            <InlineAlert tone="warn" role="status">
              <Text size="xs">
                {unavailable ? "Controller inventory could not be loaded." : blocker}
              </Text>
            </InlineAlert>
          )}

          <TextInput
            label="Cluster name"
            description="Up to 200 bytes; slashes and control characters are not allowed."
            required
            maxLength={200}
            value={name}
            disabled={saving || unavailable || Boolean(blocker)}
            error={
              name.length > 0 && invalid
                ? "Enter a valid cluster name (1–200 bytes, no slashes or control characters)."
                : undefined
            }
            onChange={(event) => {
              setName(event.currentTarget.value);
              pending.current = null;
              setError("");
            }}
            data-autofocus
          />

          {error && (
            <InlineAlert tone="error">
              <Text size="xs">{error}</Text>
            </InlineAlert>
          )}

          <Group justify="flex-end" gap="sm" mt={4}>
            <Button type="button" variant="default" disabled={saving} onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" color="nexBlue" loading={saving} disabled={disabled}>
              Save name
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}
