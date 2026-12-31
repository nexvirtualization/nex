// SPDX-License-Identifier: AGPL-3.0-only
// Host Evacuation Preview & Return VMs modal.
import { useCallback, useEffect, useRef, useState } from "react";
import {
  Badge,
  Button,
  Group,
  Loader,
  Modal,
  Stack,
  Table,
  Text,
} from "@mantine/core";
import { IconHosts, IconMigrate, IconRefresh, IconReturn } from "../../../icons";
import { InlineAlert, StatusBadge } from "../..";
import { allows, refusal, type Access } from "../../../access";
import {
  evacuationVMText,
  type EvacuationPreview,
  type EvacuationVM,
  type Member,
  type MembersReport,
} from "../../../cluster-types";
import type { API, Place } from "../../../types";

export type EvacuationModalMode = "evacuate" | "return";

export type EvacuationModalProps = {
  opened: boolean;
  mode: EvacuationModalMode;
  clusterID: string;
  clusterName: string;
  member: Member;
  report: MembersReport;
  api: API;
  access: Access;
  place: Place;
  submitReady: boolean;
  onDone: (message: string) => void;
  onClose: () => void;
};

function hostNameFromReport(report: MembersReport, hostID?: string): string {
  if (!hostID) return "-";
  return (report.members || []).find((m) => m.host_id === hostID)?.name || hostID;
}

function vmStateLabel(state: EvacuationVM["state"]): string {
  switch (state) {
    case "pending":
      return "Planned";
    case "moving":
      return "Moving";
    case "moved":
      return "Moved";
    case "blocked":
      return "Blocked";
    case "stays":
      return "Stays";
    default:
      return state;
  }
}

function vmStateStatus(state: EvacuationVM["state"]): string {
  switch (state) {
    case "moved":
      return "succeeded";
    case "moving":
      return "migrating";
    case "pending":
      return "ready";
    case "blocked":
      return "blocked";
    case "stays":
      return "paused";
    default:
      return "unknown";
  }
}

export function EvacuationModal({
  opened,
  mode,
  clusterID,
  clusterName,
  member,
  report,
  api,
  access,
  place,
  submitReady,
  onDone,
  onClose,
}: EvacuationModalProps) {
  const [preview, setPreview] = useState<EvacuationPreview | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState("");
  const [requestID, setRequestID] = useState("");

  const apiRef = useRef(api);
  apiRef.current = api;

  const hostName = member.name || member.host_id;
  const hostLabel = useCallback(
    (hostID?: string) => (hostID ? hostNameFromReport(report, hostID) : "another host"),
    [report],
  );
  const permissionRefusal = allows(access, "host.maintenance", place)
    ? ""
    : refusal("evacuate hosts or return VMs");

  const basePath = `clusters/${encodeURIComponent(clusterID)}/members/${encodeURIComponent(member.host_id)}/evacuation`;

  const fetchPreview = useCallback(async () => {
    setLoading(true);
    setLoadError("");
    try {
      const answer = await apiRef.current<EvacuationPreview>(`${basePath}/preview`, "POST");
      if (answer.host_id !== member.host_id) {
        throw new Error("The plan refers to a different host. Refresh the preview.");
      }
      setPreview(answer);
    } catch (err) {
      setPreview(null);
      setLoadError(
        `The cluster master could not plan this evacuation: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      setLoading(false);
    }
  }, [basePath, member.host_id]);

  // Mint one request ID per modal open so retries inside the dialog replay the same request.
  useEffect(() => {
    if (!opened) return;
    setRequestID(crypto.randomUUID());
    setSubmitError("");
    setLoadError("");
    setPreview(null);
    if (mode === "evacuate") {
      void fetchPreview();
    }
  }, [opened, mode, member.host_id, clusterID, fetchPreview]);

  const handleConfirm = async () => {
    if (submitting || permissionRefusal || !submitReady) return;
    if (mode === "evacuate" && !preview) return;
    setSubmitting(true);
    setSubmitError("");
    const id = requestID || crypto.randomUUID();
    if (!requestID) setRequestID(id);
    try {
      if (mode === "evacuate") {
        await apiRef.current(basePath, "POST", { request_id: id, action: "evacuate" });
        onDone(
          "Evacuation started.",
        );
      } else {
        await apiRef.current(basePath, "POST", {
          request_id: id,
          action: "return",
          ...(member.maintenance ? { exit_maintenance: true } : {}),
        });
        onDone(
          "Moving the VMs back.",
        );
      }
    } catch (err) {
      const verb = mode === "evacuate" ? "evacuation" : "return";
      setSubmitError(
        `${err instanceof Error ? err.message : String(err)} Submitting again is safe; it never starts a second ${verb}.`,
      );
    } finally {
      setSubmitting(false);
    }
  };

  const blockedVMs = (preview?.vms || []).filter((vm) => vm.state === "blocked");
  const unmanagedGuests = preview?.guests || [];
  const evacuation = member.evacuation;
  const awayVMs = evacuation
    ? evacuation.vms.filter(
        (vm) =>
          vm.state === "moved" ||
          vm.state === "moving" ||
          (evacuation.returning && vm.state === "blocked"),
      )
    : [];

  const title =
    mode === "evacuate" ? `Evacuate ${hostName}` : `Return virtual machines to ${hostName}`;

  const canSubmit =
    !submitting &&
    !permissionRefusal &&
    submitReady &&
    (mode === "evacuate" ? Boolean(preview) && !loading : Boolean(evacuation));

  return (
    <Modal
      opened={opened}
      onClose={submitting ? () => {} : onClose}
      title={
        <Group gap="xs" wrap="nowrap">
          {mode === "evacuate" ? (
            <IconMigrate size={28} />
          ) : (
            <IconReturn size={28} />
          )}
          <div>
            <Text fw={700} size="sm">
              {title}
            </Text>
            <Text size="xs" c="dimmed">
              Cluster {clusterName} · Core-planned placement
            </Text>
          </div>
        </Group>
      }
      size="lg"
      centered
      radius="md"
      closeOnClickOutside={!submitting}
      closeOnEscape={!submitting}
      withCloseButton={!submitting}
    >
      <Stack gap="md">
        {permissionRefusal && (
          <InlineAlert tone="warn" role="status">
            <Text size="xs">{permissionRefusal}</Text>
          </InlineAlert>
        )}

        {mode === "evacuate" ? (
          <>
            <Text size="sm" c="dimmed">
              Nex Core puts <strong style={{ color: "var(--nex-text)" }}>{hostName}</strong> into
              maintenance mode and moves its virtual machines to other hosts. Each target host
              decides admission and never shuts a virtual machine down.
            </Text>

            {loading && (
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
                  Asking the cluster master where each virtual machine can go…
                </Text>
              </Group>
            )}

            {loadError && (
              <InlineAlert tone="error" title="Could not load evacuation plan">
                <Stack gap="xs">
                  <Text size="xs">{loadError}</Text>
                  <Group>
                    <Button
                      size="xs"
                      variant="light"
                      color="red"
                      leftSection={<IconRefresh size={14} />}
                      loading={loading}
                      onClick={() => void fetchPreview()}
                    >
                      Try again
                    </Button>
                  </Group>
                </Stack>
              </InlineAlert>
            )}

            {preview && (
              <Stack gap="sm">
                <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                  <Group gap="xs">
                    <Text size="xs" fw={600}>
                      Planned VM moves ({preview.vms.length})
                    </Text>
                    {blockedVMs.length > 0 && (
                      <Badge size="xs" variant="light" color="red" radius="sm">
                        {blockedVMs.length} blocked
                      </Badge>
                    )}
                  </Group>
                  <Button
                    size="compact-xs"
                    variant="subtle"
                    color="nexBlue"
                    leftSection={<IconRefresh size={14} />}
                    loading={loading}
                    disabled={submitting}
                    onClick={() => void fetchPreview()}
                  >
                    Refresh plan
                  </Button>
                </Group>

                {preview.vms.length === 0 && unmanagedGuests.length === 0 ? (
                  <InlineAlert tone="ok" icon={<IconHosts size={16} />}>
                    <Text size="xs">
                      This host has no virtual machines to move. Confirming places {hostName} into
                      maintenance mode.
                    </Text>
                  </InlineAlert>
                ) : (
                  preview.vms.length > 0 && (
                    <Table.ScrollContainer minWidth={480}>
                      <Table className="nex-table" verticalSpacing="xs" horizontalSpacing="sm">
                        <Table.Thead>
                          <Table.Tr>
                            <Table.Th>Virtual machine</Table.Th>
                            <Table.Th>Plan</Table.Th>
                            <Table.Th>Destination</Table.Th>
                            <Table.Th>Checks &amp; detail</Table.Th>
                          </Table.Tr>
                        </Table.Thead>
                        <Table.Tbody>
                          {preview.vms.map((vm) => (
                            <Table.Tr key={vm.vm_id}>
                              <Table.Td>
                                <Text size="xs" fw={600}>
                                  {vm.name || vm.vm_id}
                                </Text>
                              </Table.Td>
                              <Table.Td>
                                <StatusBadge
                                  size="xs"
                                  status={vmStateStatus(vm.state)}
                                  label={vmStateLabel(vm.state)}
                                />
                              </Table.Td>
                              <Table.Td>
                                <Text size="xs">
                                  {vm.target_host_id
                                    ? hostNameFromReport(report, vm.target_host_id)
                                    : "-"}
                                </Text>
                              </Table.Td>
                              <Table.Td>
                                <Text
                                  size="xs"
                                  style={{
                                    color:
                                      vm.state === "blocked"
                                        ? "var(--nex-delta-negative)"
                                        : "var(--nex-text-muted)",
                                  }}
                                >
                                  {vm.reason || evacuationVMText(vm, hostLabel)}
                                </Text>
                              </Table.Td>
                            </Table.Tr>
                          ))}
                        </Table.Tbody>
                      </Table>
                    </Table.ScrollContainer>
                  )
                )}

                {blockedVMs.length > 0 && (
                  <InlineAlert
                    tone="warn"
                    role="status"
                    title="Some virtual machines cannot move automatically"
                  >
                    <Text size="xs">
                      Core cannot move{" "}
                      {blockedVMs.length === 1 ? "this VM" : `these ${blockedVMs.length} VMs`} now.
                      It moves the others, then waits for you. Nothing is shut down.
                    </Text>
                  </InlineAlert>
                )}

                {unmanagedGuests.length > 0 && (
                  <InlineAlert
                    tone="warn"
                    role="status"
                    title="Unmanaged guests on this host"
                  >
                    <Stack gap={4}>
                      <Text size="xs">
                        {unmanagedGuests.length === 1
                          ? "A guest that is not a cluster VM keeps"
                          : `${unmanagedGuests.length} guests that are not cluster VMs keep`}{" "}
                        running on this host. Shut {unmanagedGuests.length === 1 ? "it" : "them"}{" "}
                        down yourself before the host restarts.
                      </Text>
                      <Group gap={6} wrap="wrap">
                        {unmanagedGuests.map((guest) => (
                          <Badge key={guest.vm_id} size="xs" variant="light" color="orange">
                            {guest.name || guest.vm_id}
                          </Badge>
                        ))}
                      </Group>
                    </Stack>
                  </InlineAlert>
                )}
              </Stack>
            )}
          </>
        ) : (
          <>
            <Text size="sm" c="dimmed">
              {member.maintenance ? "Maintenance mode on this host ends first. " : ""}
              Nex Core then requests the return of{" "}
              {awayVMs.length === 1 ? "this virtual machine" : "these virtual machines"} and stops
              moving any others.
            </Text>

            {awayVMs.length > 0 ? (
              <Table.ScrollContainer minWidth={420}>
                <Table className="nex-table" verticalSpacing="xs" horizontalSpacing="sm">
                  <Table.Thead>
                    <Table.Tr>
                      <Table.Th>Virtual machine</Table.Th>
                      <Table.Th>Status</Table.Th>
                      <Table.Th>Current host</Table.Th>
                      <Table.Th>Detail</Table.Th>
                    </Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {awayVMs.map((vm) => (
                      <Table.Tr key={vm.vm_id}>
                        <Table.Td>
                          <Text size="xs" fw={600}>
                            {vm.name || vm.vm_id}
                          </Text>
                        </Table.Td>
                        <Table.Td>
                          <StatusBadge
                            size="xs"
                            status={vmStateStatus(vm.state)}
                            label={vmStateLabel(vm.state)}
                          />
                        </Table.Td>
                        <Table.Td>
                          <Text size="xs">
                            {vm.target_host_id ? hostNameFromReport(report, vm.target_host_id) : "-"}
                          </Text>
                        </Table.Td>
                        <Table.Td>
                          <Text size="xs" c="dimmed">
                            {vm.reason || "Queued to return"}
                          </Text>
                        </Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              </Table.ScrollContainer>
            ) : (
              <Text size="xs" c="dimmed">
                No virtual machine has moved yet.
              </Text>
            )}
          </>
        )}

        {submitError && (
          <InlineAlert tone="error">
            <Text size="xs">{submitError}</Text>
          </InlineAlert>
        )}

        <Group justify="flex-end" gap="sm" mt={4}>
          <Button type="button" variant="default" onClick={onClose} disabled={submitting}>
            Cancel
          </Button>
          <Button
            type="button"
            color="nexBlue"
            loading={submitting}
            disabled={!canSubmit}
            leftSection={
              mode === "evacuate" ? (
                <IconMigrate size={14} />
              ) : (
                <IconReturn size={14} />
              )
            }
            onClick={() => void handleConfirm()}
          >
            {mode === "evacuate" ? "Evacuate host" : "Return VMs"}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}
