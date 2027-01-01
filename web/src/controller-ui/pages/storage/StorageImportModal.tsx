// SPDX-License-Identifier: AGPL-3.0-only
// Storage -> Import existing VMs modal and manual placement board.
import {
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type DragEvent,
} from "react";
import {
  Anchor,
  Badge,
  Box,
  Button,
  Card,
  Checkbox,
  Code,
  Divider,
  Group,
  Modal,
  NativeSelect,
  Paper,
  Radio,
  SegmentedControl,
  Select,
  Stack,
  Text,
  TextInput,
  Tooltip,
} from "@mantine/core";
import {
  IconDrag,
  IconHosts,
  IconImportVms,
  IconNetworks,
  IconOpenExternal,
} from "../../../icons";
import { EmptyOrStaleState, InlineAlert } from "../..";
import { allows, clusterPlace, refusal, type Access } from "../../../access";
import { heldRequestID } from "../../../labels";
import type {
  Network,
  Storage,
  StorageImportNetwork,
  StorageImportPendingVM,
} from "../../../managed";
import type { API, Cluster, Host } from "../../../types";
import { networkUsable } from "../../../vm-create-model";
import {
  storageBlockedReason,
  storageKindMeta,
  storageOwnerFresh,
  storageSourceLabel,
} from "./StorageModals";

// Import planning and network mapping

export type ImportMode = "spread" | "same-hostname" | "manual";
export type SnapshotSettlement = "pivoted" | "not_pivoted";

/** Operator placement and repair choices for one repository's awaiting VMs. */
export type ImportPlan = {
  mode: ImportMode;
  hosts: Record<string, string>;
  allow: string[];
  settle: Record<string, SnapshotSettlement>;
  confirm: Record<string, string>;
};

/** Placement and repair fields sent to POST storage/{id}/import-vms. */
export type ImportPlacement = {
  placement?: ImportMode;
  host_map?: Record<string, string>;
  allow_unrecorded_volumes?: string[];
  snapshot_settlements?: Record<string, SnapshotSettlement>;
};

export const BLANK_IMPORT_PLAN: ImportPlan = {
  mode: "spread",
  hosts: {},
  allow: [],
  settle: {},
  confirm: {},
};

const IMPORT_MODE_OPTIONS: { value: ImportMode; label: string }[] = [
  { value: "spread", label: "Spread automatically" },
  { value: "same-hostname", label: "Same host name" },
  { value: "manual", label: "Arrange manually" },
];

const IMPORT_MODE_HELP: Record<ImportMode, string> = {
  spread:
    "Core spreads the VMs over this cluster's hosts, starting with the host that has the fewest VMs.",
  "same-hostname":
    "Core tries the host whose host name matches each VM's last host first, then falls back to spreading it over the other hosts.",
  manual:
    "Drag each VM onto a host, or choose its host on the card. VMs under Not imported now keep waiting, and a host that refuses a VM leaves it waiting with the reason.",
};

const SETTLEMENT_CHOICES: [SnapshotSettlement, string, string][] = [
  [
    "pivoted",
    "The VM had already switched to the parent layer",
    "The parent layer already holds the merged data and the guest's later writes. Core does not merge the old top layer and keeps it on storage, so nothing is discarded. If you are not sure, choose this one.",
  ],
  [
    "not_pivoted",
    "The VM never ran on the parent layer",
    "The top layer still holds the newest data. Core merges it into the parent layer, then finishes the delete. If the guest actually ran on the parent layer, this loses the guest's writes after the switch.",
  ],
];

/** Distinct networks of the original cluster referenced by the awaiting VMs. */
export function pendingImportNetworks(
  pending: StorageImportPendingVM[],
): StorageImportNetwork[] {
  return Array.from(
    new Map(
      pending
        .flatMap((vm) => vm.networks || [])
        .map((network) => [network.id, network]),
    ).values(),
  );
}

/**
 * Each old network maps to the operator's choice, else to Core's same-name match,
 * and only to a network of this cluster. Returns null until every listed network is mapped.
 */
export function importNetworkMap(
  networks: StorageImportNetwork[],
  chosen: Record<string, string>,
  clusterNetworkIDs: string[],
): Record<string, string> | null {
  const map: Record<string, string> = {};
  for (const network of networks) {
    const target = chosen[network.id] ?? network.mapped_to ?? "";
    if (!clusterNetworkIDs.includes(target)) return null;
    map[network.id] = target;
  }
  return map;
}

/**
 * Build the placement/repair fields for POST storage/{id}/import-vms.
 * Spread is omitted (the default). Manual names only awaiting VMs placed
 * on a current cluster host. Snapshot settlements are sent only for VMs that still
 * need one, once their exact VM name is typed.
 */
export function importPlacement(
  plan: ImportPlan | undefined,
  pending: StorageImportPendingVM[],
  hostIDs: string[],
): ImportPlacement | null {
  const body: ImportPlacement = {};
  if (plan && plan.mode !== "spread") body.placement = plan.mode;
  if (plan?.mode === "manual") {
    const placed = pending.filter((vm) => hostIDs.includes(plan.hosts[vm.vm_id]));
    if (!placed.length) return null;
    body.host_map = Object.fromEntries(
      placed.map((vm) => [vm.vm_id, plan.hosts[vm.vm_id]]),
    );
  }
  const selected = body.host_map
    ? pending.filter((vm) => Boolean(body.host_map![vm.vm_id]))
    : pending;
  const allow = selected
    .filter(
      (vm) => vm.unrecorded_volumes?.length && plan?.allow.includes(vm.vm_id),
    )
    .map((vm) => vm.vm_id);
  if (allow.length) body.allow_unrecorded_volumes = allow;
  const settle = plan?.settle || {};
  const settled = selected.filter(
    (vm) => vm.needs_snapshot_settlement && settle[vm.vm_id],
  );
  if (settled.some((vm) => plan?.confirm[vm.vm_id] !== vm.name)) return null;
  if (settled.length) {
    body.snapshot_settlements = Object.fromEntries(
      settled.map((vm) => [vm.vm_id, settle[vm.vm_id]]),
    );
  }
  return body;
}

/**
 * Plain blocker reason preventing POST storage/{id}/import-vms, or "" when allowed.
 * Matches RBAC permission (storage.manage), master freshness and, for iSCSI, the master's iSCSI tools.
 */
export function storageImportVMsBlocker(
  store: Storage,
  master: Host | undefined,
  manageWhy: string,
): string {
  if (manageWhy) return manageWhy;
  if (!master || master.revoked || master.connection !== "fresh") {
    return "Reconnect the cluster master before importing VMs.";
  }
  if (
    store.kind === "iscsi" &&
    !(
      master.capabilities?.includes("iscsi-shared-lvm") &&
      master.capabilities.includes("storage-iscsi-inspect-v1")
    )
  ) {
    return "The cluster master's iSCSI tools are not ready, so it cannot import VMs from iSCSI storage yet.";
  }
  return "";
}

// Placement supports dragging or keyboard selection.

const WAITING_LABEL = "Not imported now";

export type ImportPlacementBoardProps = {
  vms: StorageImportPendingVM[];
  hosts: Host[];
  assignment: Record<string, string>;
  disabled: boolean;
  label: string;
  onAssign: (vmID: string, hostID: string) => void;
};

/**
 * Arrange-manually board: one column per cluster host plus the VMs this import leaves waiting.
 * Dragging a card onto a column chooses that host; the NativeSelect on each card does the same
 * from the keyboard or a screen reader and restores focus across column moves.
 */
export function ImportPlacementBoard({
  vms,
  hosts,
  assignment,
  disabled,
  label,
  onAssign,
}: ImportPlacementBoardProps) {
  const selectsRef = useRef<Record<string, HTMLSelectElement>>({});
  const restoreFocusRef = useRef<string | null>(null);
  const [dragOverCol, setDragOverCol] = useState<string | null>(null);

  useLayoutEffect(() => {
    const vmID = restoreFocusRef.current;
    restoreFocusRef.current = null;
    if (vmID && !disabled) selectsRef.current[vmID]?.focus();
  });

  const placed: Record<string, string> = Object.fromEntries(
    vms.map((vm) => [
      vm.vm_id,
      hosts.some((h) => h.id === assignment[vm.vm_id]) ? assignment[vm.vm_id] : "",
    ]),
  );

  const columns = [
    { id: "", title: WAITING_LABEL, note: "" },
    ...hosts.map((h) => ({
      id: h.id,
      title: h.hostname,
      note: h.connection === "fresh" ? "" : "Not reporting",
    })),
  ];

  const selectData = [
    { value: "", label: WAITING_LABEL },
    ...hosts.map((h) => ({
      value: h.id,
      label: h.connection === "fresh" ? h.hostname : `${h.hostname} (not reporting)`,
    })),
  ];

  const handleDragOver = (colKey: string) => (event: DragEvent<HTMLElement>) => {
    if (disabled || !event.dataTransfer.types.includes("text/plain")) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = "move";
    if (dragOverCol !== colKey) setDragOverCol(colKey);
  };

  const handleDrop = (hostID: string) => (event: DragEvent<HTMLElement>) => {
    event.preventDefault();
    setDragOverCol(null);
    const vmID = event.dataTransfer.getData("text/plain");
    if (!disabled && vms.some((vm) => vm.vm_id === vmID)) {
      onAssign(vmID, hostID);
    }
  };

  return (
    <Box
      role="group"
      aria-label={label}
      style={{
        display: "grid",
        gridTemplateColumns: "repeat(auto-fit, minmax(210px, 1fr))",
        gap: "var(--mantine-spacing-xs)",
      }}
    >
      {columns.map((column) => {
        const colKey = column.id || "waiting";
        const cards = vms.filter((vm) => placed[vm.vm_id] === column.id);
        const isWaiting = column.id === "";
        const isOver = dragOverCol === colKey;

        return (
          <Box
            component="section"
            key={colKey}
            aria-label={`${column.title}: ${cards.length} VM${cards.length === 1 ? "" : "s"}`}
            onDragOver={handleDragOver(colKey)}
            onDragLeave={() => {
              if (dragOverCol === colKey) setDragOverCol(null);
            }}
            onDrop={handleDrop(column.id)}
            p="xs"
            style={{
              display: "flex",
              flexDirection: "column",
              gap: "var(--mantine-spacing-xs)",
              minWidth: 0,
              borderRadius: "var(--mantine-radius-md)",
              backgroundColor: "var(--nex-surface-subtle)",
              borderWidth: 1,
              borderStyle: isWaiting ? "dashed" : "solid",
              borderColor: isOver
                ? "var(--mantine-color-nexBlue-5)"
                : "var(--nex-border)",
              transition: "border-color 140ms ease",
            }}
          >
            <Group justify="space-between" wrap="nowrap" gap={6}>
              <Group gap={6} wrap="nowrap" style={{ minWidth: 0 }}>
                {!isWaiting && <IconHosts size={14} style={{ flexShrink: 0 }} />}
                <Text size="xs" fw={700} truncate>
                  {column.title}
                </Text>
              </Group>
              <Group gap={4} wrap="nowrap" style={{ flexShrink: 0 }}>
                {column.note && (
                  <Badge size="xs" variant="light" color="orange">
                    {column.note}
                  </Badge>
                )}
                <Badge size="xs" variant="light" color={isWaiting ? "gray" : "nexBlue"}>
                  {cards.length}
                </Badge>
              </Group>
            </Group>

            {cards.length > 0 ? (
              <Stack gap={6}>
                {cards.map((vm) => (
                  <Paper
                    key={vm.vm_id}
                    p="xs"
                    radius="sm"
                    draggable={!disabled}
                    onDragStart={(event) => {
                      event.dataTransfer.setData("text/plain", vm.vm_id);
                      event.dataTransfer.effectAllowed = "move";
                    }}
                    onDragEnd={() => setDragOverCol(null)}
                    style={{
                      backgroundColor: "var(--nex-surface)",
                      border: "1px solid var(--nex-border)",
                      cursor: disabled ? "default" : "grab",
                    }}
                  >
                    <Stack gap={5}>
                      <Group justify="space-between" wrap="nowrap" gap={4}>
                        <Text size="xs" fw={700} truncate>
                          {vm.name}
                        </Text>
                        {!disabled && (
                          <IconDrag
                            size={13}
                            style={{ color: "var(--nex-text-muted)", flexShrink: 0 }}
                          />
                        )}
                      </Group>
                      {vm.last_host_hostname && (
                        <Text size="11px" c="dimmed">
                          Last on {vm.last_host_hostname}
                        </Text>
                      )}
                      <NativeSelect
                        ref={(node) => {
                          if (node) selectsRef.current[vm.vm_id] = node;
                          else delete selectsRef.current[vm.vm_id];
                        }}
                        size="xs"
                        aria-label={`Host for ${vm.name}`}
                        value={placed[vm.vm_id]}
                        disabled={disabled}
                        data={selectData}
                        onChange={(event) => {
                          if (disabled) return;
                          if (
                            event.currentTarget.contains(
                              event.currentTarget.ownerDocument.activeElement,
                            )
                          ) {
                            restoreFocusRef.current = vm.vm_id;
                          }
                          onAssign(vm.vm_id, event.currentTarget.value);
                        }}
                      />
                    </Stack>
                  </Paper>
                ))}
              </Stack>
            ) : (
              <Text size="11px" c="dimmed">
                {column.id ? "Drop VMs here" : "Every VM has a host"}
              </Text>
            )}
          </Box>
        );
      })}
    </Box>
  );
}

// VM import (POST storage/{id}/import-vms)

export type ImportVMsModalProps = {
  opened: boolean;
  store: Storage | null;
  cluster?: Cluster;
  hosts: Host[];
  networks: Network[];
  access: Access;
  api: API;
  reload: () => Promise<void>;
  unavailable: boolean;
  onClose: () => void;
  onNotify: (message: string, tone?: "info" | "success" | "warning" | "error") => void;
  onOpenRecovery?: (clusterID: string) => void;
};

export function ImportVMsModal({
  opened,
  store,
  cluster,
  hosts,
  networks,
  access,
  api,
  reload,
  unavailable,
  onClose,
  onNotify,
  onOpenRecovery,
}: ImportVMsModalProps) {
  const apiRef = useRef(api);
  apiRef.current = api;
  const reloadRef = useRef(reload);
  reloadRef.current = reload;

  const [chosenNetworks, setChosenNetworks] = useState<Record<string, string>>({});
  const [plan, setPlan] = useState<ImportPlan>(BLANK_IMPORT_PLAN);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [uncertainDelivery, setUncertainDelivery] = useState(false);

  // Held request_id for safe retries on lost replies / timeouts / 5xx responses.
  const heldReqRef = useRef<{ id: string; signature: string }>({ id: "", signature: "" });

  // Reset on open or a storage ID change so SSE refreshes preserve choices and request IDs.
  const wasOpenedRef = useRef(false);
  const openedStoreIDRef = useRef<string | null>(null);
  const storeID = store?.id || null;

  useEffect(() => {
    if (!opened) {
      wasOpenedRef.current = false;
      openedStoreIDRef.current = null;
      return;
    }
    if (wasOpenedRef.current && openedStoreIDRef.current === storeID) return;
    wasOpenedRef.current = true;
    openedStoreIDRef.current = storeID;
    setChosenNetworks({});
    setPlan(BLANK_IMPORT_PLAN);
    setBusy(false);
    setError("");
    setUncertainDelivery(false);
    heldReqRef.current = { id: "", signature: "" };
  }, [opened, storeID]);

  const clusterHosts = useMemo(
    () => (store ? hosts.filter((h) => h.cluster_id === store.cluster_id && !h.revoked) : []),
    [hosts, store],
  );
  const clusterNetworks = useMemo(
    () => (store ? networks.filter((n) => n.cluster_id === store.cluster_id) : []),
    [networks, store],
  );

  const masterHostID = cluster?.master_host_id || "";
  const master = clusterHosts.find((h) => h.id === masterHostID);

  const place = store
    ? clusterPlace({ clusters: cluster ? [cluster] : [] }, store.cluster_id)
    : {};
  const manageWhy = allows(access, "storage.manage", place) ? "" : refusal("change storage");
  const revertWhy = allows(access, "snapshot.revert", place)
    ? ""
    : refusal("settle interrupted snapshot deletes");

  const pending = store?.recovery_manifest?.pending || [];
  const manifestError = store?.recovery_manifest?.error || "";
  const ownerFresh = store ? storageOwnerFresh(store, hosts) : false;
  const blocker = store ? storageImportVMsBlocker(store, master, manageWhy) : "";

  const hostIDs = useMemo(() => clusterHosts.map((h) => h.id), [clusterHosts]);
  const placement = useMemo<ImportPlacement | null>(() => {
    if (!store) return null;
    return importPlacement(plan, pending, hostIDs);
  }, [store, plan, pending, hostIDs]);

  const importVMsWhy =
    blocker || (placement?.snapshot_settlements ? revertWhy : "");

  const selectedVMs = useMemo(() => {
    if (plan.mode !== "manual") return pending;
    return pending.filter((vm) => clusterHosts.some((host) => host.id === plan.hosts[vm.vm_id]));
  }, [plan.mode, plan.hosts, pending, clusterHosts]);

  const oldNetworks = useMemo(() => pendingImportNetworks(pending), [pending]);
  const requiredNetworks = useMemo(() => pendingImportNetworks(selectedVMs), [selectedVMs]);

  const destinationsFor = (networkID: string) =>
    clusterNetworks.filter((network) => {
      const targets =
        plan.mode === "manual"
          ? selectedVMs
              .filter((vm) => vm.networks?.some((n) => n.id === networkID))
              .map((vm) => plan.hosts[vm.vm_id])
          : [];
      return targets.length
        ? targets.every((hostID) => networkUsable(network, hostID, clusterHosts))
        : clusterHosts.some((host) => networkUsable(network, host.id, clusterHosts));
    });

  const networkMap: Record<string, string> | null = requiredNetworks.every((network) =>
    importNetworkMap(
      [network],
      chosenNetworks,
      destinationsFor(network.id).map((n) => n.id),
    ),
  )
    ? importNetworkMap(
        requiredNetworks,
        chosenNetworks,
        clusterNetworks.map((n) => n.id),
      )
    : null;

  const missingUsableNetwork =
    requiredNetworks.length > 0 &&
    requiredNetworks.some((network) => destinationsFor(network.id).length === 0);

  const locked = busy || unavailable;
  const staleClusterHosts = clusterHosts.filter((h) => h.connection !== "fresh");

  function updatePlan(change: (current: ImportPlan) => Partial<ImportPlan>) {
    setUncertainDelivery(false);
    setPlan((current) => ({ ...current, ...change(current) }));
  }

  function updateNetworkChoice(oldNetworkID: string, targetNetworkID: string) {
    setUncertainDelivery(false);
    setChosenNetworks((prev) => ({ ...prev, [oldNetworkID]: targetNetworkID }));
  }

  async function handleSubmit() {
    if (!store || !networkMap || !placement || locked || Boolean(importVMsWhy) || pending.length === 0) {
      return;
    }
    setBusy(true);
    setError("");
    const payload = {
      cluster_id: store.cluster_id,
      network_map: networkMap,
      ...placement,
    };
    const signature = JSON.stringify({ storage_id: store.id, ...payload });
    const request_id = heldRequestID(heldReqRef.current, signature);

    try {
      await apiRef.current(`storage/${encodeURIComponent(store.id)}/import-vms`, "POST", {
        request_id,
        ...payload,
      });
      heldReqRef.current = { id: "", signature: "" };
      setUncertainDelivery(false);
      setChosenNetworks({});
      setPlan(BLANK_IMPORT_PLAN);
      await reloadRef.current();
      onNotify(
        `VM import requested from ${store.name}.`,
        "success",
      );
      onClose();
    } catch (e) {
      const err = e as Error & { status?: number };
      const status = err.status;
      if (status && status < 500 && status !== 408) {
        heldReqRef.current = { id: "", signature: "" };
        setUncertainDelivery(false);
        setError(err.message);
      } else {
        setUncertainDelivery(true);
        setError(
          `It is not known whether the VM import started (${err.message}). Retry with the same choices; it runs only once.`,
        );
      }
    } finally {
      setBusy(false);
    }
  }

  const unconfirmedSettlement = selectedVMs.some(
    (vm) =>
      vm.needs_snapshot_settlement &&
      plan.settle[vm.vm_id] &&
      plan.confirm[vm.vm_id] !== vm.name,
  );

  const submitTooltip = !networkMap
    ? "Map every network used by the VMs selected for this import first."
    : !placement
      ? unconfirmedSettlement
        ? "Type the name of each VM whose snapshot delete you settle."
        : "Put at least one VM on a host first."
      : importVMsWhy || "Import selected VMs into this cluster";

  const kindMeta = store ? storageKindMeta(store.kind) : null;

  return (
    <Modal
      opened={opened && Boolean(store)}
      onClose={busy ? () => {} : onClose}
      withCloseButton={!busy}
      closeOnClickOutside={!busy}
      closeOnEscape={!busy}
      size="xl"
      radius="md"
      title={
        store ? (
          <Group gap="xs" wrap="wrap">
            <IconImportVms size={18} />
            <Text fw={700} size="md">
              Import VMs from {store.name}
            </Text>
            {kindMeta && (
              <Badge size="xs" variant="light" color={kindMeta.color}>
                {kindMeta.label}
              </Badge>
            )}
            <Badge size="xs" variant="light" color="nexBlue">
              {pending.length} awaiting
            </Badge>
          </Group>
        ) : (
          "Import VMs"
        )
      }
    >
      {store && (
        <Stack gap="md">
          {/* Context & Guided Recovery handoff */}
          <Stack gap={6}>
            <Text size="xs" c="dimmed">
              Cluster {cluster?.name || store.cluster_id} ·{" "}
              <Code fz="xs">{storageSourceLabel(store)}</Code>
            </Text>
            <Text size="xs" c="dimmed">
              These VMs are recorded on shared storage this cluster imported but are not in this
              cluster yet. Map each network they used to a network of this cluster, choose where
              they go, then import them. Imported VMs stay stopped and keep their autostart
              setting; start them when you are ready.
            </Text>
            <Text size="xs" c="dimmed">
              If the hosts that ran these VMs are gone for good, use{" "}
              {onOpenRecovery ? (
                <Anchor
                  component="button"
                  type="button"
                  size="xs"
                  fw={600}
                  onClick={() => {
                    onClose();
                    onOpenRecovery(store.cluster_id);
                  }}
                >
                  Recover these VMs <IconOpenExternal size={12} style={{ verticalAlign: "middle" }} />
                </Anchor>
              ) : (
                <Anchor href={`#/activity?tab=recovery&cluster=${encodeURIComponent(store.cluster_id)}`} size="xs" fw={600}>
                  Recover these VMs
                </Anchor>
              )}{" "}
              instead.
            </Text>
          </Stack>

          {/* Host availability, capability and manifest errors */}
          {unavailable && (
            <InlineAlert tone="error">
              Controller inventory is unavailable. Wait for inventory to reconnect before
              importing VMs.
            </InlineAlert>
          )}

          {importVMsWhy && (
            <InlineAlert tone="warn" role="alert">
              {importVMsWhy}
            </InlineAlert>
          )}

          {!ownerFresh && !blocker && (
            <InlineAlert tone="warn">
              {storageBlockedReason(store, hosts)} Showing its last reported recovery record.
            </InlineAlert>
          )}

          {staleClusterHosts.length > 0 && (
            <InlineAlert tone="warn">
              {staleClusterHosts.length === 1
                ? `Host ${staleClusterHosts[0].hostname} is not reporting.`
                : `Hosts ${staleClusterHosts.map((h) => h.hostname).join(", ")} are not reporting.`}{" "}
              Core only places imported VMs onto reporting hosts with verified storage and network
              access.
            </InlineAlert>
          )}

          {manifestError && (
            <InlineAlert tone="error">
              Recovery record error: {manifestError}
            </InlineAlert>
          )}

          {error && (
            <InlineAlert tone={uncertainDelivery ? "warn" : "error"} role="alert">
              {error}
            </InlineAlert>
          )}

          {pending.length === 0 ? (
            <EmptyOrStaleState
              variant="empty"
              compact
              title="No VMs awaiting import"
              description={`Nex Core reports no VMs waiting to be imported from ${store.name}.`}
            />
          ) : (
            <>
              {/* VMs awaiting import and unresolved storage issues */}
              <Stack gap="xs">
                <Group justify="space-between">
                  <Text size="sm" fw={700}>
                    VMs awaiting import
                  </Text>
                  <Badge size="xs" variant="light" color="nexBlue">
                    {selectedVMs.length} of {pending.length} selected
                  </Badge>
                </Group>

                <Stack gap="xs">
                  {pending.map((vm) => {
                    const sameHost = clusterHosts.find(
                      (h) => h.id === vm.same_hostname_host_id,
                    );
                    const isSelected = selectedVMs.some((s) => s.vm_id === vm.vm_id);
                    const settleChoice = plan.settle[vm.vm_id];
                    const settleConfirm = plan.confirm[vm.vm_id] || "";
                    const settleMatched = Boolean(
                      settleChoice && settleConfirm === vm.name,
                    );

                    return (
                      <Card
                        key={vm.vm_id}
                        className={isSelected ? "nex-card" : "nex-card nex-subtle-box"}
                        radius="md"
                        padding="sm"
                        style={isSelected ? undefined : { borderStyle: "dashed" }}
                      >
                        <Stack gap={6}>
                          <Group justify="space-between" wrap="wrap" gap="xs">
                            <Group gap="xs" wrap="wrap">
                              <Text size="sm" fw={700}>
                                {vm.name}
                              </Text>
                              <Code fz="xs">{vm.vm_id}</Code>
                              {!isSelected && (
                                <Badge size="xs" variant="light" color="gray">
                                  Not imported now
                                </Badge>
                              )}
                            </Group>
                            {vm.last_host_hostname && (
                              <Badge size="xs" variant="light" color="gray">
                                Last host: {vm.last_host_hostname}
                              </Badge>
                            )}
                          </Group>

                          {plan.mode === "same-hostname" && (
                            <Text size="xs" c="dimmed">
                              {sameHost
                                ? `Tries ${sameHost.hostname} first, then spreads automatically`
                                : "No matching host; spreads automatically"}
                            </Text>
                          )}

                          {vm.networks && vm.networks.length > 0 && (
                            <Group gap={6} wrap="wrap">
                              <Text size="xs" c="dimmed">
                                Networks:
                              </Text>
                              {vm.networks.map((n) => (
                                <Badge key={n.id} size="xs" variant="light" color="cyan">
                                  {n.name}
                                  {n.vlan ? ` · VLAN ${n.vlan}` : ""}
                                </Badge>
                              ))}
                            </Group>
                          )}

                          {vm.missing_repositories && vm.missing_repositories.length > 0 && (
                            <Group gap={6} wrap="wrap">
                              {vm.missing_repositories.map((repo) => (
                                <Badge
                                  key={repo.id}
                                  size="xs"
                                  variant="light"
                                  color="orange"
                                >
                                  Waiting for {repo.kind ? "storage" : "LUN"} {repo.name}
                                </Badge>
                              ))}
                            </Group>
                          )}

                          {vm.unrecorded_volumes && vm.unrecorded_volumes.length > 0 && (
                            <Paper
                              p="xs"
                              radius="sm"
                              className="nex-subtle-box"
                            >
                              <Stack gap={6}>
                                <Text size="xs">
                                  Volumes its record does not name:{" "}
                                  <Code fz="xs">{vm.unrecorded_volumes.join(", ")}</Code>
                                </Text>
                                <Checkbox
                                  size="xs"
                                  aria-label={`Import anyway, leave these volumes untouched: ${vm.name}`}
                                  label="Import anyway, leave these volumes untouched"
                                  checked={plan.allow.includes(vm.vm_id)}
                                  disabled={locked}
                                  onChange={(e) => {
                                    const checked = e.currentTarget.checked;
                                    updatePlan((current) => ({
                                      allow: checked
                                        ? [...current.allow, vm.vm_id]
                                        : current.allow.filter((id) => id !== vm.vm_id),
                                    }));
                                  }}
                                />
                              </Stack>
                            </Paper>
                          )}

                          {vm.error && (
                            <InlineAlert tone="error" p="xs">
                              <Text size="xs">{vm.error}</Text>
                            </InlineAlert>
                          )}

                          {vm.needs_snapshot_settlement && (
                            <Paper
                              p="sm"
                              radius="sm"
                              className="nex-subtle-box"
                            >
                              <Stack gap="xs">
                                <Group justify="space-between" wrap="wrap" gap="xs">
                                  <Text size="xs" fw={700}>
                                    Settle interrupted snapshot delete: {vm.name}
                                  </Text>
                                  {settleChoice && (
                                    <Button
                                      type="button"
                                      size="compact-xs"
                                      variant="subtle"
                                      color="gray"
                                      disabled={locked}
                                      onClick={() =>
                                        updatePlan((current) => {
                                          const { [vm.vm_id]: _s, ...restSettle } = current.settle;
                                          const { [vm.vm_id]: _c, ...restConfirm } = current.confirm;
                                          return { settle: restSettle, confirm: restConfirm };
                                        })
                                      }
                                    >
                                      Clear choice
                                    </Button>
                                  )}
                                </Group>
                                <Text size="xs" c="dimmed">
                                  Its old owner stopped while deleting the VM&apos;s current
                                  snapshot point with the VM running, and shared storage cannot
                                  tell whether the VM had switched to the parent layer. Check the
                                  old owner&apos;s logs or domain definition if you still have
                                  them, or what the guest shows, then choose what happened.
                                  Nothing is chosen for you.
                                </Text>
                                <Radio.Group
                                  name={`import-settle-${store.id}-${vm.vm_id}`}
                                  value={settleChoice || ""}
                                  onChange={(val) => {
                                    if (val === "pivoted" || val === "not_pivoted") {
                                      updatePlan((current) => ({
                                        settle: { ...current.settle, [vm.vm_id]: val },
                                      }));
                                    }
                                  }}
                                >
                                  <Stack gap="xs">
                                    {SETTLEMENT_CHOICES.map(([outcome, label, help]) => (
                                      <Box key={outcome}>
                                        <Radio
                                          size="xs"
                                          value={outcome}
                                          label={label}
                                          disabled={locked}
                                        />
                                        <Text
                                          size="11px"
                                          ml={24}
                                          mt={2}
                                          c="dimmed"
                                        >
                                          {help}
                                        </Text>
                                      </Box>
                                    ))}
                                  </Stack>
                                </Radio.Group>

                                {settleChoice && (
                                  <TextInput
                                    size="xs"
                                    label={`Type ${vm.name} to confirm snapshot settlement`}
                                    placeholder={vm.name}
                                    autoComplete="off"
                                    spellCheck={false}
                                    disabled={locked}
                                    value={settleConfirm}
                                    error={
                                      settleConfirm && !settleMatched
                                        ? `Must match "${vm.name}" exactly.`
                                        : undefined
                                    }
                                    onChange={(e) => {
                                      const val = e.currentTarget.value;
                                      updatePlan((current) => ({
                                        confirm: { ...current.confirm, [vm.vm_id]: val },
                                      }));
                                    }}
                                  />
                                )}
                              </Stack>
                            </Paper>
                          )}
                        </Stack>
                      </Card>
                    );
                  })}
                </Stack>
              </Stack>

              {/* Automatic and manual placement */}
              <Divider />
              <Stack gap="xs">
                <Text size="sm" fw={700}>
                  Host placement
                </Text>
                <Box style={{ overflowX: "auto", maxWidth: "100%" }}>
                  <SegmentedControl
                    size="xs"
                    color="nexBlue"
                    fullWidth
                    style={{ minWidth: 360 }}
                    disabled={locked}
                    value={plan.mode}
                    onChange={(value) =>
                      updatePlan(() => ({ mode: value as ImportMode }))
                    }
                    data={IMPORT_MODE_OPTIONS}
                  />
                </Box>
                <Text size="xs" c="dimmed">
                  {IMPORT_MODE_HELP[plan.mode]}
                </Text>
                {plan.mode === "manual" && (
                  <ImportPlacementBoard
                    vms={pending}
                    hosts={clusterHosts}
                    assignment={plan.hosts}
                    disabled={locked}
                    label={`Hosts for the VMs from ${store.name}`}
                    onAssign={(vmID, hostID) =>
                      updatePlan((current) => ({
                        hosts: { ...current.hosts, [vmID]: hostID },
                      }))
                    }
                  />
                )}
              </Stack>

              {/* Network mappings */}
              {oldNetworks.length > 0 && (
                <>
                  <Divider />
                  <Stack gap="xs">
                    <Group gap={6}>
                      <IconNetworks size={15} />
                      <Text size="sm" fw={700}>
                        Network mappings
                      </Text>
                    </Group>

                    {missingUsableNetwork && (
                      <InlineAlert tone="warn">
                        This cluster has no network usable on the selected hosts. Register one
                        under Networks, then map these networks.
                      </InlineAlert>
                    )}

                    <Stack gap="xs">
                      {oldNetworks.map((network) => {
                        const target = chosenNetworks[network.id] ?? network.mapped_to ?? "";
                        const options = destinationsFor(network.id);
                        const isRequired = requiredNetworks.some(
                          (req) => req.id === network.id,
                        );
                        const validValue = options.some((n) => n.id === target) ? target : null;

                        return (
                          <Select
                            key={network.id}
                            size="xs"
                            label={
                              <Group gap={6} wrap="wrap">
                                <Text span size="xs" fw={600}>
                                  Network {network.name}
                                  {network.vlan ? ` (VLAN ${network.vlan})` : ""} from the
                                  original cluster
                                </Text>
                                {!isRequired && (
                                  <Badge size="xs" variant="light" color="gray">
                                    Not needed for selected VMs
                                  </Badge>
                                )}
                              </Group>
                            }
                            placeholder="Select a network of this cluster"
                            clearable={!isRequired}
                            disabled={locked}
                            value={validValue}
                            data={options.map((n) => ({
                              value: n.id,
                              label: `${n.name}${
                                n.kind === "vlan"
                                  ? n.vlan
                                    ? ` · VLAN ${n.vlan}`
                                    : " · untagged"
                                  : n.kind === "shared"
                                    ? " · shared network"
                                    : ""
                              }`,
                            }))}
                            onChange={(val) => updateNetworkChoice(network.id, val || "")}
                            error={
                              isRequired && !validValue && options.length > 0
                                ? "Select a destination network in this cluster"
                                : undefined
                            }
                          />
                        );
                      })}
                    </Stack>
                  </Stack>
                </>
              )}
            </>
          )}

          <Divider />

          <Group justify="flex-end" gap="sm">
            <Button type="button" variant="default" disabled={busy} onClick={onClose}>
              Cancel
            </Button>
            {pending.length > 0 && (
              <Tooltip label={submitTooltip} withArrow>
                <Button
                  type="button"
                  color="nexBlue"
                  leftSection={<IconImportVms size={14} />}
                  loading={busy}
                  disabled={
                    locked ||
                    Boolean(importVMsWhy) ||
                    !networkMap ||
                    !placement
                  }
                  onClick={() => void handleSubmit()}
                >
                  {busy
                    ? "Importing…"
                    : uncertainDelivery
                      ? "Retry import VMs"
                      : "Import VMs"}
                </Button>
              </Tooltip>
            )}
          </Group>
        </Stack>
      )}
    </Modal>
  );
}
