// SPDX-License-Identifier: AGPL-3.0-only
// Right-hand Network Inspector Drawer: Summary, Host Uplinks / Private Transport Mappings,
// and Attached VMs & Applications.
import { Fragment, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import {
  ActionIcon,
  Badge,
  Box,
  Button,
  Card,
  Code,
  Divider,
  Group,
  Select,
  SimpleGrid,
  Stack,
  Table,
  Tabs,
  Text,
  Tooltip,
} from "@mantine/core";
import {
  IconApplication,
  IconDelete,
  IconEdit,
  IconHosts,
  IconInformation,
  IconNetworks,
  IconOpenExternal,
  IconPrivateNetwork,
  IconVm,
} from "../../../icons";
import {
  EmptyOrStaleState,
  InlineAlert,
  ResizableDrawer,
  StatusBadge,
  type DrawerTarget,
  type RouteId,
  type ToastMessage,
} from "../..";
import { allows, clusterPlace, refusal } from "../../../access";
import { statusLabel } from "../../../labels";
import type { ShellContext } from "../../../shell-types";
import type { Host } from "../../../types";
import { bridgePorts, isDockerBridge } from "../../../shared-network";
import { vmStateLabel } from "../../../vm-state";
import {
  attachedAppsForNetwork,
  attachedVMsForNetwork,
  hostBlocker,
  hostManagedExtra,
  lifecycleBlocker,
  localUplink,
  networkDiscardable,
  networkHealthSummary,
  networkHostAccess,
  networkKindColor,
  networkKindLabel,
  networkRemovalReady,
  networkRemovable,
  networkSubtitle,
  parsePrivateTransportValue,
  privateTransportValue,
  readyHost,
  resourceGeneration,
  stableRequestID,
  uplinkChoices,
  uplinkMethod,
  type Network,
} from "./NetworkModals";

export type NetworkDrawerProps = {
  ctx: ShellContext;
  drawerTarget: DrawerTarget | null;
  onClose: () => void;
  onNavigate: (route: RouteId, params?: Record<string, string>) => void;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
  onEditNetwork: (network: Network) => void;
  onDeleteNetwork: (network: Network) => void;
};

type DrawerTab = "summary" | "hosts" | "workloads";

function normalizeDrawerTab(tab?: string): DrawerTab {
  const lower = (tab || "").toLowerCase();
  if (lower === "hosts" || lower === "uplinks" || lower === "mappings") return "hosts";
  if (lower === "workloads" || lower === "vms" || lower === "apps") return "workloads";
  return "summary";
}

export function NetworkDrawer({
  ctx,
  drawerTarget,
  onClose,
  onNavigate,
  onNotify,
  onEditNetwork,
  onDeleteNetwork,
}: NetworkDrawerProps) {
  const { data, access, unavailable, reload } = ctx;
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  const opened = drawerTarget?.kind === "network";
  const targetId = opened ? drawerTarget.id : "";

  const network = useMemo(() => {
    if (!opened || !targetId) return undefined;
    const opId = targetId.startsWith("op:") ? targetId.slice(3) : "";
    return (
      data.networks.find(
        (n) =>
          (!drawerTarget?.clusterID || n.cluster_id === drawerTarget.clusterID) &&
          (n.id === targetId || (opId && n.operation_id === opId)),
      ) ?? data.networks.find((n) => n.id === targetId)
    );
  }, [opened, targetId, drawerTarget?.clusterID, data.networks]);

  const [activeTab, setActiveTab] = useState<DrawerTab>(() =>
    normalizeDrawerTab(drawerTarget?.tab),
  );

  // Per-host inline mapping editor state
  const [editingHostID, setEditingHostID] = useState("");
  const [clearingHostID, setClearingHostID] = useState("");
  const [uplinkChoice, setUplinkChoice] = useState("");
  const [transportChoice, setTransportChoice] = useState("");
  const [workingHostID, setWorkingHostID] = useState("");
  const [mappingError, setMappingError] = useState("");
  const requestsRef = useRef<Record<string, { key: string; id: string }>>({});

  // Sync drawer tab and clear inline edits whenever target network or requested tab changes
  useEffect(() => {
    if (!opened) return;
    setActiveTab(normalizeDrawerTab(drawerTarget?.tab));
    setEditingHostID("");
    setClearingHostID("");
    setUplinkChoice("");
    setTransportChoice("");
    setMappingError("");
  }, [opened, targetId, drawerTarget?.tab]);

  const cluster = useMemo(
    () => (network ? data.clusters.find((c) => c.id === network.cluster_id) : undefined),
    [data.clusters, network],
  );
  const site = useMemo(
    () => (cluster ? data.sites.find((s) => s.id === cluster.site_id) : undefined),
    [data.sites, cluster],
  );
  const clusterHosts = useMemo(
    () =>
      network
        ? data.hosts.filter((h) => h.cluster_id === network.cluster_id && !h.revoked)
        : [],
    [data.hosts, network],
  );
  const masterHost = useMemo(
    () => clusterHosts.find((h) => h.id === cluster?.master_host_id),
    [clusterHosts, cluster?.master_host_id],
  );
  const ownerHost = useMemo(
    () => (network ? clusterHosts.find((h) => h.id === network.host_id) : undefined),
    [clusterHosts, network],
  );

  const place = useMemo(
    () => (network ? clusterPlace(data, network.cluster_id) : {}),
    [data, network],
  );
  const canReadConfig = network ? allows(access, "config.read", place) : false;
  const manageWhy = network
    ? allows(access, "network.manage", place)
      ? ""
      : refusal("change networks")
    : "";
  const deleteWhy = network
    ? allows(access, "network.delete", place)
      ? ""
      : refusal("remove networks")
    : "";

  const hostAccessRows = useMemo(
    () => (network ? networkHostAccess(network, clusterHosts, unavailable) : []),
    [network, clusterHosts, unavailable],
  );
  const health = useMemo(
    () => (network ? networkHealthSummary(network, clusterHosts, unavailable) : null),
    [network, clusterHosts, unavailable],
  );
  const attachedVMs = useMemo(
    () => (network ? attachedVMsForNetwork(network, data.vms) : []),
    [network, data.vms],
  );
  const attachedApps = useMemo(
    () => (network ? attachedAppsForNetwork(network, ctx) : []),
    [network, ctx],
  );
  const hostById = useMemo(() => new Map(data.hosts.map((h) => [h.id, h])), [data.hosts]);

  const staleClusterHosts = useMemo(
    () => clusterHosts.filter((h) => h.connection !== "fresh"),
    [clusterHosts],
  );

  // Submit member VLAN uplink update (allowed even while VMs/apps use the network)
  async function submitVLANUplink(host: Host, nextUplink: string) {
    if (!network || workingHostID) return;
    const body = {
      cluster_id: network.cluster_id,
      expected_generation: resourceGeneration(network.generation),
      uplink: nextUplink,
    };
    const scope = `uplink:${network.id}:${host.id}`;
    const request_id = stableRequestID(requestsRef.current, scope, body);

    setWorkingHostID(host.id);
    setMappingError("");
    try {
      await apiRef.current(
        `networks/${encodeURIComponent(network.id)}/host-uplinks/${encodeURIComponent(host.id)}`,
        "PUT",
        { request_id, ...body },
      );
      delete requestsRef.current[scope];
      setEditingHostID("");
      await reload();
      onNotify(
        nextUplink
          ? `Uplink ${nextUplink} requested for ${host.hostname}.`
          : `Automatic uplink requested for ${host.hostname}.`,
        { tone: "success" },
      );
    } catch (e) {
      setMappingError((e as Error).message);
    } finally {
      setWorkingHostID("");
    }
  }

  // Submit private network host transport update or clear mapping
  async function submitPrivateTransport(host: Host, serializedValue: string) {
    if (!network || workingHostID) return;
    const parsed = serializedValue ? parsePrivateTransportValue(serializedValue) : ["", "", ""];
    if (!parsed) {
      setMappingError("Select a valid reported transport address.");
      return;
    }
    const [iface, address, bondID] = parsed;
    const body = {
      cluster_id: network.cluster_id,
      expected_generation: resourceGeneration(network.generation),
      private_binding: {
        host_id: host.id,
        interface: iface,
        address,
        ...(bondID ? { bond_id: bondID } : {}),
      },
    };
    const scope = `transport:${network.id}:${host.id}`;
    const request_id = stableRequestID(requestsRef.current, scope, body);

    setWorkingHostID(host.id);
    setMappingError("");
    try {
      await apiRef.current(
        `networks/${encodeURIComponent(network.id)}/host-transports/${encodeURIComponent(host.id)}`,
        "PUT",
        { request_id, ...body },
      );
      delete requestsRef.current[scope];
      setEditingHostID("");
      setClearingHostID("");
      await reload();
      onNotify(
        serializedValue
          ? `Transport mapping requested for ${host.hostname}.`
          : `Cleared private transport mapping on ${host.hostname}.`,
        { tone: "success" },
      );
    } catch (e) {
      setMappingError((e as Error).message);
    } finally {
      setWorkingHostID("");
    }
  }

  const removable = network ? networkRemovable(network) : false;
  const rowActions = removable && network?.kind !== "shared";
  const discardable = network ? networkDiscardable(network) : false;
  const masterDown = hostBlocker(masterHost);
  const editBlocker = network
    ? lifecycleBlocker({
        unavailable,
        inFlight: Boolean(workingHostID),
        ready: Boolean(network.id) && network.status === "succeeded",
        hostDown: masterDown,
      })
    : "";
  const removalBlocker = network
    ? discardable
      ? unavailable
        ? "Controller inventory is unavailable."
        : ""
      : lifecycleBlocker({
          unavailable,
          inFlight: Boolean(workingHostID),
          ready: Boolean(network.id) && networkRemovalReady(network),
          hostDown: masterDown,
        })
    : "";

  const mappingBlocker = manageWhy || editBlocker;
  const totalWorkloads = attachedVMs.length + attachedApps.length;
  const appsReportStale = Boolean(
    network && ctx.apps?.reports?.[network.cluster_id]?.stale,
  );
  const canReadApps = Boolean(network && allows(access, "app.read", place));

  return (
    <ResizableDrawer
      opened={opened}
      onClose={onClose}
      position="right"
      size="xl"
      padding="lg"
      title={
        network ? (
          <Group gap="sm" wrap="nowrap">
            {network.kind === "private" ? (
              <IconPrivateNetwork size={34} />
            ) : (
              <IconNetworks size={34} />
            )}
            <Box style={{ minWidth: 0 }}>
              <Group gap="xs" wrap="wrap">
                <Text fw={700} size="md" lh={1.2}>
                  {network.name}
                </Text>
                <Badge
                  size="xs"
                  variant="light"
                  color={networkKindColor(network)}
                >
                  {networkKindLabel(network)}
                </Badge>
                {health && (
                  <StatusBadge status={health.statusKey} label={health.label} size="xs" />
                )}
              </Group>
              <Text size="xs" c="dimmed" mt={2}>
                {site ? `${site.name} · ` : ""}
                {cluster?.name || network.cluster_id} · {networkSubtitle(network, clusterHosts)}
              </Text>
            </Box>
          </Group>
        ) : (
          <Text fw={700} size="md">
            Network Inspector
          </Text>
        )
      }
    >
      {!network ? (
        <EmptyOrStaleState
          variant="empty"
          title="Network not found"
          description="This network is no longer reported by the cluster master or is outside your active access scope."
          actionLabel="Close inspector"
          onAction={onClose}
        />
      ) : (
        <Stack gap="md">
          {/* Quick action bar */}
          <Group justify="space-between" align="center" wrap="wrap" gap="xs">
            <Group gap="xs" wrap="wrap">
              {removable && (
                <Tooltip label={manageWhy || editBlocker || (network.kind === "shared" ? "Edit name and hosts" : "Rename this cluster network")}>
                  <Button
                    size="xs"
                    variant="light"
                    color="nexBlue"
                    leftSection={<IconEdit size={14} />}
                    disabled={Boolean(manageWhy || editBlocker)}
                    onClick={() => onEditNetwork(network)}
                  >
                    {network.kind === "shared" ? "Edit" : "Rename"}
                  </Button>
                </Tooltip>
              )}
              {removable && (
                <Button
                  size="xs"
                  variant={activeTab === "hosts" ? "filled" : "light"}
                  color="nexBlue"
                  leftSection={<IconHosts size={14} />}
                  onClick={() => setActiveTab("hosts")}
                >
                  {network.kind === "private" ? "Host mappings" : network.kind === "shared" ? "Host bridges" : "Host uplinks"}
                </Button>
              )}
            </Group>

            {(removable || discardable) && (
              <Tooltip
                label={
                  deleteWhy ||
                  removalBlocker ||
                  (discardable
                    ? "Discard this failed registration record"
                    : "Remove this cluster network from all participating hosts")
                }
              >
                <Button
                  size="xs"
                  variant="light"
                  color="red"
                  leftSection={<IconDelete size={14} />}
                  disabled={Boolean(deleteWhy || removalBlocker)}
                  onClick={() => onDeleteNetwork(network)}
                >
                  {discardable ? "Discard failed registration" : "Remove network"}
                </Button>
              </Tooltip>
            )}
          </Group>

          {/* Pending or failed registration */}
          {["queued", "dispatched", "needs_attention", "failed"].includes(network.status) && (
            <InlineAlert
              tone={network.status === "failed" ? "error" : "warn"}
              title={`Registration status: ${statusLabel(network.status)}`}
            >
              <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                <Text size="xs">
                  {network.error || "Waiting for the cluster master to finish applying this network."}
                </Text>
                {network.operation_id && (
                  <Button
                    size="compact-xs"
                    variant="light"
                    color="nexBlue"
                    onClick={() =>
                      onNavigate("activity", { tab: "tasks", item: network.operation_id })
                    }
                  >
                    View task
                  </Button>
                )}
              </Group>
            </InlineAlert>
          )}

          {health?.error && network.status === "succeeded" && (
            <InlineAlert tone="error" title="Some hosts can't use this network">
              <Text size="xs">{health.error}</Text>
            </InlineAlert>
          )}

          {/* Drawer Tabs */}
          <Tabs
            value={activeTab}
            onChange={(val) => {
              if (!val || val === activeTab) return;
              setActiveTab(val as DrawerTab);
              void reload();
              void ctx.apps?.refresh(network.cluster_id);
            }}
            keepMounted={false}
          >
            <Tabs.List>
              <Tabs.Tab value="summary" leftSection={<IconInformation size={14} />}>
                Summary
              </Tabs.Tab>
              <Tabs.Tab
                value="hosts"
                leftSection={<IconHosts size={14} />}
                rightSection={
                  <Badge size="xs" variant="light" color="nexBlue">
                    {clusterHosts.length}
                  </Badge>
                }
              >
                {network.kind === "private" ? "Host Mappings" : network.kind === "shared" ? "Host Bridges" : "Hosts & Uplinks"}
              </Tabs.Tab>
              <Tabs.Tab
                value="workloads"
                leftSection={<IconVm size={14} />}
                rightSection={
                  <Badge size="xs" variant="light" color={totalWorkloads > 0 ? "nexBlue" : "gray"}>
                    {totalWorkloads}
                  </Badge>
                }
              >
                Attached Workloads
              </Tabs.Tab>
            </Tabs.List>

            <Tabs.Panel value="summary" pt="md">
              <Stack gap="md">
                {!canReadConfig && (
                  <InlineAlert tone="warn">
                    <Text size="xs">
                      You have inventory access only; full network configuration details require <Code fz="xs">config.read</Code> on this cluster.
                    </Text>
                  </InlineAlert>
                )}

                <Card className="nex-card" padding="md">
                  <Text size="sm" fw={600} mb="sm">
                    Network configuration
                  </Text>
                  <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
                    <Box>
                      <Text size="xs" c="dimmed">
                        Kind
                      </Text>
                      <Text size="sm" fw={600}>
                        {networkKindLabel(network)}
                      </Text>
                    </Box>

                    <Box>
                      <Text size="xs" c="dimmed">
                        Cluster ownership
                      </Text>
                      <Text size="sm" fw={600}>
                        {site ? `${site.name} · ` : ""}
                        {cluster?.name || network.cluster_id}
                      </Text>
                    </Box>

                    {network.kind === "vlan" && (
                      <>
                        <Box>
                          <Text size="xs" c="dimmed">
                            VLAN ID
                          </Text>
                          <Text size="sm" fw={600} ff="monospace">
                            {network.vlan ? String(network.vlan) : "0 (Untagged)"}
                          </Text>
                        </Box>
                        <Box>
                          <Text size="xs" c="dimmed">
                            Master uplink interface
                          </Text>
                          <Text size="sm" fw={600} ff="monospace">
                            {network.uplink || "-"}
                          </Text>
                        </Box>
                        <Box>
                          <Text size="xs" c="dimmed">
                            Interface MTU
                          </Text>
                          <Text size="sm" fw={600} ff="monospace">
                            {network.mtu ? `${network.mtu} bytes` : "1500 bytes (default)"}
                          </Text>
                        </Box>
                      </>
                    )}

                    {network.kind === "private" && network.private && (
                      <>
                        <Box>
                          <Text size="xs" c="dimmed">
                            VXLAN VNI
                          </Text>
                          <Text size="sm" fw={600} ff="monospace">
                            {network.private.vni || "Allocated by Core"}
                          </Text>
                        </Box>
                        <Box>
                          <Text size="xs" c="dimmed">
                            Guest MTU
                          </Text>
                          <Text size="sm" fw={600} ff="monospace">
                            {network.private.mtu} bytes
                          </Text>
                        </Box>
                      </>
                    )}

                    <Box>
                      <Text size="xs" c="dimmed">
                        {network.kind === "shared" ? "Hosts included" : "Bridge / Source device"}
                      </Text>
                      <Text size="sm" fw={600} ff="monospace">
                        {network.kind === "shared"
                          ? network.bridges ? `${network.bridges.length} of ${clusterHosts.length}` : "Unknown"
                          : network.source || "-"}
                      </Text>
                    </Box>

                    <Box>
                      <Text size="xs" c="dimmed">
                        {removable ? "Cluster master" : "Owner host"}
                      </Text>
                      <Text size="sm" fw={600}>
                        {ownerHost?.hostname || network.host_id || "-"}
                      </Text>
                    </Box>

                    <Box>
                      <Text size="xs" c="dimmed">
                        Observed host readiness
                      </Text>
                      <Group gap="xs" mt={2}>
                        {health && health.totalCount > 0 && (
                          <Text size="sm" fw={600}>
                            {health.readyCount} / {health.totalCount} hosts ready
                          </Text>
                        )}
                        {health && (
                          <StatusBadge status={health.statusKey} label={health.label} size="xs" />
                        )}
                      </Group>
                    </Box>

                    <Box>
                      <Text size="xs" c="dimmed">
                        Desired generation
                      </Text>
                      <Text size="sm" fw={600} ff="monospace">
                        v{resourceGeneration(network.generation)}
                      </Text>
                    </Box>

                    <Box>
                      <Text size="xs" c="dimmed">
                        Network ID
                      </Text>
                      <Text size="xs" ff="monospace" c="dimmed">
                        {network.id}
                      </Text>
                    </Box>

                    <Box>
                      <Text size="xs" c="dimmed">
                        Attached workloads
                      </Text>
                      <Text size="sm" fw={600}>
                        {attachedVMs.length} {attachedVMs.length === 1 ? "VM" : "VMs"} ·{" "}
                        {attachedApps.length} {attachedApps.length === 1 ? "App" : "Apps"}
                      </Text>
                    </Box>
                  </SimpleGrid>
                </Card>

                {!removable && (
                  <InlineAlert tone="info">
                    <Text size="xs">
                      This network is a host-local {networkKindLabel(network).toLowerCase()} managed directly on{" "}
                      <strong>{ownerHost?.hostname || network.host_id}</strong>. Nex Core observes and uses it for VMs on that host without modifying or deleting it.
                    </Text>
                  </InlineAlert>
                )}

                {network.operation_id && (
                  <Group justify="space-between" align="center">
                    <Text size="xs" c="dimmed">
                      Registration operation: <Code fz="xs">{network.operation_id}</Code>
                    </Text>
                    <Button
                      size="compact-xs"
                      variant="subtle"
                      color="nexBlue"
                      rightSection={<IconOpenExternal size={14} />}
                      onClick={() =>
                        onNavigate("activity", { tab: "tasks", item: network.operation_id })
                      }
                    >
                      Inspect in Tasks
                    </Button>
                  </Group>
                )}
              </Stack>
            </Tabs.Panel>

            {/* Host uplinks and private transport mappings */}
            <Tabs.Panel value="hosts" pt="md">
              <Stack gap="md">
                {staleClusterHosts.length > 0 && (
                  <EmptyOrStaleState
                    variant="stale"
                    compact
                    title={`${staleClusterHosts.length} ${staleClusterHosts.length === 1 ? "host is" : "hosts are"} not reporting`}
                    description="Hosts that are not reporting show as Unknown until they report again."
                  />
                )}

                {removable && mappingBlocker && (
                  <InlineAlert tone="warn">
                    <Text size="xs">{mappingBlocker}</Text>
                  </InlineAlert>
                )}

                {mappingError && (
                  <InlineAlert
                    tone="error"
                    withCloseButton
                    onClose={() => setMappingError("")}
                  >
                    <Text size="xs">{mappingError}</Text>
                  </InlineAlert>
                )}

                {removable && network.kind === "vlan" && (
                  <Text size="xs" c="dimmed">
                    Member host uplinks can be changed or reset to auto-detect at any time, even while VMs or applications use this VLAN. The cluster master keeps its registered uplink (<Code fz="xs">{network.uplink || "-"}</Code>).
                  </Text>
                )}

                {removable && network.kind === "private" && (
                  <Text size="xs" c="dimmed">
                    Each participating host binds this VXLAN overlay (MTU {network.private?.mtu || 1450}) to a reported transport interface and IP address. Core verifies path reachability and MTU per peer.
                  </Text>
                )}

                {removable && network.kind === "shared" && !mappingBlocker && (
                  <Text size="xs" c="dimmed">
                    Each host uses a bridge it already has. Use Edit to include or leave out hosts.
                  </Text>
                )}

                <Card className="nex-card" padding={0}>
                  <Table.ScrollContainer minWidth={560}>
                    <Table className="nex-table" verticalSpacing="sm" horizontalSpacing="md">
                      <Table.Thead>
                        <Table.Tr>
                          <Table.Th>Host</Table.Th>
                          <Table.Th>
                            {network.kind === "private" ? "Transport path" : network.kind === "shared" ? "Bridge" : "Uplink / Bridge"}
                          </Table.Th>
                          <Table.Th>Readiness</Table.Th>
                          {rowActions && <Table.Th style={{ textAlign: "right" }}>Actions</Table.Th>}
                        </Table.Tr>
                      </Table.Thead>
                      <Table.Tbody>
                        {hostAccessRows.length === 0 ? (
                          <Table.Tr>
                            <Table.Td colSpan={rowActions ? 4 : 3}>
                              <Text size="xs" c="dimmed" ta="center" py="md">
                                No active hosts in this cluster.
                              </Text>
                            </Table.Td>
                          </Table.Tr>
                        ) : (
                          hostAccessRows.map((accessRow) => {
                            const { host } = accessRow;
                            const isMaster = host.id === network.host_id;
                            const isEditing = editingHostID === host.id;
                            const isClearing = clearingHostID === host.id;
                            const isWorking = workingHostID === host.id;
                            const memberAccess = network.member_access?.find(
                              (a) => a.host_id === host.id,
                            );

                            // VLAN data
                            const hostUplink = localUplink(network, host.id);
                            const method = uplinkMethod(network, host.id);
                            const hostUplinkRow = network.host_uplinks?.find(
                              (m) => m.host_id === host.id,
                            );
                            const vlanOptions = uplinkChoices(host);

                            const sharedBridge = network.bridges?.find((b) => b.host_id === host.id)?.bridge;
                            const sharedPorts = sharedBridge ? bridgePorts(host, sharedBridge) : [];

                            // Private transport data
                            const privateBinding = network.private?.bindings?.find(
                              (b) => b.host_id === host.id,
                            );
                            const transportOptions = (
                              hostManagedExtra(host)?.private_transports || []
                            ).filter((opt) => !isDockerBridge(opt.interface));
                            const requiredMtu = network.private?.mtu || 1450;

                            return (
                              <Fragment key={host.id}>
                                <Table.Tr>
                                  <Table.Td>
                                    <Stack gap={2}>
                                      <Group gap={6} wrap="nowrap">
                                        <Button
                                          variant="subtle"
                                          size="compact-xs"
                                          color="nexBlue"
                                          px={4}
                                          onClick={() =>
                                            onNavigate("hosts", {
                                              drawer: host.id,
                                              drawerKind: "host",
                                              cluster: network.cluster_id,
                                            })
                                          }
                                        >
                                          {host.hostname || host.id}
                                        </Button>
                                        {isMaster && (
                                          <Badge size="xs" variant="light" color="nexBlue">
                                            Master
                                          </Badge>
                                        )}
                                      </Group>
                                      {host.connection !== "fresh" && (
                                        <Text size="11px" c="dimmed" pl={4}>
                                          Host connection: {statusLabel(host.connection)}
                                        </Text>
                                      )}
                                    </Stack>
                                  </Table.Td>

                                  <Table.Td>
                                    {network.kind === "private" ? (
                                      privateBinding ? (
                                        <Stack gap={2}>
                                          <Group gap={6} wrap="wrap">
                                            <Text size="xs" fw={600} ff="monospace">
                                              {privateBinding.interface}
                                            </Text>
                                            <Text size="xs" ff="monospace" c="dimmed">
                                              {privateBinding.address}
                                            </Text>
                                            {privateBinding.bond_id && (
                                              <Badge size="xs" variant="light" color="nexBlue">
                                                Bond
                                              </Badge>
                                            )}
                                          </Group>
                                          {memberAccess?.effective_mtu ? (
                                            <Text size="11px" c="dimmed">
                                              Effective MTU {memberAccess.effective_mtu}
                                              {memberAccess.policy_verified ? " · policy verified" : ""}
                                            </Text>
                                          ) : null}
                                        </Stack>
                                      ) : (
                                        <Text size="xs" c="dimmed">
                                          Not configured
                                        </Text>
                                      )
                                    ) : network.kind === "vlan" ? (
                                      <Stack gap={2}>
                                        <Group gap={6} wrap="wrap">
                                          <Text size="xs" fw={600} ff="monospace">
                                            {hostUplink || "-"}
                                          </Text>
                                          {method !== "-" && (
                                            <Badge size="xs" variant="light" color="gray">
                                              {method}
                                            </Badge>
                                          )}
                                        </Group>
                                        {memberAccess?.bridge && (
                                          <Text size="11px" c="dimmed" ff="monospace">
                                            Bridge {memberAccess.bridge}
                                          </Text>
                                        )}
                                      </Stack>
                                    ) : sharedBridge ? (
                                      <Text size="xs" ff="monospace">
                                        {sharedBridge}
                                        {sharedPorts.length > 0 && (
                                          <Text span size="xs" c="dimmed">
                                            {" "}
                                            on {sharedPorts.join(", ")}
                                          </Text>
                                        )}
                                      </Text>
                                    ) : (
                                      <Text size="xs" ff="monospace">
                                        {isMaster ? network.source || "-" : "-"}
                                      </Text>
                                    )}
                                  </Table.Td>

                                  <Table.Td>
                                    <Stack gap={2}>
                                      <StatusBadge
                                        status={accessRow.statusKey}
                                        label={accessRow.label}
                                        size="xs"
                                      />
                                      {accessRow.detail && accessRow.tone !== "ok" && (
                                        <Text size="11px" c="dimmed">
                                          {accessRow.detail}
                                        </Text>
                                      )}
                                    </Stack>
                                  </Table.Td>

                                  {rowActions && (
                                    <Table.Td style={{ textAlign: "right" }}>
                                      {network.kind === "vlan" ? (
                                        isMaster ? (
                                          <Text size="11px" c="dimmed">
                                            Master uplink
                                          </Text>
                                        ) : (
                                          <Group gap={6} justify="flex-end" wrap="nowrap">
                                            <Tooltip
                                              label={
                                                mappingBlocker ||
                                                "Choose or change this member's uplink NIC or bond"
                                              }
                                            >
                                              <Button
                                                size="compact-xs"
                                                variant="light"
                                                color="nexBlue"
                                                disabled={Boolean(mappingBlocker || workingHostID)}
                                                onClick={() => {
                                                  setEditingHostID(isEditing ? "" : host.id);
                                                  setClearingHostID("");
                                                  setUplinkChoice(hostUplinkRow?.uplink || "");
                                                  setMappingError("");
                                                }}
                                              >
                                                {isEditing ? "Close" : "Change"}
                                              </Button>
                                            </Tooltip>
                                            {hostUplinkRow && (
                                              <Tooltip
                                                label={
                                                  mappingBlocker ||
                                                  "Clear manual mapping so Core auto-detects the uplink"
                                                }
                                              >
                                                <Button
                                                  size="compact-xs"
                                                  variant="subtle"
                                                  color="gray"
                                                  loading={isWorking}
                                                  disabled={Boolean(mappingBlocker || workingHostID)}
                                                  onClick={() => void submitVLANUplink(host, "")}
                                                >
                                                  Detect again
                                                </Button>
                                              </Tooltip>
                                            )}
                                          </Group>
                                        )
                                      ) : (
                                        <Group gap={6} justify="flex-end" wrap="nowrap">
                                          <Tooltip
                                            label={
                                              mappingBlocker ||
                                              (!readyHost(host)
                                                ? "Host must be online and reporting to change its transport"
                                                : "Map or change this host's transport address")
                                            }
                                          >
                                            <Button
                                              size="compact-xs"
                                              variant="light"
                                              color="nexBlue"
                                              disabled={
                                                Boolean(mappingBlocker || workingHostID) ||
                                                !readyHost(host)
                                              }
                                              onClick={() => {
                                                setEditingHostID(isEditing ? "" : host.id);
                                                setClearingHostID("");
                                                setTransportChoice(
                                                  privateBinding
                                                    ? privateTransportValue(privateBinding)
                                                    : "",
                                                );
                                                setMappingError("");
                                              }}
                                            >
                                              {isEditing ? "Close" : "Change"}
                                            </Button>
                                          </Tooltip>
                                          {privateBinding && (
                                            <Tooltip
                                              label={
                                                mappingBlocker ||
                                                "Remove this host from the private network"
                                              }
                                            >
                                              <Button
                                                size="compact-xs"
                                                variant="light"
                                                color="red"
                                                disabled={
                                                  Boolean(mappingBlocker || workingHostID) ||
                                                  !readyHost(host)
                                                }
                                                onClick={() => {
                                                  setClearingHostID(isClearing ? "" : host.id);
                                                  setEditingHostID("");
                                                  setMappingError("");
                                                }}
                                              >
                                                Clear
                                              </Button>
                                            </Tooltip>
                                          )}
                                        </Group>
                                      )}
                                    </Table.Td>
                                  )}
                                </Table.Tr>

                                {/* Inline VLAN member uplink editor row */}
                                {removable && network.kind === "vlan" && isEditing && (
                                  <Table.Tr>
                                    <Table.Td colSpan={4} bg="var(--nex-surface-subtle)">
                                      <form
                                        onSubmit={(e: FormEvent) => {
                                          e.preventDefault();
                                          if (uplinkChoice) {
                                            void submitVLANUplink(host, uplinkChoice);
                                          }
                                        }}
                                      >
                                        <Stack gap="xs" py={4}>
                                          <Group align="flex-end" gap="sm" wrap="wrap">
                                            <Select
                                              size="xs"
                                              label={`Uplink interface on ${host.hostname}`}
                                              placeholder={
                                                vlanOptions.length
                                                  ? "Choose a physical NIC or bond"
                                                  : "No NIC or bond reported"
                                              }
                                              required
                                              value={uplinkChoice || null}
                                              disabled={Boolean(workingHostID)}
                                              style={{ flex: 1, minWidth: 220 }}
                                              data={vlanOptions.map((c) => ({
                                                value: c.name,
                                                label: c.label,
                                              }))}
                                              onChange={(val) => setUplinkChoice(val || "")}
                                            />
                                            <Group gap="xs">
                                              <Button
                                                type="button"
                                                size="xs"
                                                variant="default"
                                                disabled={Boolean(workingHostID)}
                                                onClick={() => setEditingHostID("")}
                                              >
                                                Cancel
                                              </Button>
                                              <Button
                                                type="submit"
                                                size="xs"
                                                color="nexBlue"
                                                loading={isWorking}
                                                disabled={
                                                  Boolean(mappingBlocker || workingHostID) ||
                                                  !uplinkChoice ||
                                                  uplinkChoice === hostUplinkRow?.uplink
                                                }
                                              >
                                                Save uplink
                                              </Button>
                                            </Group>
                                          </Group>
                                          <Text size="11px" c="dimmed">
                                            Manual choices are applied by Nex Core without probing switch VLAN connectivity first.
                                          </Text>
                                        </Stack>
                                      </form>
                                    </Table.Td>
                                  </Table.Tr>
                                )}

                                {/* Inline Private transport editor row */}
                                {removable && network.kind === "private" && isEditing && (
                                  <Table.Tr>
                                    <Table.Td colSpan={4} bg="var(--nex-surface-subtle)">
                                      <form
                                        onSubmit={(e: FormEvent) => {
                                          e.preventDefault();
                                          if (transportChoice) {
                                            void submitPrivateTransport(host, transportChoice);
                                          }
                                        }}
                                      >
                                        <Stack gap="xs" py={4}>
                                          <Group align="flex-end" gap="sm" wrap="wrap">
                                            <Select
                                              size="xs"
                                              label={`Transport address on ${host.hostname}`}
                                              placeholder="Select a reported transport address"
                                              required
                                              value={transportChoice || null}
                                              disabled={Boolean(workingHostID)}
                                              style={{ flex: 1, minWidth: 240 }}
                                              data={transportOptions.map((opt) => {
                                                const ok =
                                                  opt.eligible && opt.max_guest_mtu >= requiredMtu;
                                                const suffix = opt.eligible
                                                  ? `max guest MTU ${opt.max_guest_mtu}`
                                                  : opt.reason || "Unavailable";
                                                return {
                                                  value: privateTransportValue(opt),
                                                  label: `${opt.interface} · ${opt.address || opt.reason || "No IP"} · ${suffix}`,
                                                  disabled: !ok,
                                                };
                                              })}
                                              onChange={(val) => setTransportChoice(val || "")}
                                            />
                                            <Group gap="xs">
                                              <Button
                                                type="button"
                                                size="xs"
                                                variant="subtle"
                                                color="nexBlue"
                                                onClick={() =>
                                                  onNavigate("hosts", {
                                                    drawer: host.id,
                                                    drawerKind: "host",
                                                    tab: "network",
                                                    cluster: network.cluster_id,
                                                  })
                                                }
                                              >
                                                Host network…
                                              </Button>
                                              <Button
                                                type="button"
                                                size="xs"
                                                variant="default"
                                                disabled={Boolean(workingHostID)}
                                                onClick={() => setEditingHostID("")}
                                              >
                                                Cancel
                                              </Button>
                                              <Button
                                                type="submit"
                                                size="xs"
                                                color="nexBlue"
                                                loading={isWorking}
                                                disabled={
                                                  Boolean(mappingBlocker || workingHostID) ||
                                                  !transportChoice ||
                                                  Boolean(
                                                    privateBinding &&
                                                      transportChoice ===
                                                        privateTransportValue(privateBinding),
                                                  )
                                                }
                                              >
                                                Save transport
                                              </Button>
                                            </Group>
                                          </Group>
                                        </Stack>
                                      </form>
                                    </Table.Td>
                                  </Table.Tr>
                                )}

                                {/* Inline Private transport clear confirmation row */}
                                {removable && network.kind === "private" && isClearing && (
                                  <Table.Tr>
                                    <Table.Td colSpan={4} bg="var(--nex-surface-subtle)">
                                      <Group justify="space-between" align="center" wrap="wrap" gap="sm" py={4}>
                                        <Text size="xs">
                                          Remove <strong>{host.hostname}</strong> from{" "}
                                          <strong>{network.name}</strong>? Its VMs lose this private network until a transport is mapped again.
                                        </Text>
                                        <Group gap="xs">
                                          <Button
                                            type="button"
                                            size="xs"
                                            variant="default"
                                            disabled={Boolean(workingHostID)}
                                            onClick={() => setClearingHostID("")}
                                          >
                                            Cancel
                                          </Button>
                                          <Button
                                            type="button"
                                            size="xs"
                                            color="red"
                                            loading={isWorking}
                                            disabled={
                                              Boolean(mappingBlocker || workingHostID) ||
                                              !readyHost(host)
                                            }
                                            onClick={() => void submitPrivateTransport(host, "")}
                                          >
                                            Clear mapping
                                          </Button>
                                        </Group>
                                      </Group>
                                    </Table.Td>
                                  </Table.Tr>
                                )}
                              </Fragment>
                            );
                          })
                        )}
                      </Table.Tbody>
                    </Table>
                  </Table.ScrollContainer>
                </Card>
              </Stack>
            </Tabs.Panel>

            <Tabs.Panel value="workloads" pt="md">
              <Stack gap="lg">
                {/* Attached VMs */}
                <Stack gap="xs">
                  <Group justify="space-between" align="center">
                    <Group gap="xs">
                      <IconVm size={16} />
                      <Text size="sm" fw={600}>
                        Virtual Machines
                      </Text>
                      <Badge size="xs" variant="light" color="nexBlue">
                        {attachedVMs.length}
                      </Badge>
                    </Group>
                  </Group>

                  {attachedVMs.length === 0 ? (
                    <EmptyOrStaleState
                      variant="empty"
                      compact
                      title="No virtual machines attached"
                      description="VMs wired to this network will appear here."
                    />
                  ) : (
                    <Card className="nex-card" padding={0}>
                      <Table.ScrollContainer minWidth={480}>
                        <Table className="nex-table" verticalSpacing="sm" horizontalSpacing="md">
                          <Table.Thead>
                            <Table.Tr>
                              <Table.Th>VM</Table.Th>
                              <Table.Th>State</Table.Th>
                              <Table.Th>Host</Table.Th>
                              <Table.Th>NICs on network</Table.Th>
                            </Table.Tr>
                          </Table.Thead>
                          <Table.Tbody>
                            {attachedVMs.map((vm) => {
                              const vmHost = hostById.get(vm.host_id);
                              const vmKnown = Boolean(
                                !unavailable &&
                                  vmHost &&
                                  !vmHost.revoked &&
                                  vmHost.connection === "fresh" &&
                                  vm.freshness === "fresh",
                              );
                              const stateText = vmKnown ? vmStateLabel(vm, true) : "Unknown";
                              const stateKey = vmKnown ? vm.state : "unknown";
                              const matchingNics = (vm.spec?.nics || []).filter(
                                (nic) => nic.network_id === network.id,
                              );

                              return (
                                <Table.Tr key={vm.id}>
                                  <Table.Td>
                                    <Button
                                      variant="subtle"
                                      size="compact-xs"
                                      color="nexBlue"
                                      px={4}
                                      onClick={() =>
                                        onNavigate("vms", {
                                          drawer: vm.id,
                                          drawerKind: "vm",
                                          cluster: vm.cluster_id,
                                        })
                                      }
                                    >
                                      {vm.name}
                                    </Button>
                                  </Table.Td>
                                  <Table.Td>
                                    <StatusBadge status={stateKey} label={stateText} size="xs" />
                                  </Table.Td>
                                  <Table.Td>
                                    <Text size="xs">{vmHost?.hostname || vm.host_id || "-"}</Text>
                                  </Table.Td>
                                  <Table.Td>
                                    <Stack gap={2}>
                                      {matchingNics.map((nic, idx) => (
                                        <Text key={`${nic.mac || idx}`} size="11px" ff="monospace" c="dimmed">
                                          {nic.model || "virtio"}
                                          {nic.mac ? ` · ${nic.mac}` : ""}
                                          {nic.mtu ? ` · MTU ${nic.mtu}` : ""}
                                        </Text>
                                      ))}
                                    </Stack>
                                  </Table.Td>
                                </Table.Tr>
                              );
                            })}
                          </Table.Tbody>
                        </Table>
                      </Table.ScrollContainer>
                    </Card>
                  )}
                </Stack>

                <Divider />

                {/* Attached Applications */}
                <Stack gap="xs">
                  <Group justify="space-between" align="center">
                    <Group gap="xs">
                      <IconApplication size={16} />
                      <Text size="sm" fw={600}>
                        Applications
                      </Text>
                      <Badge size="xs" variant="light" color="nexBlue">
                        {attachedApps.length}
                      </Badge>
                    </Group>
                    {appsReportStale && (
                      <Badge size="xs" variant="light" color="orange">
                        Report stale
                      </Badge>
                    )}
                  </Group>

                  {!canReadApps ? (
                    <Text size="xs" c="dimmed">
                      Viewing attached applications requires <Code fz="xs">app.read</Code> permission on this cluster.
                    </Text>
                  ) : attachedApps.length === 0 ? (
                    <EmptyOrStaleState
                      variant="empty"
                      compact
                      title="No applications attached"
                      description="Applications configured on this network will appear here."
                    />
                  ) : (
                    <Card className="nex-card" padding={0}>
                      <Table.ScrollContainer minWidth={480}>
                        <Table className="nex-table" verticalSpacing="sm" horizontalSpacing="md">
                          <Table.Thead>
                            <Table.Tr>
                              <Table.Th>Application</Table.Th>
                              <Table.Th>State</Table.Th>
                              <Table.Th>Attachment</Table.Th>
                            </Table.Tr>
                          </Table.Thead>
                          <Table.Tbody>
                            {attachedApps.map((app) => {
                              const appId = app.application.id;
                              const appName = app.application.settings.name;
                              const isPrimary =
                                app.application.settings.primary_network === network.id;
                              const cfgAttachments = (
                                app.application.settings.networks || []
                              ).filter((an) => an.network_id === network.id);
                              const observedNet = (app.networks || []).find(
                                (an) => an.network_id === network.id,
                              );
                              const stateKey = appsReportStale || unavailable ? "unknown" : app.state;

                              return (
                                <Table.Tr key={appId}>
                                  <Table.Td>
                                    <Group gap={6} wrap="nowrap">
                                      <Button
                                        variant="subtle"
                                        size="compact-xs"
                                        color="nexBlue"
                                        px={4}
                                        onClick={() =>
                                          onNavigate("apps", {
                                            drawer: appId,
                                            drawerKind: "app",
                                            cluster: network.cluster_id,
                                          })
                                        }
                                      >
                                        {appName}
                                      </Button>
                                      {isPrimary && (
                                        <Badge size="xs" variant="light" color="nexBlue">
                                          Primary
                                        </Badge>
                                      )}
                                    </Group>
                                  </Table.Td>
                                  <Table.Td>
                                    <StatusBadge status={stateKey} size="xs" />
                                  </Table.Td>
                                  <Table.Td>
                                    <Stack gap={2}>
                                      {cfgAttachments.map((att, idx) => (
                                        <Text key={`${att.service}-${idx}`} size="11px" c="dimmed">
                                          {att.service} ·{" "}
                                          {att.mode === "dhcp"
                                            ? "DHCP"
                                            : att.address || "Static"}
                                          {att.gateway && !att.no_gateway
                                            ? ` via ${att.gateway}`
                                            : ""}
                                        </Text>
                                      ))}
                                      {observedNet?.address && (
                                        <Text size="11px" ff="monospace" c="dimmed">
                                          Observed: {observedNet.address}
                                        </Text>
                                      )}
                                    </Stack>
                                  </Table.Td>
                                </Table.Tr>
                              );
                            })}
                          </Table.Tbody>
                        </Table>
                      </Table.ScrollContainer>
                    </Card>
                  )}
                </Stack>
              </Stack>
            </Tabs.Panel>
          </Tabs>
        </Stack>
      )}
    </ResizableDrawer>
  );
}
