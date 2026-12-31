// SPDX-License-Identifier: AGPL-3.0-only
// Modal to create a custom encrypted Docker Swarm overlay network on a cluster master.
// Reused inline inside AppInstallModal and on the top-level NetworksPage.
import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  Accordion,
  ActionIcon,
  Button,
  Group,
  Modal,
  NumberInput,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Text,
  TextInput,
} from "@mantine/core";
import { IconDelete, IconNetworks, IconPlus } from "../../../icons";
import { InlineAlert } from "../..";
import {
  appsReportBlock,
  appsBase,
  errorText,
  sendApps,
  waitForAppsOperation,
  type AppsReport,
  type AppSwarmNetwork,
} from "../../../apps-model";
import type { ShellContext } from "../../../shell-types";

type KeyValueRow = { key: string; value: string };

const SWARM_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const RESERVED_NAMES = new Set([
  "default",
  "host",
  "lan",
  "bridge",
  "none",
  "ingress",
  "docker_gwbridge",
  "nex-apps",
]);

function validateSwarmName(raw: string): string {
  const name = raw.trim();
  if (!name) return "";
  if (!SWARM_NAME_RE.test(name)) {
    return "Use 1–63 lowercase letters, digits, hyphens, or underscores, starting with a letter or digit.";
  }
  if (
    RESERVED_NAMES.has(name) ||
    name.startsWith("nex-") ||
    name.startsWith("nex_") ||
    name.startsWith("docker_")
  ) {
    return "This name or prefix is reserved by Nex or Docker.";
  }
  return "";
}

export function SwarmNetworkCreateModal({
  opened,
  clusterID: fixedClusterID,
  clusterOptions,
  ctx,
  onClose,
  onCreated,
}: {
  opened: boolean;
  clusterID: string;
  clusterOptions?: { value: string; label: string }[];
  ctx: ShellContext;
  onClose: () => void;
  onCreated: (network: AppSwarmNetwork, clusterID: string, preCreateGeneration: number) => void;
}) {
  const [selectedClusterID, setSelectedClusterID] = useState(fixedClusterID);
  const [name, setName] = useState("");
  const [internal, setInternal] = useState(false);
  const [attachable, setAttachable] = useState(false);
  const [mtu, setMtu] = useState<string | number>("");
  const [subnet, setSubnet] = useState("");
  const [gateway, setGateway] = useState("");
  const [ipRange, setIpRange] = useState("");
  const [labelRows, setLabelRows] = useState<KeyValueRow[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const prevOpenedRef = useRef(false);
  // Keep a stable proposed UUID and generation per modal opening so retrying after a lost HTTP
  // reply produces the identical payload signature and replays the same request_id safely.
  const proposedIDRef = useRef("");
  const pinnedGenerationRef = useRef<{ clusterID: string; generation: number } | null>(null);
  const forceRefreshRef = useRef(false);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const justOpened = opened && !prevOpenedRef.current;
    prevOpenedRef.current = opened;
    if (!opened) {
      abortRef.current?.abort();
      abortRef.current = null;
      return;
    }
    if (!justOpened) return;
    proposedIDRef.current = crypto.randomUUID();
    pinnedGenerationRef.current = null;
    forceRefreshRef.current = false;
    const initialCluster = fixedClusterID || clusterOptions?.[0]?.value || "";
    setSelectedClusterID(initialCluster);
    setName("");
    setInternal(false);
    setAttachable(false);
    setMtu("");
    setSubnet("");
    setGateway("");
    setIpRange("");
    setLabelRows([]);
    setBusy(false);
    setError("");
    if (initialCluster) {
      const existing = ctx.apps?.reports[initialCluster];
      if (!existing || appsReportBlock(existing, false)) {
        void ctx.apps?.refresh(initialCluster);
      }
    }
  }, [opened, fixedClusterID, clusterOptions, ctx.apps]);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
      abortRef.current = null;
    };
  }, []);

  const targetClusterID = fixedClusterID || selectedClusterID;
  const report = targetClusterID ? ctx.apps?.reports[targetClusterID] : undefined;
  const nameError = validateSwarmName(name);
  const cleanName = name.trim();

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!targetClusterID) {
      setError("Choose a cluster first.");
      return;
    }
    if (!cleanName || nameError) {
      setError(nameError || "Enter a valid network name.");
      return;
    }

    const cleanSubnet = subnet.trim();
    const labels: Record<string, string> = {};
    for (const row of labelRows) {
      const k = row.key.trim();
      const v = row.value.trim();
      if (!k && !v) continue;
      if (!k) {
        setError("Each label needs a key.");
        return;
      }
      if (Object.prototype.hasOwnProperty.call(labels, k)) {
        setError(`Duplicate label key "${k}". Remove or rename the duplicate row.`);
        return;
      }
      labels[k] = v;
    }

    if (!proposedIDRef.current) {
      proposedIDRef.current = crypto.randomUUID();
    }
    const mtuNum = typeof mtu === "number" ? mtu : Number(mtu) || 0;
    const payload: AppSwarmNetwork = {
      id: proposedIDRef.current,
      name: cleanName,
      ...(internal ? { internal: true } : {}),
      ...(attachable ? { attachable: true } : {}),
      ...(mtuNum > 0 ? { mtu: mtuNum } : {}),
      ...(cleanSubnet ? { subnet: cleanSubnet } : {}),
      ...(cleanSubnet && gateway.trim() ? { gateway: gateway.trim() } : {}),
      ...(cleanSubnet && ipRange.trim() ? { ip_range: ipRange.trim() } : {}),
      ...(Object.keys(labels).length > 0 ? { labels } : {}),
    };

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setBusy(true);
    setError("");
    try {
      let currentReport = report;
      if (!currentReport || appsReportBlock(currentReport, false) || forceRefreshRef.current) {
        forceRefreshRef.current = false;
        const refreshed = await ctx.apps?.refresh(targetClusterID);
        if (controller.signal.aborted) return;
        currentReport = refreshed?.[targetClusterID];
        if (!currentReport) {
          currentReport = await ctx.api<AppsReport>(appsBase(targetClusterID));
          if (controller.signal.aborted) return;
        }
      }
      if (currentReport?.unobserved) throw new Error(appsReportBlock(currentReport, false));
      if (!currentReport || currentReport.stale) {
        throw new Error(
          "Could not load a fresh applications report from the cluster master. Refresh and try again."
        );
      }
      if (
        !pinnedGenerationRef.current ||
        pinnedGenerationRef.current.clusterID !== targetClusterID
      ) {
        pinnedGenerationRef.current = {
          clusterID: targetClusterID,
          generation: currentReport.generation,
        };
      }
      const opID = await sendApps(
        ctx.api,
        `${appsBase(targetClusterID)}/swarm-networks`,
        "POST",
        {
          expected_generation: pinnedGenerationRef.current.generation,
          ...payload,
        }
      );
      const settled = await waitForAppsOperation(ctx.api, opID, {
        signal: controller.signal,
        failMessage: "Creating the app network failed.",
        timeoutMessage:
          "Timed out waiting for the cluster master to finish creating the app network. Check Activity & Tasks before retrying.",
      });
      if (!settled || controller.signal.aborted) return;
      const preCreateGen = pinnedGenerationRef.current.generation;
      await ctx.apps?.refresh(targetClusterID);
      if (controller.signal.aborted) return;
      ctx.apps?.soon();
      onCreated(payload, targetClusterID, preCreateGen);
      onClose();
    } catch (err) {
      if (controller.signal.aborted) return;
      const msg = errorText(err);
      // If Core explicitly rejected our pinned generation, release it and force a fresh report on retry.
      if (/changed|generation/i.test(msg)) {
        pinnedGenerationRef.current = null;
        forceRefreshRef.current = true;
      }
      setError(msg);
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
      }
      if (!controller.signal.aborted) {
        setBusy(false);
      }
    }
  }

  return (
    <Modal
      opened={opened}
      onClose={busy ? () => {} : onClose}
      centered
      title={
        <Group gap="xs" wrap="nowrap">
          <IconNetworks size={18} />
          <Text fw={700} size="sm">
            Create app network
          </Text>
        </Group>
      }
      size="lg"
      zIndex={400}
    >
      <form onSubmit={(e) => void handleSubmit(e)}>
        <Stack gap="sm">
          {error && <InlineAlert tone="error">{error}</InlineAlert>}

          {!fixedClusterID && clusterOptions && clusterOptions.length > 0 && (
            <Select
              label="Cluster"
              size="xs"
              required
              data={clusterOptions}
              value={selectedClusterID}
              onChange={(v) => {
                if (v) {
                  setSelectedClusterID(v);
                  pinnedGenerationRef.current = null;
                }
              }}
            />
          )}

          <TextInput
            label="Network name"
            description="Lowercase letters, digits, hyphens, or underscores (e.g. media-net, backend)."
            placeholder="media-net"
            size="xs"
            required
            value={name}
            onChange={(e) => setName(e.currentTarget.value)}
            error={nameError || undefined}
            data-autofocus
          />

          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
            <Switch
              size="xs"
              label="Internal (isolated)"
              description="Blocks external/internet egress when containers only use internal app networks."
              checked={internal}
              onChange={(e) => setInternal(e.currentTarget.checked)}
            />
            <Switch
              size="xs"
              label="Attachable"
              description="Allow standalone containers to attach manually."
              checked={attachable}
              onChange={(e) => setAttachable(e.currentTarget.checked)}
            />
          </SimpleGrid>

          <Accordion variant="contained" radius="md">
            <Accordion.Item value="ipam">
              <Accordion.Control>
                <Text size="xs" fw={600}>
                  IPv4 IPAM &amp; MTU (optional)
                </Text>
              </Accordion.Control>
              <Accordion.Panel>
                <Stack gap="xs">
                  <Text size="xs" c="dimmed">
                    Leave blank for automatic allocation from 172.31.0.0/16 and default
                    overlay MTU (1450).
                  </Text>
                  <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="xs">
                    <TextInput
                      label="IPv4 subnet (CIDR)"
                      placeholder="10.50.0.0/24"
                      size="xs"
                      value={subnet}
                      onChange={(e) => setSubnet(e.currentTarget.value)}
                    />
                    <TextInput
                      label="IPv4 gateway"
                      placeholder="10.50.0.1"
                      size="xs"
                      disabled={!subnet.trim()}
                      value={gateway}
                      onChange={(e) => setGateway(e.currentTarget.value)}
                    />
                    <TextInput
                      label="IPv4 allocation IP range (CIDR)"
                      placeholder="10.50.0.128/25"
                      size="xs"
                      disabled={!subnet.trim()}
                      value={ipRange}
                      onChange={(e) => setIpRange(e.currentTarget.value)}
                    />
                    <NumberInput
                      label="Overlay MTU"
                      placeholder="1450 (default)"
                      size="xs"
                      min={576}
                      max={9216}
                      value={mtu}
                      onChange={setMtu}
                    />
                  </SimpleGrid>
                </Stack>
              </Accordion.Panel>
            </Accordion.Item>

            <Accordion.Item value="labels">
              <Accordion.Control>
                <Text size="xs" fw={600}>
                  Docker network labels (optional)
                </Text>
              </Accordion.Control>
              <Accordion.Panel>
                <Stack gap={6}>
                  <Group justify="space-between" align="center" wrap="nowrap" gap="sm">
                    <Text size="xs" c="dimmed" style={{ flex: 1 }}>
                      Metadata labels attached to the Swarm overlay (com.docker.* and nex.* are
                      reserved).
                    </Text>
                    <Button
                      size="compact-xs"
                      variant="subtle"
                      disabled={labelRows.length >= 16}
                      leftSection={<IconPlus size={12} />}
                      onClick={() => setLabelRows((rows) => [...rows, { key: "", value: "" }])}
                    >
                      Add label
                    </Button>
                  </Group>
                  {labelRows.map((row, idx) => (
                    <Group key={idx} gap="xs" wrap="nowrap">
                      <TextInput
                        size="xs"
                        aria-label={`Network label key ${idx + 1}`}
                        style={{ flex: 1 }}
                        placeholder="Key (e.g. env)"
                        value={row.key}
                        onChange={(e) => {
                          const key = e.currentTarget.value;
                          setLabelRows((rows) =>
                            rows.map((r, i) => (i === idx ? { ...r, key } : r))
                          );
                        }}
                      />
                      <TextInput
                        size="xs"
                        aria-label={`Network label value ${idx + 1}`}
                        style={{ flex: 1 }}
                        placeholder="Value (e.g. production)"
                        value={row.value}
                        onChange={(e) => {
                          const value = e.currentTarget.value;
                          setLabelRows((rows) =>
                            rows.map((r, i) => (i === idx ? { ...r, value } : r))
                          );
                        }}
                      />
                      <ActionIcon
                        size="input-xs"
                        variant="subtle"
                        color="red"
                        aria-label={`Remove network label ${idx + 1}`}
                        onClick={() => setLabelRows((rows) => rows.filter((_, i) => i !== idx))}
                      >
                        <IconDelete size={14} />
                      </ActionIcon>
                    </Group>
                  ))}
                </Stack>
              </Accordion.Panel>
            </Accordion.Item>
          </Accordion>

          <Group justify="flex-end" gap="xs" mt="xs">
            <Button size="xs" variant="default" disabled={busy} onClick={onClose}>
              Cancel
            </Button>
            <Button
              size="xs"
              color="nexBlue"
              type="submit"
              loading={busy}
              disabled={!cleanName || Boolean(nameError) || !targetClusterID}
            >
              Create app network
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}
