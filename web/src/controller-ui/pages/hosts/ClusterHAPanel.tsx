// SPDX-License-Identifier: AGPL-3.0-only
// Cluster High Availability panel:
// Live HA state (GET clusters/:id/ha), enable/disable toggle, policy CRUD wizard (PUT clusters/:id/ha),
// VM assignments, pending restart approvals (POST clusters/:id/ha/approvals/:id), activity, and balancing.
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import {
  ActionIcon,
  Alert,
  Badge,
  Box,
  Button,
  Card,
  Checkbox,
  Group,
  Menu,
  Modal,
  NumberInput,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Table,
  Tabs,
  Text,
  Tooltip,
} from "@mantine/core";
import {
  IconArrowDown,
  IconArrowUp,
  IconCheck,
  IconClose,
  IconCopy,
  IconDefault,
  IconDelete,
  IconEdit,
  IconMoreVertical,
  IconNotStarted,
  IconPlus,
  IconProtected,
  IconRefresh,
  IconUnknown,
} from "../../../icons";
import { EmptyOrStaleState, InlineAlert, StatusBadge, type ToastMessage } from "../..";
import { allows, clusterPlace, refusal } from "../../../access";
import type { AppForm, AppsReport } from "../../../apps-model";
import {
  actionLabels,
  appliesTo,
  assignVMs,
  canonical,
  duplicatePolicy,
  movePolicy,
  newPolicy,
  policySaveOutcome,
  removePolicy,
  sourceLabels,
  triggerChip,
  triggerLabel,
  withPolicy,
  type ClusterHA,
  type HAApproval,
  type HABalancing,
  type HAPolicy,
  type HAReport,
} from "../../../ha-policy";
import { heldRequestID, relativeTime } from "../../../labels";
import type { ShellContext } from "../../../shell-types";
import type { Cluster, Host, Operation } from "../../../types";
import { vmStateLabel } from "../../../vm-state";
import { naturalCompare } from "../workloads/workloads-model";
import {
  APP_HARDWARE_CAPABILITY,
  HAPolicyWizardModal,
  type HardwareApplication,
} from "./HAPolicyWizardModal";

const METRIC_LABELS: Record<string, string> = {
  cpu: "CPU",
  memory: "Memory",
  network: "Network",
};

const BALANCING_MODES: Record<string, string> = {
  off: "Off",
  suggest: "Suggest moves for approval",
  auto: "Move automatically",
};

const NO_BALANCING: HABalancing = {
  mode: "off",
  metric: "cpu",
  threshold_percent: 80,
  sustain_minutes: 10,
};

export function balancingIssue(b: HABalancing): string {
  if (!Number.isInteger(b.threshold_percent) || b.threshold_percent < 50 || b.threshold_percent > 100) {
    return "The threshold is 50 to 100 percent.";
  }
  if (!Number.isInteger(b.sustain_minutes) || b.sustain_minutes < 1 || b.sustain_minutes > 1440) {
    return "Sustain for 1 to 1440 minutes.";
  }
  return "";
}

export function approvalActionLabel(action: string): string {
  return action === "return" ? "Move back to its original host" : actionLabels[action] ?? action;
}

type PendingOp = { id: string; done: (report: HAReport) => boolean };

type ConfirmAction = {
  title: string;
  text: string;
  label: string;
  danger?: boolean;
  run: () => void;
};

export type ClusterHAPanelProps = {
  ctx: ShellContext;
  cluster: Cluster;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
};

export function ClusterHAPanel({ ctx, cluster, onNotify }: ClusterHAPanelProps) {
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  const place = clusterPlace(ctx.data, cluster.id);
  const canRead = allows(ctx.access, "config.read", place);
  const configureRefusal = allows(ctx.access, "cluster.configure", place)
    ? ""
    : refusal("change high availability");
  const approveRefusal = allows(ctx.access, "ha.approve", place)
    ? ""
    : refusal("decide HA approvals");
  const canReadApps = allows(ctx.access, "app.read", place);

  const hosts = useMemo(
    () => ctx.data.hosts.filter((h) => h.cluster_id === cluster.id && !h.revoked),
    [ctx.data.hosts, cluster.id],
  );
  const vms = useMemo(
    () => ctx.data.vms.filter((v) => v.cluster_id === cluster.id),
    [ctx.data.vms, cluster.id],
  );
  const master: Host | undefined = useMemo(
    () => ctx.data.hosts.find((h) => h.id === cluster.master_host_id),
    [ctx.data.hosts, cluster.master_host_id],
  );

  const [report, setReport] = useState<HAReport | null>(null);
  const [loadError, setLoadError] = useState("");
  const [loading, setLoading] = useState(false);
  const [subTab, setSubTab] = useState<string>("policies");
  const [pending, setPending] = useState<PendingOp | null>(null);
  const [attention, setAttention] = useState<PendingOp | null>(null);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState("");

  const [applications, setApplications] = useState<HardwareApplication[]>([]);
  const [applicationsError, setApplicationsError] = useState("");

  const [wizard, setWizard] = useState<{ policy: HAPolicy; isNew: boolean } | null>(null);
  const [confirmAction, setConfirmAction] = useState<ConfirmAction | null>(null);
  const [assignModalVMs, setAssignModalVMs] = useState<string[] | null>(null);
  const [assignTargetPolicyID, setAssignTargetPolicyID] = useState("");
  const [selectedVMIDs, setSelectedVMIDs] = useState<string[]>([]);
  const [balancing, setBalancing] = useState<HABalancing>(NO_BALANCING);

  // Approval decision confirmation modal state (exact confirmation + powered-off attestation for restart-elsewhere)
  const [approvalModal, setApprovalModal] = useState<{
    approval: HAApproval;
    approve: boolean;
  } | null>(null);
  const [approvalPowerOffAck, setApprovalPowerOffAck] = useState(false);
  const [approvalBusy, setApprovalBusy] = useState(false);
  const approvalModalWasOpen = useRef(false);

  const settingRequest = useRef<{
    request_id: string;
    ha: ClusterHA;
    expected: ClusterHA | null;
  } | null>(null);
  const held = useRef({ id: "", signature: "" });

  const base = `clusters/${encodeURIComponent(cluster.id)}`;

  const loadHA = useCallback(
    async (stillCurrent: () => boolean = () => true) => {
      if (!canRead) return undefined;
      try {
        const next = await apiRef.current<HAReport>(`${base}/ha`);
        if (!stillCurrent()) return undefined;
        setReport(next);
        setLoadError("");
        return next;
      } catch (err) {
        if (stillCurrent()) {
          setLoadError(err instanceof Error ? err.message : String(err));
        }
        return undefined;
      }
    },
    [base, canRead],
  );

  // Initial & cluster-change load
  useEffect(() => {
    setPending(null);
    setAttention(null);
    setSaved(false);
    setError("");
    settingRequest.current = null;
    held.current = { id: "", signature: "" };
    if (!canRead) {
      setReport(null);
      setLoadError("");
      return;
    }
    let active = true;
    setLoading(true);
    void loadHA(() => active).finally(() => {
      if (active) setLoading(false);
    });
    return () => {
      active = false;
    };
  }, [cluster.id, canRead, loadHA]);

  // Optional app hardware discovery for the wizard
  useEffect(() => {
    if (!canReadApps) return;
    let disposed = false;
    setApplications([]);
    setApplicationsError("");
    void (async () => {
      try {
        const appsReport = await apiRef.current<AppsReport>(`${base}/apps`);
        if (disposed) return;
        if (appsReport.stale) {
          throw new Error(
            "Application details are out of date. Saved mappings are kept; refresh before adding services.",
          );
        }
        const detailed = await Promise.all(
          (appsReport.applications || []).map(async ({ application: a }) => {
            const form = await apiRef.current<AppForm>(`${base}/apps/describe`, "POST", {
              application_id: a.id,
            });
            return {
              id: a.id,
              name: a.settings.name,
              services: form.services,
              hardware: a.settings.hardware,
            };
          }),
        );
        if (!disposed) setApplications(detailed);
      } catch (err) {
        if (!disposed) {
          setApplicationsError(err instanceof Error ? err.message : String(err));
        }
      }
    })();
    return () => {
      disposed = true;
    };
  }, [base, canReadApps]);

  // Sync balancing form when master reports a balancing update (only when not editing or on report change)
  const reportedBalancingKey = canonical(report?.ha?.balancing ?? NO_BALANCING);
  useEffect(() => {
    setBalancing(report?.ha?.balancing ?? NO_BALANCING);
  }, [reportedBalancingKey]);

  // Guard approval modal reset with wasOpenedRef so SSE refreshes never clear operator attestation.
  useEffect(() => {
    const opened = Boolean(approvalModal);
    const justOpened = opened && !approvalModalWasOpen.current;
    approvalModalWasOpen.current = opened;
    if (justOpened) {
      setApprovalPowerOffAck(false);
    }
  }, [approvalModal]);

  // Poll pending operation and HA report until master applies it or task terminates.
  useEffect(() => {
    if (!pending) return;
    let ticksSinceSuccess = 0;
    let active = true;
    const request = settingRequest.current;
    const current = () => active && settingRequest.current === request;

    const timer = window.setInterval(async () => {
      const op = (await apiRef.current<Operation[]>("operations").catch(() => [])).find(
        (o) => o.id === pending.id,
      );
      if (!current()) return;
      const next = await loadHA(current);
      if (!current()) return;
      if (next?.authoritative && pending.done(next)) {
        held.current = { id: "", signature: "" };
        settingRequest.current = null;
        setAttention(null);
        setPending(null);
        setSaved(true);
        return;
      }
      if (!op || !["succeeded", "failed", "needs_attention"].includes(op.status)) return;
      if (
        settingRequest.current &&
        policySaveOutcome(next, settingRequest.current.ha, op.status) === "different"
      ) {
        held.current = { id: "", signature: "" };
        settingRequest.current = null;
        setPending(null);
        setError(
          "The change finished, but the cluster now shows a different setting. Check it before editing again.",
        );
        return;
      }
      if (op.status === "succeeded" && (settingRequest.current || ++ticksSinceSuccess < 20)) return;
      if (op.status === "needs_attention" && settingRequest.current) {
        setError(op.error || "This change needs attention. It is kept here so you can check it.");
        setAttention(pending);
        setPending(null);
        return;
      }
      held.current = { id: "", signature: "" };
      settingRequest.current = null;
      if (op.status === "succeeded") setSaved(true);
      else setError(op.error || "The cluster master could not apply the change.");
      setPending(null);
    }, 3000);

    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [pending, loadHA]);

  const known = Boolean(report?.authoritative);
  const ha: ClusterHA = report?.ha ?? { enabled: false };
  const policies = ha.policies ?? [];
  const waiting = !known || Boolean(pending) || Boolean(settingRequest.current) || ctx.unavailable;
  const locked = waiting || Boolean(configureRefusal);
  const lockedWhy = configureRefusal
    ? configureRefusal
    : ctx.unavailable
      ? "Controller inventory is unavailable."
      : !known
        ? "Cluster master is not connected."
        : pending
          ? "Waiting for the cluster master to apply the current change."
          : settingRequest.current
            ? "Finish or clear the earlier HA change before editing."
            : "";
  const assignWhy = lockedWhy || (policies.length === 0 ? "Create an HA policy first." : "");
  const refusals = report?.refusals ?? {};
  const approvals = report?.approvals ?? [];
  const events = report?.events ?? [];

  const hostName = (id?: string) => (id ? hosts.find((h) => h.id === id)?.hostname ?? id : "");
  const vmName = (id: string) => vms.find((v) => v.id === id)?.name ?? id;
  const policyName = (id?: string) => (id ? policies.find((p) => p.id === id)?.name ?? id : "");
  const statusOf = (id: string) => report?.status?.find((s) => s.vm_id === id);
  const chosenVMs = selectedVMIDs.filter((id) => vms.some((v) => v.id === id));

  const submitHA = async (next: ClusterHA) => {
    setError("");
    setSaved(false);
    if (settingRequest.current && canonical(settingRequest.current.ha) !== canonical(next)) {
      throw new Error(
        "An earlier change may not have been saved. Retry it before making another change.",
      );
    }
    if (!settingRequest.current) {
      settingRequest.current = {
        request_id: heldRequestID(held.current, `${canonical(report?.ha)}\n${canonical(next)}`),
        ha: next,
        expected: report?.ha ?? null,
      };
    }
    let operation: Operation;
    try {
      operation = await apiRef.current<Operation>(`${base}/ha`, "PUT", settingRequest.current);
    } catch (err) {
      const status = (err as { status?: number } | null)?.status;
      if (status && [400, 401, 403, 404, 409, 422].includes(status)) {
        settingRequest.current = null;
        held.current = { id: "", signature: "" };
      }
      throw err;
    }
    onNotify("High availability change requested.", {
      tone: "info",
      operationID: operation.id,
    });
    setPending({ id: operation.id, done: (r) => canonical(r.ha) === canonical(next) });
  };

  const changeHA = (next: ClusterHA) => {
    void submitHA(next).catch((err) => {
      setError(err instanceof Error ? err.message : String(err));
    });
  };

  const reconcileAttention = async () => {
    const request = settingRequest.current;
    if (!attention || !request) return;
    const op = (await apiRef.current<Operation[]>("operations").catch(() => [])).find(
      (o) => o.id === attention.id,
    );
    const next = await loadHA();
    if (settingRequest.current !== request) return;
    const outcome = policySaveOutcome(next, request.ha, op?.status);
    if (op?.status !== "needs_attention" || outcome === "waiting") {
      setError(
        "The cluster has not finished this change yet. Try again shortly.",
      );
      return;
    }
    const confirmed = outcome === "confirmed";
    held.current = { id: "", signature: "" };
    settingRequest.current = null;
    setAttention(null);
    setSaved(confirmed);
    setError(
      confirmed
        ? ""
        : "The change was cleared. Check the current setting before making a new change.",
    );
  };

  const submitApprovalDecision = async (approval: HAApproval, approve: boolean) => {
    if (approvalBusy) return;
    setApprovalBusy(true);
    setError("");
    setSaved(false);
    try {
      const operation = await apiRef.current<Operation>(
        `${base}/ha/approvals/${encodeURIComponent(approval.id)}`,
        "POST",
        {
          request_id: heldRequestID(held.current, `${approval.id}/${approve}`),
          approve,
        },
      );
      held.current = { id: "", signature: "" };
      setApprovalModal(null);
      onNotify(
        approve
          ? "Approval sent."
          : "Dismissal sent.",
        { tone: "info", operationID: operation.id },
      );
      setPending({
        id: operation.id,
        done: (r) => !r.approvals?.some((x) => x.id === approval.id),
      });
    } catch (err) {
      const status = (err as Error & { status?: number })?.status;
      if (status && status < 500 && status !== 408) {
        held.current = { id: "", signature: "" };
      }
      setError(err instanceof Error ? err.message : String(err));
      setApprovalModal(null);
    } finally {
      setApprovalBusy(false);
    }
  };

  const bulkAssign = (policyID: string | null) => {
    const targets = assignModalVMs ?? chosenVMs;
    setAssignModalVMs(null);
    setSelectedVMIDs([]);
    changeHA(assignVMs(ha, targets, policyID));
  };

  const handleBalancingSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!locked && balancingChanged && !balancingErr) {
      changeHA({ ...ha, balancing });
    }
  };

  const balancingChanged = canonical(balancing) !== canonical(ha.balancing ?? NO_BALANCING);
  const balancingErr = balancingIssue(balancing);

  if (!canRead) {
    return (
      <EmptyOrStaleState
        variant="empty"
        compact
        title="High availability unavailable"
        description={refusal("read cluster high availability configuration")}
      />
    );
  }

  return (
    <Stack gap="md">
      {/* Header & HA master switch card */}
      <Card className="nex-card" padding="md" radius="md">
        <Group justify="space-between" align="center" wrap="wrap" gap="sm">
          <Group gap="xs" wrap="wrap">
            {!known ? <IconUnknown size={16} /> : ha.enabled ? <IconProtected size={16} /> : <IconNotStarted size={16} />}
            <Text size="sm" fw={700}>
              High availability
            </Text>
            <StatusBadge
              size="xs"
              status={!known ? "unknown" : ha.enabled ? "enabled" : "stopped"}
              label={!known ? "Unknown" : ha.enabled ? "On" : "Off"}
            />
            {approvals.length > 0 && (
              <Badge size="xs" variant="light" color="orange" radius="sm">
                {approvals.length} pending {approvals.length === 1 ? "approval" : "approvals"}
              </Badge>
            )}
          </Group>

          <Group gap="sm" align="center" wrap="wrap">
            {known && (
              <Tooltip label={configureRefusal || undefined} disabled={!configureRefusal}>
                <div>
                  <Switch
                    size="xs"
                    color="nexBlue"
                    label="HA enabled"
                    checked={ha.enabled}
                    disabled={locked}
                    onChange={(event) => {
                      if (event.currentTarget.checked) {
                        changeHA({ ...ha, enabled: true });
                      } else {
                        setConfirmAction({
                          title: "Turn off high availability?",
                          text: "Checks and automatic actions stop and no VM is restarted when a host fails. Policies are kept.",
                          label: "Turn off",
                          danger: true,
                          run: () => changeHA({ ...ha, enabled: false }),
                        });
                      }
                    }}
                  />
                </div>
              </Tooltip>
            )}

            <Button
              size="compact-xs"
              variant="default"
              leftSection={<IconRefresh size={14} />}
              loading={loading}
              onClick={() => void loadHA()}
            >
              Refresh
            </Button>
          </Group>
        </Group>

        <Text size="xs" mt="xs" c="dimmed">
          Continuity policies, approvals, and balancing rules live on the cluster master. Core
          executes all checks and recovery actions without needing Nex Controller online.
        </Text>
      </Card>

      {/* Live status & error banners */}
      {pending && (
        <InlineAlert tone="info" role="status">
          <Text size="xs">Waiting for the cluster master to apply the change…</Text>
        </InlineAlert>
      )}

      {saved && !pending && !error && (
        <InlineAlert tone="ok" role="status">
          <Text size="xs">Saved. The cluster master applied the change.</Text>
        </InlineAlert>
      )}

      {applicationsError && (
        <InlineAlert tone="warn" role="status">
          <Text size="xs">
            Application service discovery unavailable: {applicationsError} Saved mappings remain
            editable.
          </Text>
        </InlineAlert>
      )}

      {configureRefusal && (
        <Alert color="gray" variant="light" radius="md" role="status">
          <Text size="xs">{configureRefusal}</Text>
        </Alert>
      )}

      {error && (
        <InlineAlert tone="error">
          <Text size="xs">{error}</Text>
        </InlineAlert>
      )}

      {settingRequest.current && !pending && (
        <InlineAlert tone="warn" role="status">
          <Group justify="space-between" align="center" wrap="wrap" gap="xs">
            <Text size="xs">
              {attention
                ? "This change needs attention. Check the current setting and clear the change; this does not retry it."
                : "This change may not have been saved."}
            </Text>
            <Button
              size="compact-xs"
              color="orange"
              variant="light"
              disabled={ctx.unavailable}
              onClick={() =>
                attention
                  ? void reconcileAttention()
                  : changeHA(settingRequest.current!.ha)
              }
            >
              {attention ? "Check and clear" : "Retry change"}
            </Button>
          </Group>
        </InlineAlert>
      )}

      {loadError && (
        <InlineAlert tone="error">
          <Text size="xs">The cluster master could not be asked for its setting: {loadError}</Text>
        </InlineAlert>
      )}

      {!report && !loadError && (
        <EmptyOrStaleState
          variant="loading"
          compact
          title="Asking the cluster master for its HA setting…"
        />
      )}

      {report && !known && (
        <EmptyOrStaleState
          variant="stale"
          compact
          title="Cluster master is not connected"
          description="The cluster master is not connected, so the high availability setting is unknown and cannot be changed."
        />
      )}

      {report && (
        <Tabs value={subTab} onChange={(v) => setSubTab(v || "policies")} color="nexBlue" radius="md">
          <Tabs.List mb="md" style={{ overflowX: "auto", flexWrap: "nowrap" }}>
            <Tabs.Tab value="policies" style={{ flexShrink: 0 }}>
              Policies{" "}
              <Badge size="xs" variant="light" color="gray" ml={4}>
                {policies.length}
              </Badge>
            </Tabs.Tab>
            <Tabs.Tab value="vms" style={{ flexShrink: 0 }}>
              VMs{" "}
              <Badge size="xs" variant="light" color="gray" ml={4}>
                {vms.length}
              </Badge>
            </Tabs.Tab>
            <Tabs.Tab value="approvals" style={{ flexShrink: 0 }}>
              Approvals{" "}
              <Badge
                size="xs"
                variant="light"
                color={approvals.length > 0 ? "orange" : "gray"}
                ml={4}
              >
                {approvals.length}
              </Badge>
            </Tabs.Tab>
            <Tabs.Tab value="activity" style={{ flexShrink: 0 }}>
              Activity{" "}
              <Badge size="xs" variant="light" color="gray" ml={4}>
                {events.length}
              </Badge>
            </Tabs.Tab>
            <Tabs.Tab value="balancing" style={{ flexShrink: 0 }}>
              Balancing
            </Tabs.Tab>
          </Tabs.List>

          <Tabs.Panel value="policies">
            {policies.length === 0 ? (
              <Card className="nex-card" padding="md" radius="md">
                <Stack gap="sm" align="flex-start">
                  <Text size="sm" fw={700}>
                    No policies yet
                  </Text>
                  <Text size="xs" c="dimmed">
                    A policy says which VMs it covers, what Nex watches (a host going down, a website
                    failing, a port closing) and what it does about it: notify you, restart the VM,
                    or move it. VMs no policy covers are not restarted by high availability.
                  </Text>
                  <Tooltip label={configureRefusal || undefined} disabled={!configureRefusal}>
                    <Button
                      size="xs"
                      color="nexBlue"
                      leftSection={<IconPlus size={13} />}
                      disabled={locked}
                      onClick={() => setWizard({ policy: newPolicy(), isNew: true })}
                    >
                      Create policy
                    </Button>
                  </Tooltip>
                </Stack>
              </Card>
            ) : (
              <Stack gap="sm">
                <Group justify="flex-end">
                  <Tooltip label={configureRefusal || undefined} disabled={!configureRefusal}>
                    <Button
                      size="xs"
                      color="nexBlue"
                      leftSection={<IconPlus size={13} />}
                      disabled={locked}
                      onClick={() => setWizard({ policy: newPolicy(), isNew: true })}
                    >
                      Create policy
                    </Button>
                  </Tooltip>
                </Group>

                <Card className="nex-card" padding="sm" radius="md">
                  <Table.ScrollContainer minWidth={520}>
                    <Table className="nex-table" verticalSpacing="xs">
                      <Table.Thead>
                        <Table.Tr>
                          <Table.Th>Name</Table.Th>
                          <Table.Th>Applies to</Table.Th>
                          <Table.Th>Triggers</Table.Th>
                          <Table.Th>Return</Table.Th>
                          <Table.Th ta="right">Actions</Table.Th>
                        </Table.Tr>
                      </Table.Thead>
                      <Table.Tbody>
                        {policies.map((p, i) => (
                          <Table.Tr key={p.id}>
                            <Table.Td>
                              <Group gap={6} wrap="wrap">
                                <Text size="xs" fw={600}>
                                  {p.name}
                                </Text>
                                {ha.default_policy_id === p.id && (
                                  <Badge size="xs" variant="light" color="nexBlue" radius="sm">
                                    Default
                                  </Badge>
                                )}
                              </Group>
                            </Table.Td>
                            <Table.Td>
                              <Text size="xs" c="dimmed">
                                {appliesTo(p) ||
                                  (ha.default_policy_id === p.id
                                    ? "Every VM no other policy covers"
                                    : "No VMs")}
                              </Text>
                            </Table.Td>
                            <Table.Td>
                              <Group gap={4} wrap="wrap">
                                {(p.triggers ?? []).map((t) => (
                                  <Badge
                                    key={t.id}
                                    size="xs"
                                    variant="light"
                                    color="gray"
                                    radius="sm"
                                    style={{ textTransform: "none", fontWeight: 500 }}
                                  >
                                    {triggerChip(t)}
                                  </Badge>
                                ))}
                              </Group>
                            </Table.Td>
                            <Table.Td>
                              <Text size="xs" c="dimmed">
                                {p.return.mode === "stay"
                                  ? "Stay"
                                  : p.return.mode === "ask"
                                    ? `Ask after ${p.return.after_minutes} min`
                                    : `Back after ${p.return.after_minutes} min`}
                              </Text>
                            </Table.Td>
                            <Table.Td ta="right">
                              <Menu shadow="md" position="bottom-end" width={180}>
                                <Menu.Target>
                                  <ActionIcon
                                    variant="subtle"
                                    color="gray"
                                    size="sm"
                                    aria-label={`Actions for ${p.name}`}
                                  >
                                    <IconMoreVertical size={14} aria-hidden="true" />
                                  </ActionIcon>
                                </Menu.Target>
                                <Menu.Dropdown>
                                  <Menu.Item
                                    leftSection={<IconEdit size={14} />}
                                    disabled={locked}
                                    onClick={() => setWizard({ policy: p, isNew: false })}
                                  >
                                    Edit
                                  </Menu.Item>
                                  <Menu.Item
                                    leftSection={<IconCopy size={14} />}
                                    disabled={locked}
                                    onClick={() => {
                                      const dup = duplicatePolicy(ha, p.id);
                                      if (dup) setWizard({ policy: dup, isNew: true });
                                    }}
                                  >
                                    Duplicate
                                  </Menu.Item>
                                  <Menu.Item
                                    leftSection={<IconArrowUp size={13} />}
                                    disabled={locked || i === 0}
                                    onClick={() => changeHA(movePolicy(ha, p.id, -1))}
                                  >
                                    Move up
                                  </Menu.Item>
                                  <Menu.Item
                                    leftSection={<IconArrowDown size={13} />}
                                    disabled={locked || i === policies.length - 1}
                                    onClick={() => changeHA(movePolicy(ha, p.id, 1))}
                                  >
                                    Move down
                                  </Menu.Item>
                                  <Menu.Item
                                    leftSection={<IconDefault size={14} />}
                                    disabled={locked || ha.default_policy_id === p.id}
                                    onClick={() => changeHA({ ...ha, default_policy_id: p.id })}
                                  >
                                    Set as default
                                  </Menu.Item>
                                  <Menu.Divider />
                                  <Menu.Item
                                    color="red"
                                    leftSection={<IconDelete size={14} />}
                                    disabled={locked}
                                    onClick={() =>
                                      setConfirmAction({
                                        title: `Delete ${p.name}?`,
                                        text: "VMs it covers fall back to another policy or the default. Nothing is stopped.",
                                        label: "Delete policy",
                                        danger: true,
                                        run: () => changeHA(removePolicy(ha, p.id)),
                                      })
                                    }
                                  >
                                    Delete…
                                  </Menu.Item>
                                </Menu.Dropdown>
                              </Menu>
                            </Table.Td>
                          </Table.Tr>
                        ))}
                      </Table.Tbody>
                    </Table>
                  </Table.ScrollContainer>
                </Card>

                <Text size="xs" c="dimmed">
                  A VM follows the first rule that fits: named directly in a policy, then a matching
                  tag (in the order above), then the default.
                </Text>
              </Stack>
            )}
          </Tabs.Panel>

          <Tabs.Panel value="vms">
            <Stack gap="sm">
              {chosenVMs.length > 0 && (
                <Card className="nex-card" padding="xs" radius="md">
                  <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                    <Text size="xs" fw={600}>
                      {chosenVMs.length} {chosenVMs.length === 1 ? "VM" : "VMs"} selected
                    </Text>
                    <Group gap="xs" wrap="wrap">
                      <Tooltip label={assignWhy || undefined} disabled={!assignWhy}>
                        <span style={{ display: "inline-flex" }}>
                          <Button
                            size="compact-xs"
                            variant="light"
                            color="nexBlue"
                            disabled={locked || policies.length === 0}
                            onClick={() => {
                              setAssignTargetPolicyID(policies[0]?.id ?? "");
                              setAssignModalVMs(chosenVMs);
                            }}
                          >
                            Assign to policy…
                          </Button>
                        </span>
                      </Tooltip>
                      <Tooltip label={lockedWhy || undefined} disabled={!lockedWhy}>
                        <span style={{ display: "inline-flex" }}>
                          <Button
                            size="compact-xs"
                            variant="default"
                            disabled={locked}
                            onClick={() => bulkAssign(null)}
                          >
                            Remove direct assignment
                          </Button>
                        </span>
                      </Tooltip>
                      <Button
                        size="compact-xs"
                        variant="subtle"
                        color="gray"
                        onClick={() => setSelectedVMIDs([])}
                      >
                        Clear
                      </Button>
                    </Group>
                  </Group>
                </Card>
              )}

              {vms.length === 0 ? (
                <EmptyOrStaleState
                  variant="empty"
                  compact
                  title="This cluster has no VMs"
                  description="Create or migrate a virtual machine into this cluster to assign high availability policies and check restart readiness."
                />
              ) : (
                <Card className="nex-card" padding="sm" radius="md">
                  <Table.ScrollContainer minWidth={560}>
                    <Table className="nex-table" verticalSpacing="xs">
                      <Table.Thead>
                        <Table.Tr>
                          <Table.Th w={32}>
                            <Checkbox
                              size="xs"
                              aria-label="Select all VMs"
                              checked={chosenVMs.length === vms.length && vms.length > 0}
                              indeterminate={chosenVMs.length > 0 && chosenVMs.length < vms.length}
                              onChange={(e) =>
                                setSelectedVMIDs(
                                  e.currentTarget.checked ? vms.map((v) => v.id) : [],
                                )
                              }
                            />
                          </Table.Th>
                          <Table.Th>VM</Table.Th>
                          <Table.Th>Host</Table.Th>
                          <Table.Th>Policy</Table.Th>
                          <Table.Th>Source</Table.Th>
                          <Table.Th>Checks</Table.Th>
                          <Table.Th>Can restart elsewhere</Table.Th>
                        </Table.Tr>
                      </Table.Thead>
                      <Table.Tbody>
                        {[...vms]
                          .sort((a, b) => naturalCompare(a.name, b.name))
                          .map((v) => {
                            const s = statusOf(v.id);
                            const vHost = hosts.find((h) => h.id === v.host_id);
                            return (
                              <Table.Tr key={v.id}>
                                <Table.Td>
                                  <Checkbox
                                    size="xs"
                                    aria-label={`Select ${v.name}`}
                                    checked={chosenVMs.includes(v.id)}
                                    onChange={(e) =>
                                      setSelectedVMIDs(
                                        e.currentTarget.checked
                                          ? [...chosenVMs, v.id]
                                          : chosenVMs.filter((x) => x !== v.id),
                                      )
                                    }
                                  />
                                </Table.Td>
                                <Table.Td>
                                  <Group gap={6} wrap="nowrap">
                                    <Text size="xs" fw={600}>
                                      {v.name}
                                    </Text>
                                    <StatusBadge
                                      size="xs"
                                      status={v.freshness === "fresh" ? v.state : "unknown"}
                                      label={vmStateLabel(v)}
                                    />
                                  </Group>
                                </Table.Td>
                                <Table.Td>
                                  <Text size="xs" c="dimmed">
                                    {vHost?.hostname || "-"}
                                  </Text>
                                </Table.Td>
                                <Table.Td>
                                  <Text size="xs">
                                    {s?.policy_id ? policyName(s.policy_id) : "-"}
                                  </Text>
                                </Table.Td>
                                <Table.Td>
                                  <Text size="xs" c="dimmed">
                                    {s?.source ? sourceLabels[s.source] : "-"}
                                  </Text>
                                </Table.Td>
                                <Table.Td>
                                  {s?.checks?.length ? (
                                    <Group gap={4} wrap="wrap">
                                      {s.checks.map((c) => {
                                        const kind =
                                          policies
                                            .find((p) => p.id === s.policy_id)
                                            ?.triggers?.find((t) => t.id === c.trigger_id)?.kind ??
                                          c.trigger_id;
                                        const tip = `${triggerLabel(kind)}: ${c.state}${c.detail ? `. ${c.detail}` : ""}`;
                                        return (
                                          <Tooltip key={c.trigger_id} label={tip}>
                                            <div>
                                              <StatusBadge
                                                size="xs"
                                                status={
                                                  c.state === "ok"
                                                    ? "ok"
                                                    : c.state === "failing"
                                                      ? "warning"
                                                      : c.state === "fired"
                                                        ? "failed"
                                                        : "unknown"
                                                }
                                                label={triggerLabel(kind)}
                                              />
                                            </div>
                                          </Tooltip>
                                        );
                                      })}
                                    </Group>
                                  ) : (
                                    <Text size="xs" c="dimmed">
                                      -
                                    </Text>
                                  )}
                                </Table.Td>
                                <Table.Td>
                                  {refusals[v.id] ? (
                                    <Text size="xs" c="dimmed">
                                      {refusals[v.id]}
                                    </Text>
                                  ) : (
                                    <Badge size="xs" variant="light" color="teal" radius="sm">
                                      Yes
                                    </Badge>
                                  )}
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
          </Tabs.Panel>

          <Tabs.Panel value="approvals">
            {approvals.length === 0 ? (
              <EmptyOrStaleState
                variant="empty"
                compact
                title="Nothing waiting for approval"
                description="When an HA policy trigger or balancing suggestion requires operator approval, it appears here."
              />
            ) : (
              <Card className="nex-card" padding="sm" radius="md">
                <Table.ScrollContainer minWidth={560}>
                  <Table className="nex-table" verticalSpacing="xs">
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>When</Table.Th>
                        <Table.Th>VM</Table.Th>
                        <Table.Th>Action</Table.Th>
                        <Table.Th>Target host</Table.Th>
                        <Table.Th>Reason</Table.Th>
                        <Table.Th>Policy · trigger</Table.Th>
                        <Table.Th ta="right">Decision</Table.Th>
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {approvals.map((a) => (
                        <Table.Tr key={a.id}>
                          <Table.Td>
                            <Text size="xs" c="dimmed">
                              {relativeTime(a.created_at)}
                            </Text>
                          </Table.Td>
                          <Table.Td>
                            <Text size="xs" fw={600}>
                              {vmName(a.vm_id)}
                            </Text>
                          </Table.Td>
                          <Table.Td>
                            <Text size="xs">{approvalActionLabel(a.action)}</Text>
                          </Table.Td>
                          <Table.Td>
                            <Text size="xs" c="dimmed">
                              {hostName(a.target_host_id) || "-"}
                            </Text>
                          </Table.Td>
                          <Table.Td>
                            <Text size="xs">{a.reason}</Text>
                          </Table.Td>
                          <Table.Td>
                            <Text size="xs" c="dimmed">
                              {a.policy_id
                                ? `${policyName(a.policy_id)}${a.trigger_id ? ` · ${a.trigger_id}` : ""}`
                                : "Balancing"}
                            </Text>
                          </Table.Td>
                          <Table.Td ta="right">
                            <Group gap={6} justify="flex-end" wrap="nowrap">
                              <Tooltip
                                label={approveRefusal || undefined}
                                disabled={!approveRefusal}
                              >
                                <Button
                                  size="compact-xs"
                                  color="nexBlue"
                                  leftSection={<IconCheck size={12} />}
                                  disabled={waiting || Boolean(approveRefusal)}
                                  onClick={() => setApprovalModal({ approval: a, approve: true })}
                                >
                                  Approve
                                </Button>
                              </Tooltip>
                              <Tooltip
                                label={approveRefusal || undefined}
                                disabled={!approveRefusal}
                              >
                                <Button
                                  size="compact-xs"
                                  variant="default"
                                  leftSection={<IconClose size={12} />}
                                  disabled={waiting || Boolean(approveRefusal)}
                                  onClick={() => setApprovalModal({ approval: a, approve: false })}
                                >
                                  Dismiss
                                </Button>
                              </Tooltip>
                            </Group>
                          </Table.Td>
                        </Table.Tr>
                      ))}
                    </Table.Tbody>
                  </Table>
                </Table.ScrollContainer>
              </Card>
            )}
          </Tabs.Panel>

          <Tabs.Panel value="activity">
            {events.length === 0 ? (
              <EmptyOrStaleState
                variant="empty"
                compact
                title="No high availability activity yet"
                description="High availability trigger events, automatic restarts, and approval outcomes appear here once HA checks run."
              />
            ) : (
              <Card className="nex-card" padding="sm" radius="md">
                <Table.ScrollContainer minWidth={560}>
                  <Table className="nex-table" verticalSpacing="xs">
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>When</Table.Th>
                        <Table.Th>VM</Table.Th>
                        <Table.Th>Policy</Table.Th>
                        <Table.Th>Trigger</Table.Th>
                        <Table.Th>Action</Table.Th>
                        <Table.Th>Result</Table.Th>
                        <Table.Th>Host</Table.Th>
                        <Table.Th>Detail</Table.Th>
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {events.map((e, idx) => (
                        <Table.Tr key={`${e.at}:${e.vm_id}:${idx}`}>
                          <Table.Td>
                            <Text size="xs" c="dimmed">
                              {relativeTime(e.at)}
                            </Text>
                          </Table.Td>
                          <Table.Td>
                            <Text size="xs" fw={600}>
                              {vmName(e.vm_id)}
                            </Text>
                          </Table.Td>
                          <Table.Td>
                            <Text size="xs" c="dimmed">
                              {policyName(e.policy_id) || "-"}
                            </Text>
                          </Table.Td>
                          <Table.Td>
                            <Text size="xs" c="dimmed">
                              {e.trigger_id || "-"}
                            </Text>
                          </Table.Td>
                          <Table.Td>
                            <Text size="xs">{approvalActionLabel(e.action)}</Text>
                          </Table.Td>
                          <Table.Td>
                            <StatusBadge
                              size="xs"
                              status={
                                e.result === "done"
                                  ? "ok"
                                  : e.result === "started" || e.result === "notified"
                                    ? "in_progress"
                                    : e.result === "failed"
                                      ? "failed"
                                      : e.result === "held" || e.result === "refused"
                                        ? "warning"
                                        : "stopped"
                              }
                              label={e.result}
                            />
                          </Table.Td>
                          <Table.Td>
                            <Text size="xs" c="dimmed">
                              {hostName(e.host_id) || "-"}
                            </Text>
                          </Table.Td>
                          <Table.Td>
                            <Text size="xs" c="dimmed">
                              {e.detail || "-"}
                            </Text>
                          </Table.Td>
                        </Table.Tr>
                      ))}
                    </Table.Tbody>
                  </Table>
                </Table.ScrollContainer>
              </Card>
            )}
          </Tabs.Panel>

          <Tabs.Panel value="balancing">
            <Card className="nex-card" padding="md" radius="md">
              <form onSubmit={handleBalancingSubmit}>
                <Stack gap="md">
                  <Text size="xs" c="dimmed">
                    When a host stays busy, Nex can live-move VMs to a quieter host. A policy can
                    exclude its VMs from balancing.
                  </Text>

                  <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
                    <Select
                      size="xs"
                      label="Mode"
                      value={balancing.mode}
                      disabled={locked}
                      data={Object.entries(BALANCING_MODES).map(([value, label]) => ({
                        value,
                        label,
                      }))}
                      onChange={(val) => {
                        if (val) setBalancing((b) => ({ ...b, mode: val }));
                      }}
                    />
                    <Select
                      size="xs"
                      label="Watch"
                      value={balancing.metric}
                      disabled={locked}
                      data={Object.entries(METRIC_LABELS).map(([value, label]) => ({
                        value,
                        label,
                      }))}
                      onChange={(val) => {
                        if (val) setBalancing((b) => ({ ...b, metric: val }));
                      }}
                    />
                    <NumberInput
                      size="xs"
                      label="Threshold (%)"
                      min={50}
                      max={100}
                      value={
                        Number.isNaN(balancing.threshold_percent)
                          ? ""
                          : balancing.threshold_percent
                      }
                      disabled={locked}
                      onChange={(val) =>
                        setBalancing((b) => ({
                          ...b,
                          threshold_percent: typeof val === "number" ? val : NaN,
                        }))
                      }
                    />
                    <NumberInput
                      size="xs"
                      label="Sustained for (minutes)"
                      min={1}
                      max={1440}
                      value={
                        Number.isNaN(balancing.sustain_minutes) ? "" : balancing.sustain_minutes
                      }
                      disabled={locked}
                      onChange={(val) =>
                        setBalancing((b) => ({
                          ...b,
                          sustain_minutes: typeof val === "number" ? val : NaN,
                        }))
                      }
                    />
                  </SimpleGrid>

                  {balancingErr && (
                    <InlineAlert tone="error">
                      <Text size="xs">{balancingErr}</Text>
                    </InlineAlert>
                  )}

                  <Group justify="flex-end">
                    <Tooltip label={configureRefusal || undefined} disabled={!configureRefusal}>
                      <Button
                        type="submit"
                        size="xs"
                        color="nexBlue"
                        disabled={locked || !balancingChanged || Boolean(balancingErr)}
                      >
                        Save balancing
                      </Button>
                    </Tooltip>
                  </Group>
                </Stack>
              </form>
            </Card>
          </Tabs.Panel>
        </Tabs>
      )}

      {wizard && (
        <HAPolicyWizardModal
          opened
          policy={wizard.policy}
          isNew={wizard.isNew}
          ha={ha}
          vms={vms}
          hosts={hosts}
          api={ctx.api}
          applications={applications}
          hardwareSupported={Boolean(master?.capabilities?.includes(APP_HARDWARE_CAPABILITY))}
          onClose={() => setWizard(null)}
          onSave={async (policy, makeDefault) => {
            await submitHA(withPolicy(ha, policy, makeDefault));
            setWizard(null);
          }}
        />
      )}

      {/* Bulk assign VMs to policy Modal */}
      {assignModalVMs && (
        <Modal
          opened
          onClose={() => setAssignModalVMs(null)}
          title="Assign VMs to HA policy"
          centered
          radius="md"
        >
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (assignTargetPolicyID) bulkAssign(assignTargetPolicyID);
            }}
          >
            <Stack gap="md">
              <Select
                size="xs"
                label="Policy"
                value={assignTargetPolicyID}
                data={policies.map((p) => ({ value: p.id, label: p.name }))}
                onChange={(val) => setAssignTargetPolicyID(val || "")}
              />
              <Text size="xs" c="dimmed">
                {assignModalVMs.length} {assignModalVMs.length === 1 ? "VM" : "VMs"} will be named
                directly in this policy. Any VM named in another policy moves out of it.
              </Text>
              <Group justify="flex-end" gap="sm">
                <Button variant="default" onClick={() => setAssignModalVMs(null)}>
                  Cancel
                </Button>
                <Button type="submit" color="nexBlue" disabled={!assignTargetPolicyID || locked}>
                  Assign
                </Button>
              </Group>
            </Stack>
          </form>
        </Modal>
      )}

      {/* Generic HA Confirmation Modal (turn off HA / delete policy) */}
      {confirmAction && (
        <Modal
          opened
          onClose={() => setConfirmAction(null)}
          title={confirmAction.title}
          centered
          radius="md"
        >
          <Stack gap="md">
            <Text size="xs" c="dimmed">
              {confirmAction.text}
            </Text>
            <Group justify="flex-end" gap="sm">
              <Button variant="default" onClick={() => setConfirmAction(null)}>
                Cancel
              </Button>
              <Button
                color={confirmAction.danger ? "red" : "nexBlue"}
                onClick={() => {
                  const fn = confirmAction.run;
                  setConfirmAction(null);
                  fn();
                }}
              >
                {confirmAction.label}
              </Button>
            </Group>
          </Stack>
        </Modal>
      )}

      {/* Approval / Dismissal Confirmation Modal */}
      {approvalModal && (
        <Modal
          opened
          onClose={() => setApprovalModal(null)}
          title={
            approvalModal.approve
              ? `Approve ${approvalActionLabel(approvalModal.approval.action).toLowerCase()}?`
              : `Dismiss ${approvalActionLabel(approvalModal.approval.action).toLowerCase()}?`
          }
          centered
          radius="md"
        >
          <Stack gap="md">
            <Box p="xs" className="nex-subtle-box" bdrs="sm">
              <Stack gap={4}>
                <Group justify="space-between">
                  <Text size="xs" c="dimmed">
                    Virtual machine
                  </Text>
                  <Text size="xs" fw={600}>
                    {vmName(approvalModal.approval.vm_id)}
                  </Text>
                </Group>
                <Group justify="space-between">
                  <Text size="xs" c="dimmed">
                    Action
                  </Text>
                  <Text size="xs" fw={600}>
                    {approvalActionLabel(approvalModal.approval.action)}
                  </Text>
                </Group>
                {approvalModal.approval.target_host_id && (
                  <Group justify="space-between">
                    <Text size="xs" c="dimmed">
                      Target host
                    </Text>
                    <Text size="xs" fw={600}>
                      {hostName(approvalModal.approval.target_host_id)}
                    </Text>
                  </Group>
                )}
                <Group justify="space-between" align="flex-start">
                  <Text size="xs" c="dimmed">
                    Reason
                  </Text>
                  <Text size="xs" ta="right">
                    {approvalModal.approval.reason}
                  </Text>
                </Group>
              </Stack>
            </Box>

            {approvalModal.approve && approvalModal.approval.action === "restart-elsewhere" && (
              <>
                <InlineAlert tone="warn">
                  <Text size="xs">
                    Starting a VM on another host while its previous host is still running could
                    corrupt shared disks. Confirm that the previous host is powered off or fenced
                    before approving.
                  </Text>
                </InlineAlert>
                <Checkbox
                  size="xs"
                  checked={approvalPowerOffAck}
                  onChange={(e) => setApprovalPowerOffAck(e.currentTarget.checked)}
                  label={`I confirm the previous host for ${vmName(approvalModal.approval.vm_id)} is powered off or its disk leases are clear.`}
                />
              </>
            )}

            <Group justify="flex-end" gap="sm">
              <Button variant="default" disabled={approvalBusy} onClick={() => setApprovalModal(null)}>
                Cancel
              </Button>
              <Button
                color={
                  approvalModal.approve
                    ? approvalModal.approval.action === "restart-elsewhere"
                      ? "orange"
                      : "nexBlue"
                    : "gray"
                }
                loading={approvalBusy}
                disabled={
                  approvalBusy ||
                  waiting ||
                  Boolean(approveRefusal) ||
                  (approvalModal.approve &&
                    approvalModal.approval.action === "restart-elsewhere" &&
                    !approvalPowerOffAck)
                }
                onClick={() =>
                  void submitApprovalDecision(approvalModal.approval, approvalModal.approve)
                }
              >
                {approvalModal.approve ? "Approve action" : "Dismiss approval"}
              </Button>
            </Group>
          </Stack>
        </Modal>
      )}
    </Stack>
  );
}
