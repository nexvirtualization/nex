// SPDX-License-Identifier: AGPL-3.0-only
// Modals for same-cluster live migration preview, cross-site move preview,
// exact-target VM deletion, snapshot/VM cloning, and interrupted snapshot-recovery
// settlement. VM creation lives in CreateVMWizard.
import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import {
  ActionIcon,
  Badge,
  Box,
  Button,
  Card,
  Checkbox,
  Code,
  CopyButton,
  Group,
  Loader,
  Modal,
  Paper,
  Progress,
  Radio,
  Select,
  Stack,
  Text,
  TextInput,
  Tooltip,
} from "@mantine/core";
import {
  IconArrowRight,
  IconClose,
  IconCopy,
  IconDelete,
  IconHosts,
  IconMigrate,
  IconOpenExternal,
  IconRefresh,
  IconSite,
  IconSnapshot,
  IconSuccess,
  IconWarning,
} from "../../../icons";
import { ConfirmModal, InlineAlert, StatusBadge, type RouteId, type ToastMessage } from "../..";
import { buildRouteHash } from "../../routes";
import { clusterPlace, refusal, vmAllows, type Access } from "../../../access";
import { heldFor, isDefinitive } from "../../../backup-held";
import { rid } from "../../../backup-types";
import { capitalize, crossSiteStageLabel, migrationStageLabel } from "../../../labels";
import type {
  ClusterVMCrossSite,
  ClusterVMMovePreview,
  Host as ManagedHost,
  VM,
} from "../../../managed";
import type { ShellContext } from "../../../shell-types";
import type { Data, Host } from "../../../types";
import { networkUsable, vmNameIssue } from "../../../vm-create-model";
import {
  chosenCopy,
  copyChoices,
  copySentence,
  crossSiteDowntime,
  crossSiteGroups,
  crossSitePlan,
  migrateBlocker,
  migrateRequest,
  migrationTargets,
  migrationPowerOffHosts,
  moveLabel,
  type CrossSiteLine,
  type CrossSitePreflight,
} from "../../../vm-migrate-model";
import {
  cloneStorageChoices,
  defaultCloneName,
  type ClusterSnapshot,
} from "../../../vm-snapshots-model";
import { deleteBlocker, hostDownReason } from "../../../vm-state";
import { formatBytes, formatNetworkRate, formatRate, formatTimeLeft as formatTimeLeftBase } from "../../format";
export { formatBytes, formatNetworkRate, formatRate };

export { CreateVMModal } from "./CreateVMWizard";

// VM migration

type PreflightRow = ClusterVMMovePreview & { unchecked?: boolean };

export type MigrateVMModalProps = {
  opened: boolean;
  onClose: () => void;
  vm: VM | null;
  ctx: ShellContext;
  defaultTargetHostID?: string;
  onSwitchCrossSite?: (vm: VM) => void;
};

export function MigrateVMModal({
  opened,
  onClose,
  vm,
  ctx,
  defaultTargetHostID,
  onSwitchCrossSite,
}: MigrateVMModalProps) {
  const { data, access, reload, unavailable, onNotice } = ctx;
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  const [preflightRows, setPreflightRows] = useState<PreflightRow[]>([]);
  const [preflightLoading, setPreflightLoading] = useState(false);
  const [preflightError, setPreflightError] = useState("");
  const [missingAllPreflight, setMissingAllPreflight] = useState(false);
  const [revision, setRevision] = useState(0);

  const [targetID, setTargetID] = useState("");
  const [previewResult, setPreview] = useState<PreflightRow | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState("");
  const [storageChoiceMap, setStorageChoiceMap] = useState<Record<string, string>>({});
  const [confirmation, setConfirmation] = useState<{ key: string; hosts: string[] }>();
  const [working, setWorking] = useState(false);
  const [error, setError] = useState("");
  const requestRef = useRef<Record<string, string>>({});

  const cluster = vm ? data.clusters.find((c) => c.id === vm.cluster_id) : undefined;
  const master = cluster ? data.hosts.find((h) => h.id === cluster.master_host_id) : undefined;
  const sourceHost = vm ? data.hosts.find((h) => h.id === vm.host_id) : undefined;
  const sourceFresh = Boolean(sourceHost && !sourceHost.revoked && sourceHost.connection === "fresh");
  const place = vm ? clusterPlace(data, vm.cluster_id) : {};
  const permDenied = vm
    ? vmAllows(access, "vm.migrate", place, vm.protected)
      ? ""
      : refusal("migrate this VM")
    : "";
  const blocker = vm ? permDenied || migrateBlocker(vm, data, unavailable) : "";

  // Core cannot preview a relocation from a silent source or a pending move.
  const canPreview = sourceFresh && !vm?.pending_migration;
  const pending = vm?.pending_migration;
  const abortingMove = pending?.stage === "abort-target";
  const fixedTarget = pending && !pending.retargetable ? pending.target_host_id : "";
  const activeTargetID = fixedTarget || targetID;

  const candidates = useMemo(() => (vm ? migrationTargets(vm, data) : []), [vm, data]);
  const otherClusters = useMemo(
    () =>
      vm
        ? crossSiteGroups(vm, data, [], access).filter(
            (g) => g.cluster_id !== vm.cluster_id && g.hosts.some((h) => !h.reason),
          )
        : [],
    [vm, data, access],
  );

  const powerOffHosts = vm ? migrationPowerOffHosts(vm, data) : [];
  const confirmationKey = JSON.stringify([vm?.id, pending?.operation_id, pending?.stage, activeTargetID, powerOffHosts]);
  const confirmedHosts = confirmation?.key === confirmationKey ? confirmation.hosts : [];
  useEffect(() => setConfirmation(undefined), [confirmationKey]);

  // Reset on modal open / VM change
  useEffect(() => {
    if (!opened || !vm) return;
    setTargetID(fixedTarget || defaultTargetHostID || "");
    setConfirmation(undefined);
    setStorageChoiceMap({});
    setPreview(null);
    setPreviewError("");
    setError("");
    setMissingAllPreflight(false);
    requestRef.current = {};
  }, [opened, vm?.id, fixedTarget, defaultTargetHostID]);

  // Run all-host migration preflight when supported
  useEffect(() => {
    if (!opened || !vm || blocker || fixedTarget || !canPreview) {
      setPreflightRows([]);
      setPreflightLoading(false);
      return;
    }
    let active = true;
    setPreflightLoading(true);
    setPreflightError("");
    apiRef.current<{ vm_id: string; targets?: PreflightRow[] }>(
      `vms/${encodeURIComponent(vm.id)}/migrate-preflight`,
      "POST",
      {},
    )
      .then((ans) => {
        if (!active) return;
        if (ans.vm_id !== vm.id) throw new Error("Core returned a different VM.");
        setPreflightRows((ans.targets || []).filter((r) => r.vm_id === vm.id));
      })
      .catch((err) => {
        if (!active) return;
        const status = (err as { status?: number })?.status;
        if (status === 404 || status === 405) {
          setMissingAllPreflight(true);
        } else {
          setPreflightError(err instanceof Error ? err.message : String(err));
        }
      })
      .finally(() => {
        if (active) setPreflightLoading(false);
      });
    return () => {
      active = false;
    };
  }, [opened, vm?.id, vm?.host_id, master?.id, blocker, fixedTarget, canPreview, revision]);

  // Single-target preview for chosen host
  const shouldPreviewTarget = opened && Boolean(vm) && Boolean(targetID) && canPreview;

  useEffect(() => {
    setPreview(null);
    setPreviewLoading(false);
    setPreviewError("");
    setStorageChoiceMap({});
    if (!shouldPreviewTarget || !vm || !targetID) return;
    let active = true;
    setPreviewLoading(true);
    apiRef.current<PreflightRow>(
      `vms/${encodeURIComponent(vm.id)}/migrate-preview`,
      "POST",
      { target_host_id: targetID },
    )
      .then((ans) => {
        if (!active) return;
        if (ans.vm_id !== vm.id || ans.target_host_id !== targetID) throw new Error("Core returned a different move.");
        setPreview(ans);
      })
      .catch((err) => {
        if (active) setPreviewError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (active) setPreviewLoading(false);
      });
    return () => {
      active = false;
    };
  }, [shouldPreviewTarget, vm?.id, targetID, revision]);

  if (!vm) return null;

  const preview = previewResult?.vm_id === vm.id && previewResult.target_host_id === targetID ? previewResult : null;
  const hostName = (id: string) => data.hosts.find((h) => h.id === id)?.hostname || id;
  const storageMap = (() => {
    const map: Record<string, string> = {};
    for (const copy of preview?.copies ?? []) {
      const picked = chosenCopy(copy, storageChoiceMap).target.id;
      if (picked !== copy.target.id) map[copy.source_storage_id] = picked;
    }
    return Object.keys(map).length ? map : undefined;
  })();

  const body =
    blocker || (shouldPreviewTarget && (!preview || preview.unchecked || preview.blocker))
      ? null
      : migrateRequest(vm, data, activeTargetID, confirmedHosts, shouldPreviewTarget ? storageMap : undefined);

  const label = moveLabel(vm, data);
  const clusterPeers = data.hosts.filter(
    (h) => h.cluster_id === vm.cluster_id && h.id !== vm.host_id,
  );
  const abortTargetPresent = Boolean(pending && data.hosts.some((h) => h.id === pending.target_host_id));

  const handleSubmit = async () => {
    if (working || !body) return;
    setWorking(true);
    setError("");
    const key = JSON.stringify(body);
    requestRef.current[key] ??= crypto.randomUUID();
    try {
      const res = await apiRef.current<{ operation?: { id?: string } }>(
        `vms/${encodeURIComponent(vm.id)}/migrate`,
        "POST",
        { request_id: requestRef.current[key], ...body },
      );
      delete requestRef.current[key];
      onNotice(
        body.confirm_powered_off
          ? `Power-off confirmation sent for ${body.confirm_powered_off.host_ids.map(hostName).join(" and ")}.`
          : `Move of ${vm.name} to ${hostName(activeTargetID)} requested.`,
        res?.operation?.id,
      );
      onClose();
      await reload().catch(() => {});
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setWorking(false);
    }
  };

  return (
    <Modal
      opened={opened}
      onClose={working ? () => {} : onClose}
      title={
        <Group gap="xs" wrap="nowrap">
          <IconMigrate size={28} />
          <Box>
            <Text size="sm" fw={700}>
              {label} · {vm.name}
            </Text>
            <Text size="xs" c="dimmed">
              Currently on {hostName(vm.host_id)} · {cluster?.name || vm.cluster_id}
            </Text>
          </Box>
        </Group>
      }
      size="lg"
      centered
      radius="md"
      closeOnClickOutside={!working}
      closeOnEscape={!working}
    >
      <Stack gap="md">
        {blocker ? (
          <InlineAlert tone="warn">
            <Stack gap="xs">
              <Text size="xs">{blocker}</Text>
              {otherClusters.length > 0 && onSwitchCrossSite && !permDenied && (
                <Group>
                  <Button
                    size="xs"
                    variant="light"
                    color="nexBlue"
                    leftSection={<IconSite size={14} />}
                    onClick={() => {
                      onClose();
                      onSwitchCrossSite(vm);
                    }}
                  >
                    Move to another site / cluster
                  </Button>
                </Group>
              )}
            </Stack>
          </InlineAlert>
        ) : (
          <>
            <Text size="xs" c="dimmed">
              {pending
                ? `Cluster master reports stage: ${migrationStageLabel(pending.stage)}.`
                : !sourceFresh
                  ? `${hostName(vm.host_id)} is not reporting. Nex Core relocates the VM without starting it once you confirm that host is powered off.`
                  : vm.state === "running"
                    ? "Live migration copies memory to the destination host with minimal interruption. The cluster master checks CPU, firmware, networks, maintenance, and storage compatibility."
                    : "The VM is stopped; Nex Core redefines it on the destination host without starting it."}
            </Text>

            {abortingMove && pending ? (
              <Paper p="xs" radius="md" className="nex-subtle-box">
                <Stack gap={4}>
                  <Text size="xs" fw={600}>
                    Failed move being undone
                  </Text>
                  <Text size="xs" c="dimmed">
                    Source host: {hostName(pending.source_host_id)} · Former target:{" "}
                    {abortTargetPresent
                      ? hostName(pending.target_host_id)
                      : `${pending.target_host_id} (no longer in cluster)`}
                  </Text>
                  <Text size="xs" c="dimmed">
                    {abortTargetPresent
                      ? `Confirming that ${hostName(pending.source_host_id)} is powered off lets Nex Core finish undoing the failed move on that host. Cleanup on ${hostName(pending.target_host_id)} still waits until it answers or leaves the cluster.`
                      : pending.copies?.some((c) => c.target.kind !== "local" && c.target.kind !== "zfs")
                        ? `${pending.target_host_id} is no longer in this cluster. Confirming that ${hostName(pending.source_host_id)} is powered off settles the source host's part of undoing the failed move; because disks were copied to shared storage, the target's cleanup waits until those copied files are cleared.`
                        : `${pending.target_host_id} is no longer in this cluster. Confirming that ${hostName(pending.source_host_id)} is powered off settles the source host's part of undoing the failed move.`}
                  </Text>
                </Stack>
              </Paper>
            ) : (
              <>
                <Group justify="space-between" align="center">
                  <Text size="xs" fw={600}>
                    Destination host in {cluster?.name || "cluster"}
                  </Text>
                  <Group gap="xs">
                    {otherClusters.length > 0 && onSwitchCrossSite && (
                      <Button
                        size="xs"
                        variant="subtle"
                        color="nexBlue"
                        leftSection={<IconSite size={14} />}
                        onClick={() => {
                          onClose();
                          onSwitchCrossSite(vm);
                        }}
                      >
                        Move cross-site…
                      </Button>
                    )}
                    {canPreview && (
                      <Button
                        size="xs"
                        variant="light"
                        color="nexBlue"
                        leftSection={<IconRefresh size={14} />}
                        loading={preflightLoading || previewLoading}
                        onClick={() => setRevision((r) => r + 1)}
                      >
                        Recheck targets
                      </Button>
                    )}
                  </Group>
                </Group>

                {preflightLoading ? (
                  <Group gap="xs" py="sm">
                    <Loader size="xs" color="nexBlue" />
                    <Text size="xs" c="dimmed">
                      Checking destination hosts with cluster master…
                    </Text>
                  </Group>
                ) : (
                  <Stack gap="xs">
                    {clusterPeers.map((host) => {
                      const row = preflightRows.find((r) => r.target_host_id === host.id);
                      const isCandidate = candidates.some((c) => c.id === host.id);
                      const admitted = row && !row.unchecked && !row.blocker;
                      const refused = row && !row.unchecked && Boolean(row.blocker);
                      const selectable =
                        Boolean(fixedTarget ? host.id === fixedTarget : isCandidate) &&
                        (!canPreview || missingAllPreflight || admitted);
                      const selected = activeTargetID === host.id;

                      return (
                        <Card
                          key={host.id}
                          p="xs"
                          radius="md"
                          withBorder
                          role="button"
                          tabIndex={selectable ? 0 : -1}
                          aria-pressed={selected}
                          aria-disabled={!selectable}
                          onClick={() => {
                            if (selectable && !working) setTargetID(host.id);
                          }}
                          onKeyDown={(e) => {
                            if (selectable && !working && (e.key === "Enter" || e.key === " ")) {
                              e.preventDefault();
                              setTargetID(host.id);
                            }
                          }}
                          style={{
                            cursor: selectable ? "pointer" : "not-allowed",
                            opacity: selectable ? 1 : 0.65,
                            backgroundColor: selected
                              ? "var(--mantine-color-nexBlue-light)"
                              : "var(--nex-surface-subtle)",
                            borderColor: selected
                              ? "var(--mantine-color-nexBlue-5)"
                              : "var(--nex-border)",
                          }}
                        >
                          <Group justify="space-between" wrap="nowrap" gap="sm">
                            <Group gap="xs" wrap="nowrap" style={{ minWidth: 0 }}>
                              <IconHosts size={26} />
                              <Box style={{ minWidth: 0 }}>
                                <Text size="xs" fw={700} truncate>
                                  {host.hostname || host.id}
                                </Text>
                                {row?.blocker && (
                                  <Text size="11px" c="red">
                                    {row.blocker}
                                  </Text>
                                )}
                                {!isCandidate && !row?.blocker && (
                                  <Text size="11px" c="dimmed">
                                    {host.revoked ? "Revoked" : host.connection !== "fresh" ? "Offline / stale" : "Not eligible"}
                                  </Text>
                                )}
                                {row?.copies?.map((copy) => (
                                  <Text key={copy.source_storage_id} size="11px" c="dimmed">
                                    Copies to {copy.target.name}
                                    {copy.target.free_bytes != null
                                      ? ` · ${formatBytes(copy.target.free_bytes)} free`
                                      : ""}
                                  </Text>
                                ))}
                              </Box>
                            </Group>
                            <StatusBadge
                              size="xs"
                              status={
                                refused
                                  ? "blocked"
                                  : admitted
                                    ? "ready"
                                    : !isCandidate
                                      ? "offline"
                                      : "pending"
                              }
                              label={
                                refused
                                  ? "Refused"
                                  : admitted
                                    ? "Admitted"
                                    : !isCandidate
                                      ? "Unavailable"
                                      : "Unchecked"
                              }
                            />
                          </Group>
                        </Card>
                      );
                    })}
                  </Stack>
                )}
              </>
            )}

            {preflightError && (
              <InlineAlert tone="warn">
                <Text size="xs">{preflightError}</Text>
              </InlineAlert>
            )}

            {targetID && previewLoading && (
              <Group gap="xs">
                <Loader size="xs" color="nexBlue" />
                <Text size="xs" c="dimmed">
                  Checking migration plan for {hostName(targetID)}…
                </Text>
              </Group>
            )}

            {preview?.blocker && (
              <InlineAlert tone="error">
                <Text size="xs">{preview.blocker}</Text>
              </InlineAlert>
            )}

            {!preview?.blocker && preview?.copies && preview.copies.length > 0 && (
              <Stack gap="xs">
                {preview.copies.map((copy) => {
                  const choices = copyChoices(copy);
                  const current = chosenCopy(copy, storageChoiceMap);
                  return (
                    <Paper
                      key={copy.source_storage_id}
                      p="xs"
                      radius="md"
                      className="nex-subtle-box"
                    >
                      <Text size="xs">
                        {copySentence(current, hostName(targetID))}
                      </Text>
                      {choices.length > 0 && (
                        <Select
                          mt={6}
                          size="xs"
                          label={`Destination storage for ${copy.source_storage_name || copy.source_storage_id}`}
                          value={current.target.id}
                          disabled={working}
                          onChange={(val) => {
                            if (val) {
                              setStorageChoiceMap((prev) => ({
                                ...prev,
                                [copy.source_storage_id]: val,
                              }));
                            }
                          }}
                          data={choices.map((s) => ({
                            value: s.id,
                            label: `${s.name}${s.free_bytes != null ? ` (${formatBytes(s.free_bytes)} free)` : ""}`,
                          }))}
                          allowDeselect={false}
                        />
                      )}
                    </Paper>
                  );
                })}
              </Stack>
            )}

            {!preview?.blocker &&
              preview?.notices?.map((notice) => (
                <InlineAlert key={notice} tone="info" py="xs">
                  <Text size="xs">{notice}</Text>
                </InlineAlert>
              ))}

            {previewError && (
              <InlineAlert tone="warn" py="xs">
                <Text size="xs">
                  Preview unavailable: {previewError}. Select Recheck targets to try again.
                </Text>
              </InlineAlert>
            )}

            {powerOffHosts.map((id) => (
              <Checkbox
                key={id}
                size="xs"
                checked={confirmedHosts.includes(id)}
                disabled={working}
                onChange={(e) => setConfirmation({
                  key: confirmationKey,
                  hosts: e.currentTarget.checked ? [...confirmedHosts, id] : confirmedHosts.filter(host => host !== id),
                })}
                label={
                  abortingMove
                    ? `I confirm ${hostName(id)} is powered off and will stay powered off until the failed move finishes undoing.`
                    : `I confirm ${hostName(id)} is powered off and will stay powered off until the move settles.`
                }
              />
            ))}

            {error && (
              <InlineAlert tone="error">
                <Text size="xs">{error}</Text>
              </InlineAlert>
            )}
          </>
        )}

        <Group justify="flex-end" gap="sm">
          <Button variant="default" size="xs" disabled={working} onClick={onClose}>
            Cancel
          </Button>
          {!blocker && (
            <Button
              color="nexBlue"
              size="xs"
              loading={working}
              disabled={working || (shouldPreviewTarget && previewLoading) || !body}
              onClick={() => void handleSubmit()}
            >
              {label === "Migrate" ? "Migrate VM" : label}
            </Button>
          )}
        </Group>
      </Stack>
    </Modal>
  );
}

// Cross-site moves use POST /api/v1/vms/:id/cross-site/preflight and migrate.

export type CrossSiteMoveModalProps = {
  opened: boolean;
  onClose: () => void;
  vm: VM | null;
  ctx: ShellContext;
};

export function CrossSiteMoveModal({ opened, onClose, vm, ctx }: CrossSiteMoveModalProps) {
  const { data, access, reload, onNotice } = ctx;
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  const [destHostID, setDestHostID] = useState("");
  const [storageMap, setStorageMap] = useState<Record<string, string>>({});
  const [networkMap, setNetworkMap] = useState<Record<string, string>>({});
  const [preflight, setPreflight] = useState<CrossSitePreflight | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [attempt, setAttempt] = useState(0);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState("");
  const requestRef = useRef<Record<string, string>>({});

  const groups = useMemo(
    () =>
      vm
        ? crossSiteGroups(vm, data, [], access).filter((g) => g.cluster_id !== vm.cluster_id)
        : [],
    [vm, data, access],
  );

  const selectData = useMemo(
    () =>
      groups.map((g) => ({
        group: g.label,
        items: g.hosts.map(({ host, reason }) => ({
          value: host.id,
          label: reason ? `${host.hostname} (${reason})` : host.hostname,
          disabled: Boolean(reason),
        })),
      })),
    [groups],
  );

  // Reset on open or a VM change so SSE updates preserve the destination and request_id for retries.
  const wasOpenedRef = useRef(false);
  const openedVmIdRef = useRef<string | null>(null);
  useEffect(() => {
    if (!opened || !vm) {
      wasOpenedRef.current = false;
      openedVmIdRef.current = null;
      return;
    }
    if (wasOpenedRef.current && openedVmIdRef.current === vm.id) return;
    wasOpenedRef.current = true;
    openedVmIdRef.current = vm.id;
    const firstEligible = groups
      .flatMap((g) => g.hosts)
      .find((h) => !h.reason)?.host.id ?? "";
    setDestHostID(firstEligible);
    setStorageMap({});
    setNetworkMap({});
    setPreflight(null);
    setLoadError("");
    setError("");
    requestRef.current = {};
  }, [opened, vm?.id]);

  // Run cross-site preflight via apiRef
  useEffect(() => {
    if (!opened || !vm || !destHostID) {
      setPreflight(null);
      setLoading(false);
      return;
    }
    let active = true;
    setLoading(true);
    setLoadError("");
    apiRef.current<CrossSitePreflight>(
      `vms/${encodeURIComponent(vm.id)}/cross-site/preflight`,
      "POST",
      {
        destination_host_id: destHostID,
        storage_map: storageMap,
        network_map: networkMap,
      },
    )
      .then((res) => {
        if (active) setPreflight(res);
      })
      .catch((err) => {
        if (active) {
          setPreflight(null);
          setLoadError(err instanceof Error ? err.message : String(err));
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [opened, vm?.id, destHostID, storageMap, networkMap, attempt]);

  if (!vm) return null;

  const sourcePermDenied = vmAllows(
    access,
    "vm.migrate",
    clusterPlace(data, vm.cluster_id),
    vm.protected,
  )
    ? ""
    : refusal("move this VM to another site");

  const targetHost = data.hosts.find((h) => h.id === destHostID);
  const targetCluster = targetHost
    ? data.clusters.find((c) => c.id === targetHost.cluster_id)
    : undefined;
  const targetSite = targetCluster
    ? data.sites.find((s) => s.id === targetCluster.site_id)
    : undefined;
  const destLabel = [targetSite?.name, targetCluster?.name].filter(Boolean).join(" / ");
  const plan = preflight ? crossSitePlan(data, preflight) : null;
  const body =
    plan && !sourcePermDenied && !plan.blockers.length && destHostID
      ? {
          destination_host_id: destHostID,
          storage_map: plan.storageMap,
          network_map: plan.networkMap,
        }
      : null;

  const handleSubmit = async () => {
    if (working || loading || !body) return;
    setWorking(true);
    setError("");
    const key = JSON.stringify(body);
    requestRef.current[key] ??= crypto.randomUUID();
    try {
      const res = await apiRef.current<{ operation?: { id?: string } }>(
        `vms/${encodeURIComponent(vm.id)}/cross-site/migrate`,
        "POST",
        { request_id: requestRef.current[key], ...body },
      );
      delete requestRef.current[key];
      onNotice(
        `Cross-site move of ${vm.name} to ${destLabel || destHostID} requested.`,
        res?.operation?.id,
      );
      onClose();
      await reload().catch(() => {});
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setWorking(false);
    }
  };

  const renderMappingRow = (kind: "storage" | "network", line: CrossSiteLine) => (
    <Paper
      key={`${kind}:${line.key}`}
      p="xs"
      radius="md"
      className="nex-subtle-box"
    >
      <Group justify="space-between" gap="sm" wrap="wrap">
        <Text size="xs">
          {line.text}
        </Text>
        {line.candidates.length > 0 && (
          <Select
            size="xs"
            w={200}
            maw="100%"
            aria-label={`${kind === "storage" ? "Storage" : "Network"} mapping`}
            disabled={working}
            value={(kind === "storage" ? storageMap[line.source] : networkMap[line.source]) ?? line.chosen}
            onChange={(val) => {
              if (!val) return;
              if (kind === "storage") {
                setStorageMap((prev) => ({ ...prev, [line.source]: val }));
              } else {
                setNetworkMap((prev) => ({ ...prev, [line.source]: val }));
              }
            }}
            data={line.candidates.map((c) => ({
              value: c.id,
              label: `${c.name}${c.free_bytes != null ? ` (${formatBytes(c.free_bytes)} free)` : ""}`,
            }))}
            allowDeselect={false}
          />
        )}
      </Group>
    </Paper>
  );

  return (
    <Modal
      opened={opened}
      onClose={working ? () => {} : onClose}
      title={
        <Group gap="xs" wrap="nowrap">
          <IconSite size={28} />
          <Box>
            <Text size="sm" fw={700}>
              Cross-site move · {vm.name}
            </Text>
            <Text size="xs" c="dimmed">
              Cold disk transfer between cluster masters with destination preflight
            </Text>
          </Box>
        </Group>
      }
      size="lg"
      centered
      radius="md"
      closeOnClickOutside={!working}
      closeOnEscape={!working}
    >
      <Stack gap="md">
        {sourcePermDenied ? (
          <InlineAlert tone="error">
            <Text size="xs">{sourcePermDenied}</Text>
          </InlineAlert>
        ) : groups.length === 0 ? (
          <InlineAlert tone="warn">
            <Text size="xs">
              No other cluster or site is available in your access scope for cross-site moves.
            </Text>
          </InlineAlert>
        ) : (
          <>
            <Select
              label="Destination host (site / cluster)"
              placeholder="Choose a host in another cluster"
              value={destHostID || null}
              disabled={working}
              onChange={(val) => {
                setDestHostID(val || "");
                setStorageMap({});
                setNetworkMap({});
              }}
              data={selectData}
            />

            {loading && (
              <Group gap="xs">
                <Loader size="xs" color="nexBlue" />
                <Text size="xs" c="dimmed">
                  Running cross-site preflight with {destLabel || "destination"}…
                </Text>
              </Group>
            )}

            {loadError && (
              <InlineAlert tone="error">
                <Group justify="space-between" gap="xs">
                  <Text size="xs">{loadError}</Text>
                  <Button size="xs" variant="light" color="red" onClick={() => setAttempt((a) => a + 1)}>
                    Retry
                  </Button>
                </Group>
              </InlineAlert>
            )}

            {plan && targetHost && (
              <Stack gap="xs">
                <Text size="xs">
                  {preflight?.source.running ?? vm.state === "running"
                    ? `${vm.name} shuts down while ${plan.bytes ? formatBytes(plan.bytes) : "its disks"} copies to ${destLabel} / ${targetHost.hostname}. ${crossSiteDowntime(plan.bytes, plan.rate)}`
                    : `${vm.name} stays shut off while ${plan.bytes ? formatBytes(plan.bytes) : "its disks"} copies to ${destLabel} / ${targetHost.hostname}.`}
                </Text>

                {plan.disks.length > 0 && (
                  <Stack gap={6}>
                    <Text size="xs" fw={600} c="dimmed">
                      Storage mappings
                    </Text>
                    {plan.disks.map((d) => renderMappingRow("storage", d))}
                  </Stack>
                )}

                {plan.nics.length > 0 && (
                  <Stack gap={6}>
                    <Text size="xs" fw={600} c="dimmed">
                      Network mappings
                    </Text>
                    {plan.nics.map((n) => renderMappingRow("network", n))}
                  </Stack>
                )}

                {plan.backup && (
                  <InlineAlert tone="warn" py="xs">
                    <Text size="xs">{plan.backup}</Text>
                  </InlineAlert>
                )}

                {plan.notices.map((n) => (
                  <Text key={n} size="11px" c="dimmed">
                    {n}
                  </Text>
                ))}

                {plan.blockers.map((b) => (
                  <InlineAlert key={b} tone="error" py="xs">
                    <Text size="xs">{b}</Text>
                  </InlineAlert>
                ))}
              </Stack>
            )}

            {error && (
              <InlineAlert tone="error">
                <Text size="xs">{error}</Text>
              </InlineAlert>
            )}
          </>
        )}

        <Group justify="flex-end" gap="sm">
          <Button variant="default" size="xs" disabled={working} onClick={onClose}>
            Cancel
          </Button>
          {!sourcePermDenied && groups.length > 0 && (
            <Button
              color="nexBlue"
              size="xs"
              loading={working}
              disabled={working || loading || !body}
              onClick={() => void handleSubmit()}
            >
              Move to {targetSite?.name || targetCluster?.name || "destination"}
            </Button>
          )}
        </Group>
      </Stack>
    </Modal>
  );
}

// The dialog requires an exact target match before DELETE /api/v1/vms/:id.

export type DeleteVMModalProps = {
  opened: boolean;
  onClose: () => void;
  vm: VM | null;
  ctx: ShellContext;
  onDeleted?: () => void;
};

export function DeleteVMModal({ opened, onClose, vm, ctx, onDeleted }: DeleteVMModalProps) {
  const { data, access, reload, unavailable, onNotice } = ctx;
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  const [deleteDisks, setDeleteDisks] = useState(false);
  const [count, setCount] = useState<number | null>(null);
  const [loadError, setLoadError] = useState("");
  const [error, setError] = useState("");
  const [working, setWorking] = useState(false);
  const [reloadTick, setReloadTick] = useState(0);
  const [retry, setRetry] = useState<{ request_id: string; delete_disks: boolean; snapshot_count: number } | null>(null);
  // The Controller lists no snapshots until the creation settles.
  const uncreated = vm?.status === "needs_attention";
  const creating = Boolean(vm?.status && vm.status !== "succeeded") && !uncreated;

  useEffect(() => {
    setDeleteDisks(false);
    setError("");
    setRetry(null);
  }, [opened, vm?.id]);

  useEffect(() => {
    if (!opened || !vm || creating) return;
    setLoadError("");
    setCount(null);
    if (uncreated) return;
    let active = true;
    apiRef.current<ClusterSnapshot[] | null>(`vms/${encodeURIComponent(vm.id)}/snapshots`)
      .then((rows) => {
        if (active) setCount(rows?.length ?? 0);
      })
      .catch((err) => {
        if (active) setLoadError(err instanceof Error ? err.message : String(err));
      });
    return () => {
      active = false;
    };
  }, [opened, vm?.id, creating, uncreated, reloadTick]);

  if (!vm) return null;

  const host = data.hosts.find((h) => h.id === vm.host_id) as unknown as ManagedHost | undefined;
  const place = clusterPlace(data, vm.cluster_id);
  const permDenied = vmAllows(access, "vm.delete", place, vm.protected)
    ? ""
    : refusal("delete this VM");
  const blocker = permDenied || (unavailable ? "Controller inventory could not be loaded." : deleteBlocker(vm, host));
  const handleConfirm = async () => {
    if (blocker) return;
    setWorking(true);
    setError("");
    const body = retry ?? { request_id: crypto.randomUUID(), delete_disks: deleteDisks, snapshot_count: count ?? 0 };
    try {
      const res = await apiRef.current<{ operation: { id: string; status: string } }>(
        `vms/${encodeURIComponent(vm.id)}`,
        "DELETE",
        body,
      );
      setRetry(null);
      onClose();
      onDeleted?.();
      // After onDeleted: closing the VM's drawer changes the page address, which clears the notice.
      onNotice(`Delete queued for ${vm.name}.`, res.operation.id, `${vm.name} deleted.`);
      await reload().catch(() => {});
    } catch (err) {
      setRetry(isDefinitive(err) ? null : body);
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setWorking(false);
    }
  };

  const checking = !creating && !uncreated && count === null && !loadError;

  return (
    <ConfirmModal
      opened={opened}
      onClose={onClose}
      onConfirm={handleConfirm}
      title={`Delete ${vm.name}?`}
      description="Deleting this VM permanently deletes all snapshots it has when the task runs, including any taken after you opened this dialog, even if you keep the disks."
      targetName={vm.name}
      targetNoun="VM"
      confirmLabel={deleteDisks ? "Delete VM, disks and all snapshots" : "Delete VM and all snapshots"}
      confirmColor="red"
      busy={working}
      disabled={creating || Boolean(blocker) || checking}
      error={error || (creating ? undefined : blocker || undefined)}
    >
      <Stack gap="xs">
        {(creating || uncreated) && (
          <InlineAlert tone="warn" py="xs">
            <Group justify="space-between" gap="xs">
              <Text size="xs">
                {uncreated
                  ? `${vm.name} did not finish being created. You can still delete it.`
                  : `${vm.name} is still being created. Delete it once its creation task finishes.`}
              </Text>
              <Button
                component="a"
                href={buildRouteHash("activity", { tab: "tasks", item: vm.operation_id, cluster: vm.cluster_id })}
                size="xs"
                variant="light"
                color="orange"
                onClick={onClose}
              >
                View task
              </Button>
            </Group>
          </InlineAlert>
        )}

        <Paper
          p="xs"
          radius="md"
          className="nex-subtle-box"
        >
          <Checkbox
            size="xs"
            color="red"
            checked={deleteDisks}
            disabled={working || Boolean(retry)}
            onChange={(e) => setDeleteDisks(e.currentTarget.checked)}
            label="Delete disks permanently from host storage"
            description={
              deleteDisks
                ? "All virtual disk files attached to this VM will be permanently erased after undefine."
                : "Disk files remain on storage so they can be imported or removed later."
            }
          />
        </Paper>

        {retry && <Text size="xs">Confirm again to retry the same delete with the original disk choice.</Text>}

        {checking && (
          <Group gap="xs">
            <Loader size="xs" color="nexBlue" />
            <Text size="xs" c="dimmed">
              Checking retained snapshots…
            </Text>
          </Group>
        )}

        {loadError && (
          <InlineAlert tone="warn" py="xs">
            <Group justify="space-between" gap="xs">
              <Text size="xs">Could not list snapshots: {loadError}</Text>
              <Button size="xs" variant="light" color="orange" disabled={working} onClick={() => setReloadTick((t) => t + 1)}>
                Retry
              </Button>
            </Group>
          </InlineAlert>
        )}

        {count !== null && <Text size="sm">{`Core last reported ${count} ${count === 1 ? "snapshot" : "snapshots"}.`}</Text>}
      </Stack>
    </ConfirmModal>
  );
}

// Cloning uses POST vms/:id/snapshots/:snapId/clone or vms/:id/clone.

export type CloneSnapshotModalProps = {
  opened: boolean;
  onClose: () => void;
  vm: VM | null;
  snap?: ClusterSnapshot | null;
  ctx: ShellContext;
};

export function CloneSnapshotModal({ opened, onClose, vm, snap, ctx }: CloneSnapshotModalProps) {
  const { data, access, reload, onNotice } = ctx;
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  const [name, setName] = useState("");
  const [hostID, setHostID] = useState("");
  const [storageID, setStorageID] = useState("");
  const [pickedNets, setPickedNets] = useState<Record<number, string>>({});
  const [working, setWorking] = useState(false);
  const [error, setError] = useState("");
  const requestRef = useRef<Record<string, string>>({});

  const choices = useMemo(() => cloneStorageChoices(data.storage, hostID), [data.storage, hostID]);

  // The copy goes to the VM's own host unless another one is chosen; storage and networks follow it.
  const pickHost = (next: string) => {
    const storage = cloneStorageChoices(data.storage, next);
    setHostID(next);
    setStorageID(storage.length === 1 ? storage[0].id : "");
    setPickedNets({});
  };

  useEffect(() => {
    if (!opened || !vm) return;
    const taken = data.vms.filter((v) => v.cluster_id === vm.cluster_id).map((v) => v.name);
    setName(defaultCloneName(vm.name, taken));
    pickHost(vm.host_id);
    setError("");
    requestRef.current = {};
  }, [opened, vm?.id, snap?.id]);

  if (!vm) return null;

  const place = clusterPlace(data, vm.cluster_id);
  const permDenied = vmAllows(access, "vm.clone", place, vm.protected)
    ? ""
    : refusal("clone VMs");
  const hosts = data.hosts as unknown as ManagedHost[];
  const clusterHosts = hosts.filter((h) => h.cluster_id === vm.cluster_id && !h.revoked);
  // The snapshot catalogue has no ordered adapters. Never apply a later VM's choices by position.
  const useSavedNetworks = snap && !(snap.spec_revision > 0 && snap.spec_revision === vm.spec?.revision);
  const sourceNICs = useSavedNetworks ? [] : vm.spec?.nics ?? [];
  const usableNetworks = data.networks.filter(
    (n) => n.kind !== "private" && networkUsable(n, hostID, hosts),
  );
  // Left alone, an adapter keeps its network if the copy's host has it; a private one never.
  const keptNetwork = (i: number) =>
    usableNetworks.some((n) => n.id === sourceNICs[i].network_id) ? sourceNICs[i].network_id : "";
  const networkOf = (i: number) => pickedNets[i] ?? keptNetwork(i);
  // Omitting the mapping lets Core inherit an adapter even when its shared bridge failed its check.
  const mapNetworks = sourceNICs.some((nic, i) => pickedNets[i] !== undefined ||
    data.networks.some(n => n.id === nic.network_id && n.kind === "shared"));
  const networkIDs = mapNetworks ? sourceNICs.map((_, i) => networkOf(i)) : undefined;
  const unavailableNetwork = networkIDs?.some(id => id && !usableNetworks.some(n => n.id === id));
  const networkName = (id: string) => data.networks.find((n) => n.id === id)?.name ?? id;

  const issue =
    permDenied ||
    vmNameIssue(name) ||
    (!hostID ? "Choose a host for the copy." : "") ||
    (!storageID ? "Choose storage for the copy." : "") ||
    (unavailableNetwork ? "A selected network is no longer available. Choose another network or No network." : "");

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (working || issue) return;
    setWorking(true);
    setError("");
    const trimmed = name.trim();
    const key = JSON.stringify([snap?.id ?? "", trimmed, hostID, storageID, networkIDs ?? null]);
    requestRef.current[key] ??= rid("clone");
    try {
      const path = snap
        ? `vms/${encodeURIComponent(vm.id)}/snapshots/${encodeURIComponent(snap.id)}/clone`
        : `vms/${encodeURIComponent(vm.id)}/clone`;
      const res = await apiRef.current<{ operation?: { id?: string } }>(path, "POST", {
        request_id: requestRef.current[key],
        new_vm_name: trimmed,
        host_id: hostID,
        storage_id: storageID,
        network_ids: networkIDs,
      });
      delete requestRef.current[key];
      onNotice(
        `${vm.name}: ${snap ? `clone from snapshot "${snap.name}"` : "clone"} requested.`,
        res?.operation?.id,
      );
      onClose();
      await reload().catch(() => {});
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setWorking(false);
    }
  };

  return (
    <Modal
      opened={opened}
      onClose={working ? () => {} : onClose}
      title={
        <Group gap="xs" wrap="nowrap">
          <IconCopy size={28} />
          <Box>
            <Text size="sm" fw={700}>
              {snap ? "Clone snapshot to new VM" : "Clone virtual machine"}
            </Text>
            <Text size="xs" c="dimmed">
              {snap ? `From ${vm.name} · snapshot "${snap.name}"` : vm.name}
            </Text>
          </Box>
        </Group>
      }
      size="md"
      centered
      radius="md"
      closeOnClickOutside={!working}
      closeOnEscape={!working}
    >
      <form onSubmit={handleSubmit}>
        <Stack gap="sm">
          <Text size="xs" c="dimmed">
            Core copies each disk into a new stopped VM with fresh MAC addresses, on any host of
            the cluster. {vm.name} is unchanged and can keep running.
          </Text>

          <TextInput
            label="New VM name"
            value={name}
            maxLength={200}
            disabled={working}
            onChange={(e) => setName(e.currentTarget.value)}
            error={vmNameIssue(name) || undefined}
            required
            data-autofocus
          />

          <Select
            label="Host"
            value={hostID || null}
            disabled={working}
            onChange={(val) => pickHost(val ?? "")}
            data={clusterHosts.map((h) => ({
              value: h.id,
              label: `${h.hostname || h.id}${h.id === vm.host_id ? " (this VM's host)" : ""}${h.connection !== "fresh" ? " · offline" : ""}`,
              disabled: h.connection !== "fresh",
            }))}
            allowDeselect={false}
            required
          />

          <Select
            label="Storage"
            placeholder={choices.length ? "Select storage" : "No usable storage on this host"}
            value={storageID || null}
            disabled={working || choices.length === 0}
            onChange={(val) => setStorageID(val || "")}
            data={choices.map((s) => ({ value: s.id, label: `${s.name} · ${s.kind || "local"}` }))}
            required
          />

          {useSavedNetworks && (
            <Text size="xs">
              The snapshot may have different adapters. Core uses the snapshot's saved networks where
              available. Check the copy's network settings before starting it.
            </Text>
          )}
          {sourceNICs.length > 0 && (
            <Stack gap="xs">
              <Text size="xs" fw={600}>
                Networks
              </Text>
              {sourceNICs.map((nic, i) => {
                const chosen = networkOf(i);
                return (
                  <Select
                    key={nic.id ?? i}
                    size="xs"
                    label={`Adapter ${i + 1}`}
                    disabled={working}
                    value={chosen}
                    onChange={(val) => setPickedNets((prev) => ({ ...prev, [i]: val ?? "" }))}
                    data={[
                      {
                        value: "",
                        label:
                          nic.network_id && !keptNetwork(i)
                            ? `No network (${networkName(nic.network_id)} is unavailable on this host)`
                            : "No network",
                      },
                      ...usableNetworks.map((n) => ({ value: n.id, label: n.name })),
                    ]}
                    allowDeselect={false}
                  />
                );
              })}
            </Stack>
          )}

          <InlineAlert tone="info" py="xs">
            <Text size="11px">
              The copy keeps the guest OS identity (hostname, machine ID, SSH keys). Update those in
              the new guest before connecting it to the same network as {vm.name}.
            </Text>
          </InlineAlert>

          {(error || unavailableNetwork) && (
            <InlineAlert tone="error" py="xs">
              <Text size="xs">{error || issue}</Text>
            </InlineAlert>
          )}

          <Group justify="flex-end" gap="sm" mt={4}>
            <Button type="button" variant="default" size="xs" disabled={working} onClick={onClose}>
              Cancel
            </Button>
            <Button
              type="submit"
              color="nexBlue"
              size="xs"
              loading={working}
              disabled={working || Boolean(issue)}
            >
              {snap ? "Create VM" : "Clone VM"}
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

// Snapshot recovery (POST vms/:id/snapshot-recovery/settle)

export type SnapshotSettlementOutcome = "pivoted" | "not_pivoted";

export const SNAPSHOT_SETTLE_OUTCOMES: readonly {
  id: SnapshotSettlementOutcome;
  label: string;
  help: string;
}[] = [
  {
    id: "pivoted",
    label: "The VM had already switched to the parent layer",
    help: "The parent layer already holds the committed data plus the guest's later writes. Core will not merge the old top layer and keeps it on storage as an old disk of this VM. It is removed only when you delete the VM's old disks or delete the VM with its disks, so a wrong choice stays recoverable. If you are not sure, choose this one.",
  },
  {
    id: "not_pivoted",
    label: "The VM never ran on the parent layer",
    help: "The top layer still holds the newest data. Core merges it into the parent layer, then finishes the delete. If the guest actually ran on the parent layer, choosing this loses the guest's writes after the switch.",
  },
];

// settleBlocker says why the settlement cannot be sent now; empty means it can. Presentation
// only: the cluster master checks that this VM's move is blocked by exactly this refusal.
export function settleBlocker(vm: VM, data: Data, unavailable = false): string {
  const master = data.hosts.find(
    (h) => h.id === data.clusters.find((c) => c.id === vm.cluster_id)?.master_host_id,
  );
  if (unavailable) {
    return "Controller inventory could not be loaded, so the VM's current state is unknown. Retry loading it first.";
  }
  if (!master) return "The cluster master is not known to Nex Controller.";
  const down = hostDownReason(master as unknown as ManagedHost);
  return down ? `${down} Settling a snapshot delete needs the cluster master.` : "";
}

export type SnapshotSettleModalProps = {
  opened: boolean;
  onClose: () => void;
  vm: VM | null;
  ctx: ShellContext;
};

// SnapshotSettleModal lets the operator tell Core what happened when the previous owner of a VM
// stopped in the middle of deleting its current snapshot point. Core records the answer on the
// cluster master and finishes the move; this modal holds no state beyond the open dialog.
export function SnapshotSettleModal({ opened, onClose, vm, ctx }: SnapshotSettleModalProps) {
  const { data, access, reload, unavailable, onNotice } = ctx;
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  const [outcome, setOutcome] = useState<SnapshotSettlementOutcome | "">("");
  const [typedName, setTypedName] = useState("");
  const [error, setError] = useState("");
  const [working, setWorking] = useState(false);
  const [accepted, setAccepted] = useState<SnapshotSettlementOutcome | "">("");
  const requestRef = useRef<Record<string, string>>({});
  const firstChoiceRef = useRef<HTMLInputElement>(null);
  const submitButtonRef = useRef<HTMLButtonElement>(null);

  // SSE refreshes must preserve choices, confirmation text and request IDs for retries.
  const wasOpenedRef = useRef(false);
  const openedVmIdRef = useRef<string | null>(null);
  useEffect(() => {
    if (!opened || !vm) {
      wasOpenedRef.current = false;
      openedVmIdRef.current = null;
      return;
    }
    if (wasOpenedRef.current && openedVmIdRef.current === vm.id) return;
    wasOpenedRef.current = true;
    openedVmIdRef.current = vm.id;
    setOutcome("");
    setTypedName("");
    setError("");
    setAccepted("");
    requestRef.current = {};
  }, [opened, vm?.id]);

  useEffect(() => {
    if (error) {
      (accepted ? submitButtonRef : firstChoiceRef).current?.focus();
    }
  }, [error, accepted]);

  if (!vm) return null;

  const place = clusterPlace(data, vm.cluster_id);
  const permDenied = vmAllows(access, "snapshot.revert", place, vm.protected)
    ? ""
    : refusal("settle interrupted snapshot deletes");
  const blocker = permDenied || settleBlocker(vm, data, unavailable);
  const needed = vm.pending_migration?.snapshot_settlement === "needed";
  const ready = Boolean(accepted) || (Boolean(outcome) && typedName === vm.name);
  const canSubmit = !working && (Boolean(accepted) || (needed && !blocker && ready));

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!canSubmit) return;
    setWorking(true);
    setError("");
    let acceptedKey: SnapshotSettlementOutcome | "" = accepted;
    try {
      if (!acceptedKey) {
        if (!outcome) return;
        // One request identity per outcome, so a retry after a lost answer is the same request.
        requestRef.current[outcome] ??= crypto.randomUUID();
        const res = await apiRef.current<{ operation?: { id?: string } }>(
          `vms/${encodeURIComponent(vm.id)}/snapshot-recovery/settle`,
          "POST",
          { request_id: requestRef.current[outcome], outcome },
        );
        acceptedKey = outcome;
        setAccepted(outcome);
        onNotice(
          `Snapshot delete outcome sent for ${vm.name}. The move continues.`,
          res?.operation?.id,
        );
      }
      await reload();
      delete requestRef.current[acceptedKey];
      setAccepted("");
      onClose();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(
        acceptedKey
          ? `Settlement accepted, but its status could not be refreshed: ${msg}. Reload its status; do not settle again.`
          : msg,
      );
    } finally {
      setWorking(false);
    }
  };

  const fieldsLocked = working || Boolean(accepted);

  return (
    <Modal
      opened={opened}
      onClose={working ? () => {} : onClose}
      title={
        <Group gap="xs" wrap="nowrap">
          <IconSnapshot size={28} />
          <Box>
            <Text size="sm" fw={700}>
              Settle interrupted snapshot delete of {vm.name}
            </Text>
            <Text size="xs" c="dimmed">
              Tell Nex Core what happened so the pending move can continue
            </Text>
          </Box>
        </Group>
      }
      size="lg"
      centered
      radius="md"
      closeOnClickOutside={!working}
      closeOnEscape={!working}
      withCloseButton={!working}
    >
      <form
        aria-label={`Settle interrupted snapshot delete of ${vm.name}`}
        onSubmit={handleSubmit}
      >
        <Stack gap="md">
          <Text size="xs">
            The previous owner stopped in the middle of deleting a snapshot, after merging a layer
            the running VM wrote into. Shared storage cannot tell whether the VM had already
            switched to the parent layer, so the move waits for you.
          </Text>

          <Text size="xs" c="dimmed">
            To decide, inspect the VM: the previous owner&apos;s libvirt and QEMU logs, if it
            returns, show whether the disk switched to the parent layer, and so does what the guest
            shows (its latest files and data). Then choose what happened.
          </Text>

          <Radio.Group
            label="What happened"
            value={outcome}
            onChange={(val) => {
              if (!fieldsLocked) setOutcome(val as SnapshotSettlementOutcome);
            }}
          >
            <Stack gap="xs" mt={6}>
              {SNAPSHOT_SETTLE_OUTCOMES.map((opt, idx) => {
                const selected = outcome === opt.id;
                return (
                  <Paper
                    key={opt.id}
                    p="sm"
                    radius="md"
                    withBorder
                    onClick={() => {
                      if (!fieldsLocked) setOutcome(opt.id);
                    }}
                    style={{
                      cursor: fieldsLocked ? "not-allowed" : "pointer",
                      opacity: fieldsLocked ? 0.72 : 1,
                      backgroundColor: selected
                        ? "var(--mantine-color-nexBlue-light)"
                        : "var(--nex-surface-subtle)",
                      borderColor: selected
                        ? "var(--mantine-color-nexBlue-5)"
                        : "var(--nex-border)",
                    }}
                  >
                    <Stack gap={6}>
                      <Group justify="space-between" align="flex-start" wrap="nowrap" gap="xs">
                        <Radio
                          ref={idx === 0 ? firstChoiceRef : undefined}
                          value={opt.id}
                          disabled={fieldsLocked}
                          color="nexBlue"
                          size="xs"
                          label={
                            <Text size="xs" fw={600}>
                              {opt.label}
                            </Text>
                          }
                        />
                        {opt.id === "pivoted" ? (
                          <Badge size="xs" variant="light" color="teal" radius="sm">
                            Safest if unsure
                          </Badge>
                        ) : (
                          <Badge size="xs" variant="light" color="red" radius="sm">
                            Merges top layer
                          </Badge>
                        )}
                      </Group>
                      <Text size="xs" pl={26} c="dimmed">
                        {opt.help}
                      </Text>
                    </Stack>
                  </Paper>
                );
              })}
            </Stack>
          </Radio.Group>

          <Stack gap={6}>
            <Group gap="xs" align="center" wrap="wrap">
              <Text size="xs" fw={600}>
                Type the VM name to confirm:
              </Text>
              <Group gap={4} align="center" wrap="nowrap">
                <Code fz="xs">{vm.name}</Code>
                <CopyButton value={vm.name} timeout={1800}>
                  {({ copied, copy }) => (
                    <Tooltip label={copied ? "Copied" : "Copy VM name"} withArrow>
                      <ActionIcon
                        type="button"
                        variant="subtle"
                        color={copied ? "teal" : "gray"}
                        size="sm"
                        aria-label={copied ? "Copied VM name" : "Copy VM name"}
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
              value={typedName}
              onChange={(e) => setTypedName(e.currentTarget.value)}
              placeholder={vm.name}
              aria-label="Type the VM name to confirm"
              autoComplete="off"
              spellCheck={false}
              disabled={fieldsLocked}
              required
            />
          </Stack>

          {!needed && !accepted && (
            <InlineAlert tone="ok" py="xs" role="status">
              <Text size="xs">
                This VM no longer requires interrupted snapshot-delete settlement.
              </Text>
            </InlineAlert>
          )}

          {blocker && !accepted && (
            <InlineAlert tone="warn" py="xs" role="status">
              <Text size="xs">{blocker}</Text>
            </InlineAlert>
          )}

          {error && (
            <InlineAlert tone="error" py="xs">
              <Text size="xs">{error}</Text>
            </InlineAlert>
          )}

          <Group justify="flex-end" gap="sm" mt={4}>
            <Button type="button" variant="default" size="xs" disabled={working} onClick={onClose}>
              Cancel
            </Button>
            <Button
              ref={submitButtonRef}
              type="submit"
              color={accepted ? "nexBlue" : "red"}
              size="xs"
              loading={working}
              disabled={!canSubmit}
            >
              {working
                ? accepted
                  ? "Reloading…"
                  : "Sending…"
                : accepted
                  ? "Reload status"
                  : "Settle snapshot delete"}
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

// Cancel a move with POST vms/:id/cross-site/cancel.
// After commit, POST vms/:id/cross-site/remove-source-copy removes the source copy.

const crossSiteHostFresh = (host?: Host) =>
  Boolean(host && !host.revoked && host.connection === "fresh");

const crossSiteMasterOf = (data: Data, clusterID: string) =>
  data.hosts.find(
    (h) => h.id === data.clusters.find((c) => c.id === clusterID)?.master_host_id,
  );

const crossSiteClusterLabel = (data: Data, clusterID: string) => {
  const cluster = data.clusters.find((c) => c.id === clusterID);
  const site = data.sites.find((s) => s.id === cluster?.site_id);
  return [site?.name, cluster?.name || clusterID].filter(Boolean).join(" / ");
};

const crossSiteHostName = (data: Data, id: string) =>
  data.hosts.find((h) => h.id === id)?.hostname || id;

export function crossSiteMovesOf(vm: VM): ClusterVMCrossSite[] {
  if (vm.cross_site_moves?.length) return vm.cross_site_moves;
  return vm.cross_site ? [vm.cross_site] : [];
}

export function isCrossSiteMoveActive(vm: VM): boolean {
  const moves = crossSiteMovesOf(vm);
  if (moves.some((m) => !(m.committed && m.stage === "committed"))) return true;
  return ["queued", "dispatched", "running"].includes(vm.cross_site_request?.status || "");
}

export function crossSiteKeptCopies(vm: VM): ClusterVMCrossSite[] {
  return crossSiteMovesOf(vm).filter(
    (m) => m.committed && m.stage === "committed" && m.source_copy === "kept",
  );
}

export function crossSiteNeedsAttention(vm: VM): boolean {
  return (
    crossSiteMovesOf(vm).some((m) => Boolean(m.needs_attention || m.error)) ||
    vm.cross_site_request?.status === "needs_attention"
  );
}

// The Controller checks the permission at the VM's cluster and at both clusters of the move,
// plus global controller.appliance when the VM is protected; a cluster absent from the scoped
// View is one the account cannot act in.
export function crossSiteActionRefusal(
  vm: VM,
  move: ClusterVMCrossSite,
  data: Data,
  access: Access,
  permission: "vm.migrate" | "vm.delete",
  what: string,
): string {
  const allowed = [vm.cluster_id, move.source_cluster_id, move.destination_cluster_id].every(
    (id) =>
      Boolean(id) &&
      data.clusters.some((c) => c.id === id) &&
      vmAllows(access, permission, clusterPlace(data, id!), vm.protected),
  );
  return allowed ? "" : refusal(what);
}

function formatTransferSize(bytes: number): string {
  return bytes >= 1024 ** 3 ? formatBytes(bytes) : `${(bytes / 1024 ** 2).toFixed(1)} MiB`;
}

function extrapolateTransferredBytes(
  done: number,
  total: number | undefined,
  rate: number | undefined,
  elapsedMS: number,
): number {
  const bytes = done + ((rate || 0) * Math.min(20_000, Math.max(0, elapsedMS))) / 1000;
  return total ? Math.min(total, bytes) : bytes;
}

const formatTimeLeft = (seconds: number) => formatTimeLeftBase(seconds, "1 s left");

function CrossSiteTransferProgress({
  name,
  stage,
  bytes,
  total,
  rate,
  attention = false,
}: {
  name: string;
  stage: string;
  bytes?: number;
  total?: number;
  rate?: number;
  attention?: boolean;
}) {
  const hasBytes = Boolean(total && total > 0 && bytes !== undefined);
  const sampleRef = useRef({ done: bytes ?? 0, total, at: Date.now() });
  const shownRef = useRef(0);

  if (hasBytes && (sampleRef.current.done !== bytes || sampleRef.current.total !== total)) {
    if ((bytes ?? 0) < sampleRef.current.done || total !== sampleRef.current.total) {
      shownRef.current = 0;
    }
    sampleRef.current = { done: bytes ?? 0, total, at: Date.now() };
  }

  const [now, setNow] = useState(() => Date.now());
  const moving = hasBytes && Boolean(rate && rate > 0);

  useEffect(() => {
    if (!moving) return;
    const timer = window.setInterval(() => setNow(Date.now()), 200);
    return () => window.clearInterval(timer);
  }, [moving]);

  if (!hasBytes) {
    const labelText = capitalize(stage);
    return (
      <Stack gap={4}>
        <Group justify="space-between" gap="xs" wrap="nowrap">
          <Text size="xs" fw={600}>
            {labelText}
          </Text>
        </Group>
        <Progress
          value={100}
          size="sm"
          radius="sm"
          striped
          animated={!attention}
          color={attention ? "orange" : "indigo"}
          aria-label={`Move progress for ${name}`}
          aria-valuetext={labelText}
        />
      </Stack>
    );
  }

  shownRef.current = moving
    ? Math.max(
        shownRef.current,
        extrapolateTransferredBytes(bytes ?? 0, total, rate, now - sampleRef.current.at),
      )
    : (bytes ?? 0);
  const done = shownRef.current;
  const percent = total ? Math.min(100, (100 * done) / total) : 0;
  const measuredRate = rate || 0;

  return (
    <Stack gap={4}>
      <Group justify="space-between" align="center" gap="xs" wrap="wrap">
        <Group gap={6} wrap="nowrap">
          <Text size="xs" fw={700} ff="monospace">
            {Math.floor(percent)}%
          </Text>
          <Text size="xs" c="dimmed">
            Copying disks
          </Text>
        </Group>
        {moving && (
          <Tooltip label="Measured on the host" withArrow>
            <Text size="xs" fw={600} ff="monospace">
              {formatRate(measuredRate)}
            </Text>
          </Tooltip>
        )}
      </Group>
      <Progress
        value={percent}
        size="sm"
        radius="sm"
        striped={moving}
        animated={moving}
        color={attention ? "orange" : "indigo"}
        aria-label={`Disk copy progress for ${name}`}
      />
      <Group justify="space-between" gap="xs" wrap="wrap">
        <Text size="11px" c="dimmed">
          {!done
            ? "Starting the copy"
            : `${formatTransferSize(done)} of ${formatTransferSize(total!)}`}
        </Text>
        {moving && total && measuredRate > 0 && (
          <Text size="11px" c="dimmed">
            {formatTimeLeft((total - done) / measuredRate)}
          </Text>
        )}
      </Group>
    </Stack>
  );
}

// Inline notice auto-expires after 60 s; the task and its error remain in Tasks.
function CrossSiteFailureNotice({
  operationID,
  updatedAt,
  onViewTask,
  children,
}: {
  operationID: string;
  updatedAt?: string;
  onViewTask: () => void;
  children: ReactNode;
}) {
  const [expired, setExpired] = useState("");
  const recorded = Date.parse(updatedAt || "");
  const old = Number.isFinite(recorded) && Date.now() - recorded >= 60_000;

  useEffect(() => {
    const remaining = Number.isFinite(recorded)
      ? Math.max(0, recorded + 60_000 - Date.now())
      : 60_000;
    const timer = window.setTimeout(() => setExpired(operationID), remaining);
    return () => window.clearTimeout(timer);
  }, [operationID, updatedAt]);

  if (old || expired === operationID) return null;

  return (
    <InlineAlert
      tone="error"
      py="xs"
      role="status"
    >
      <Group justify="space-between" align="center" gap="xs" wrap="wrap">
        <Text size="xs" style={{ flex: 1, minWidth: 0 }}>
          {children}
        </Text>
        <Button
          size="compact-xs"
          variant="subtle"
          color="red"
          rightSection={<IconOpenExternal size={14} />}
          onClick={onViewTask}
        >
          View task
        </Button>
      </Group>
    </InlineAlert>
  );
}

type CrossSiteCleanupRequest = { request_id: string; acceptedOperation?: string };

function CrossSiteCancelModal({
  opened,
  onClose,
  onConfirm,
  vmName,
  sourceLabel,
  destinationLabel,
  confirmLabel,
  working,
  disabled,
  error,
}: {
  opened: boolean;
  onClose: () => void;
  onConfirm: () => Promise<void>;
  vmName: string;
  sourceLabel: string;
  destinationLabel: string;
  confirmLabel: string;
  working: boolean;
  disabled: boolean;
  error: string;
}) {
  const wasOpenedRef = useRef(false);
  const submitRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!opened) {
      wasOpenedRef.current = false;
      return;
    }
    if (wasOpenedRef.current) return;
    wasOpenedRef.current = true;
  }, [opened]);

  useEffect(() => {
    if (opened && error) {
      submitRef.current?.focus();
    }
  }, [opened, error]);

  return (
    <Modal
      opened={opened}
      onClose={working ? () => {} : onClose}
      title={
        <Group gap="xs" wrap="nowrap">
          <IconWarning size={26} />
          <Text size="sm" fw={700}>
            Cancel the move of {vmName}?
          </Text>
        </Group>
      }
      centered
      radius="md"
      closeOnClickOutside={!working}
      closeOnEscape={!working}
      withCloseButton={!working}
    >
      <form
        aria-label={`Cancel the move of ${vmName}?`}
        onSubmit={(e) => {
          e.preventDefault();
          if (!working && !disabled) void onConfirm();
        }}
      >
        <Stack gap="md">
          <Text size="sm" c="dimmed">
            Core stops the copy, deletes what was copied to {destinationLabel} and keeps {vmName} on{" "}
            {sourceLabel}. The VM stays shut down until you start it.
          </Text>

          {error && (
            <InlineAlert tone="error">
              <Text size="xs">{error}</Text>
            </InlineAlert>
          )}

          <Group justify="flex-end" gap="sm" mt={4}>
            <Button
              type="button"
              variant="default"
              size="xs"
              disabled={working}
              onClick={onClose}
              data-autofocus
            >
              Keep as is
            </Button>
            <Button
              ref={submitRef}
              type="submit"
              color="orange"
              size="xs"
              loading={working}
              disabled={working || disabled}
            >
              {working ? "Requesting…" : confirmLabel}
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

export type VMCrossSiteStatusProps = {
  vm: VM;
  ctx: ShellContext;
  onNavigate: (route: RouteId, params?: Record<string, string>) => void;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
};

// VMCrossSiteStatus renders the source cluster master's cross-site move records (progress,
// cancellation while pre-commit, and exact-target post-commit source-copy cleanup) plus
// Controller request status when no active move record is present.
export function VMCrossSiteStatus({ vm, ctx, onNavigate, onNotify }: VMCrossSiteStatusProps) {
  const moves = vm.cross_site_moves;
  if (moves?.length) {
    return (
      <Stack gap="xs">
        {moves.map((move) => (
          <CrossSiteMoveStatusCard
            key={`${move.source_cluster_id}:${move.operation_id}`}
            vm={vm}
            move={move}
            ctx={ctx}
            onNavigate={onNavigate}
            onNotify={onNotify}
          />
        ))}
      </Stack>
    );
  }
  return (
    <CrossSiteMoveStatusCard
      key={JSON.stringify([
        vm.id,
        vm.cross_site?.source_cluster_id,
        vm.cross_site?.operation_id,
      ])}
      vm={vm}
      move={vm.cross_site ?? null}
      ctx={ctx}
      onNavigate={onNavigate}
      onNotify={onNotify}
    />
  );
}

function CrossSiteMoveStatusCard({
  vm,
  move,
  ctx,
  onNavigate,
  onNotify,
}: {
  vm: VM;
  move: ClusterVMCrossSite | null;
  ctx: ShellContext;
  onNavigate: (route: RouteId, params?: Record<string, string>) => void;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
}) {
  const { data, access, busy, unavailable } = ctx;
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;
  const reloadRef = useRef(ctx.reload);
  reloadRef.current = ctx.reload;

  const last = vm.cross_site_request;
  const master = crossSiteMasterOf(data, move?.source_cluster_id || vm.cluster_id);
  const live =
    !unavailable &&
    crossSiteHostFresh(master) &&
    Boolean(move?.source_cluster_id && move.operation_id);

  const path = move?.committed ? "remove-source-copy" : "cancel";
  const heldKey = JSON.stringify(["cross-site", vm.id, move?.operation_id, path]);
  const held = heldFor(move?.source_cluster_id || vm.cluster_id);
  const [, setHeldTick] = useState(0);
  const accepted = (held.bodies[heldKey] as CrossSiteCleanupRequest | undefined)?.acceptedOperation;
  const failed = Boolean(accepted && last?.id === accepted && last.status === "failed");

  const [cancelOpen, setCancelOpen] = useState(false);
  const [removeOpen, setRemoveOpen] = useState(false);
  const [actionWorking, setActionWorking] = useState(false);
  const [actionError, setActionError] = useState("");

  useEffect(() => {
    if (failed || (move && !move.cancellable && move.source_copy !== "kept")) {
      delete held.bodies[heldKey];
    }
  }, [failed, held, heldKey, move?.cancellable, move?.source_copy]);

  const sendCrossSiteCommand = async (noticeText: string) => {
    if (!move) return;
    const pending = (held.bodies[heldKey] ??= {
      request_id: crypto.randomUUID(),
    }) as CrossSiteCleanupRequest;
    if (!pending.acceptedOperation) {
      try {
        const res = await apiRef.current<{ operation: { id: string } }>(
          `vms/${encodeURIComponent(vm.id)}/cross-site/${path}`,
          "POST",
          {
            request_id: pending.request_id,
            source_cluster_id: move.source_cluster_id,
            operation_id: move.operation_id,
          },
        );
        pending.acceptedOperation = res.operation.id;
        onNotify(noticeText, { tone: "info", operationID: res.operation.id });
        setHeldTick((n) => n + 1);
      } catch (err) {
        if (isDefinitive(err)) delete held.bodies[heldKey];
        throw err;
      }
    }
    try {
      await reloadRef.current();
    } catch (err) {
      throw new Error(
        `Request accepted. Reload its status: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  };

  if (move) {
    const source = move.source_host_id
      ? crossSiteHostName(data, move.source_host_id)
      : "the source host";
    const sourceCluster = move.source_cluster_id
      ? crossSiteClusterLabel(data, move.source_cluster_id)
      : "";
    const destination = move.destination_host_id
      ? crossSiteHostName(data, move.destination_host_id)
      : crossSiteClusterLabel(data, move.destination_cluster_id || "");
    const destinationCluster = move.destination_cluster_id
      ? crossSiteClusterLabel(data, move.destination_cluster_id)
      : "";
    const attention = Boolean(move.needs_attention || move.error);
    const failedRequest =
      last && last.id !== move.operation_id && last.status === "failed" && last.error ? (
        <CrossSiteFailureNotice
          operationID={last.id}
          updatedAt={last.updated_at}
          onViewTask={() => onNavigate("activity", { tab: "tasks", item: last.id })}
        >
          {last.error}
        </CrossSiteFailureNotice>
      ) : null;

    const staleWhy = unavailable
      ? "Controller inventory could not be loaded."
      : !live
        ? "Waiting for fresh source cluster master inventory."
        : "";
    const awaitingReload = Boolean(accepted && !failed);

    // Post-commit state: source copy can be removed only when Core reports stage "committed",
    // source_copy "kept", and nothing waiting for operator attention.
    if (move.committed && move.stage === "committed") {
      const hasKeptCopy = move.source_copy === "kept";
      if (!hasKeptCopy && !attention && !failedRequest) return null;

      const removePermWhy = crossSiteActionRefusal(
        vm,
        move,
        data,
        access,
        "vm.delete",
        "remove this source copy",
      );
      const removeDisabledWhy = removePermWhy || (awaitingReload ? "" : staleWhy);

      const handleRemoveConfirm = async () => {
        setActionWorking(true);
        setActionError("");
        try {
          await sendCrossSiteCommand(
            `Removal of the source copy of ${vm.name} requested.`,
          );
          setRemoveOpen(false);
        } catch (err) {
          setActionError(err instanceof Error ? err.message : String(err));
        } finally {
          setActionWorking(false);
        }
      };

      return (
        <>
          <InlineAlert
            tone={attention ? "warn" : "info"}
            color={attention ? "orange" : "indigo"}
            py="xs"
            role="status"
            icon={attention ? undefined : <IconSite size={16} />}
            title={
              <Group justify="space-between" align="center" gap="xs" wrap="wrap">
                <Text size="xs" fw={700}>
                  {attention ? "Cross-site move needs attention" : "Cross-site move committed"}
                </Text>
                <Group gap={6} wrap="nowrap">
                  {hasKeptCopy && (
                    <Badge size="xs" variant="light" color="orange" radius="sm">
                      Source copy kept
                      {move.source_copy_bytes ? ` · ${formatBytes(move.source_copy_bytes)}` : ""}
                    </Badge>
                  )}
                  {move.operation_id && (
                    <Button
                      size="compact-xs"
                      variant="subtle"
                      color={attention ? "orange" : "indigo"}
                      rightSection={<IconOpenExternal size={14} />}
                      onClick={() => onNavigate("activity", { tab: "tasks", item: move.operation_id! })}
                    >
                      View task
                    </Button>
                  )}
                </Group>
              </Group>
            }
          >
            <Stack gap="xs">
              <Group gap={6} wrap="wrap" align="center">
                <Text size="11px" fw={600} c="dimmed">
                  {sourceCluster ? `${sourceCluster} / ${source}` : source}
                </Text>
                <IconArrowRight size={12} style={{ color: "var(--nex-text-muted)" }} />
                <Text size="11px" fw={600}>
                  {destinationCluster ? `${destinationCluster} / ${destination}` : destination}
                </Text>
              </Group>

              {hasKeptCopy && (
                <Text size="xs" role="status">
                  Moved to {destination}. {source} still keeps the VM&apos;s disks as a copy that
                  cannot run. Remove it once you have checked the VM on {destination}.
                </Text>
              )}

              {attention && (
                <Text size="xs" role="status">
                  The move to {destination} needs attention{move.error ? `: ${move.error}` : "."}
                </Text>
              )}

              {failedRequest}

              {hasKeptCopy && !attention && (
                <Group gap="xs" align="center" wrap="wrap">
                  <Tooltip
                    label={
                      removeDisabledWhy ||
                      `Permanently delete the VM's disks on ${source}`
                    }
                    withArrow
                  >
                    <Button
                      size="xs"
                      variant="light"
                      color="red"
                      leftSection={<IconDelete size={14} />}
                      disabled={busy || Boolean(removeDisabledWhy)}
                      onClick={() => {
                        setActionError("");
                        setRemoveOpen(true);
                      }}
                    >
                      Remove source copy
                    </Button>
                  </Tooltip>
                  {removeDisabledWhy && (
                    <Text size="11px" c="dimmed">
                      {removeDisabledWhy}
                    </Text>
                  )}
                </Group>
              )}
            </Stack>
          </InlineAlert>

          <ConfirmModal
            opened={removeOpen}
            onClose={() => {
              if (!actionWorking) {
                setRemoveOpen(false);
                setActionError("");
              }
            }}
            onConfirm={handleRemoveConfirm}
            title={`Remove the copy of ${vm.name} on ${source}?`}
            description={`This permanently deletes the VM's disks on ${source}. ${vm.name} on ${destination} is not affected. It cannot be undone.`}
            targetName={vm.name}
            targetNoun="VM"
            confirmLabel={awaitingReload ? "Reload status" : "Remove source copy"}
            cancelLabel="Keep as is"
            confirmColor="red"
            busy={actionWorking}
            disabled={!awaitingReload && (busy || !live || Boolean(removePermWhy))}
            error={actionError || undefined}
          >
            <Paper
              p="xs"
              radius="md"
              className="nex-subtle-box"
            >
              <Stack gap={4}>
                <Group justify="space-between" gap="xs">
                  <Text size="xs" c="dimmed">
                    Source host
                  </Text>
                  <Text size="xs" fw={600}>
                    {sourceCluster ? `${sourceCluster} / ${source}` : source}
                  </Text>
                </Group>
                <Group justify="space-between" gap="xs">
                  <Text size="xs" c="dimmed">
                    Active destination
                  </Text>
                  <Text size="xs" fw={600}>
                    {destinationCluster ? `${destinationCluster} / ${destination}` : destination}
                  </Text>
                </Group>
                {move.source_copy_bytes != null && move.source_copy_bytes > 0 && (
                  <Group justify="space-between" gap="xs">
                    <Text size="xs" c="dimmed">
                      Source copy size
                    </Text>
                    <Text size="xs" fw={600} ff="monospace">
                      {formatBytes(move.source_copy_bytes)}
                    </Text>
                  </Group>
                )}
              </Stack>
            </Paper>
          </ConfirmModal>
        </>
      );
    }

    // Active / pre-commit cross-site move state
    const stageText = crossSiteStageLabel(move.stage);
    const cancelPermWhy = crossSiteActionRefusal(
      vm,
      move,
      data,
      access,
      "vm.migrate",
      "cancel this move",
    );
    const cancelDisabledWhy = cancelPermWhy || (awaitingReload ? "" : staleWhy);

    const handleCancelConfirm = async () => {
      setActionWorking(true);
      setActionError("");
      try {
        await sendCrossSiteCommand(
          `Cancellation of the move of ${vm.name} requested.`,
        );
        setCancelOpen(false);
      } catch (err) {
        setActionError(err instanceof Error ? err.message : String(err));
      } finally {
        setActionWorking(false);
      }
    };

    return (
      <>
        <InlineAlert
          tone={attention ? "warn" : "info"}
          color={attention ? "orange" : "indigo"}
          py="xs"
          role="status"
          icon={attention ? undefined : <IconSite size={16} />}
          title={
            <Group justify="space-between" align="center" gap="xs" wrap="wrap">
              <Text size="xs" fw={700}>
                {attention
                  ? "Cross-site move needs attention"
                  : `Cross-site move · ${capitalize(stageText)}`}
              </Text>
              {move.operation_id && (
                <Button
                  size="compact-xs"
                  variant="subtle"
                  color={attention ? "orange" : "indigo"}
                  rightSection={<IconOpenExternal size={14} />}
                  onClick={() => onNavigate("activity", { tab: "tasks", item: move.operation_id! })}
                >
                  View task
                </Button>
              )}
            </Group>
          }
        >
          <Stack gap="xs">
            <Group gap={6} wrap="wrap" align="center">
              <Text size="11px" fw={600} c="dimmed">
                {sourceCluster ? `${sourceCluster} / ${source}` : source}
              </Text>
              <IconArrowRight size={12} style={{ color: "var(--nex-text-muted)" }} />
              <Text size="11px" fw={600}>
                {destinationCluster ? `${destinationCluster} / ${destination}` : destination}
              </Text>
            </Group>

            <Text size="xs" role="status">
              {attention ? (
                <>
                  The move to {destination} needs attention{move.error ? `: ${move.error}` : "."}
                </>
              ) : (
                <>
                  Moving to {destination}: {stageText}. The source cluster runs it to the end;
                  closing this page changes nothing.
                </>
              )}
            </Text>

            {live ? (
              <CrossSiteTransferProgress
                name={vm.name}
                stage={stageText}
                bytes={move.bytes}
                total={move.total_bytes}
                rate={move.bytes_per_second}
                attention={attention}
              />
            ) : (
              <Text size="11px" role="status" c="dimmed">
                Move progress unavailable: waiting for fresh cluster master inventory.
              </Text>
            )}

            {failedRequest}

            {move.cancellable && !move.committed && (
              <Group gap="xs" align="center" wrap="wrap">
                <Tooltip
                  label={
                    cancelDisabledWhy ||
                    `Cancel the move of ${vm.name} and keep it on ${source}`
                  }
                  withArrow
                >
                  <Button
                    size="xs"
                    variant="light"
                    color="orange"
                    leftSection={<IconClose size={13} />}
                    disabled={busy || Boolean(cancelDisabledWhy)}
                    onClick={() => {
                      setActionError("");
                      setCancelOpen(true);
                    }}
                  >
                    Cancel move
                  </Button>
                </Tooltip>
                {cancelDisabledWhy && (
                  <Text size="11px" c="dimmed">
                    {cancelDisabledWhy}
                  </Text>
                )}
              </Group>
            )}
          </Stack>
        </InlineAlert>

        <CrossSiteCancelModal
          opened={cancelOpen}
          onClose={() => {
            if (!actionWorking) {
              setCancelOpen(false);
              setActionError("");
            }
          }}
          onConfirm={handleCancelConfirm}
          vmName={vm.name}
          sourceLabel={source}
          destinationLabel={destination}
          confirmLabel={awaitingReload ? "Reload status" : "Cancel move"}
          working={actionWorking}
          disabled={!awaitingReload && (busy || !live || Boolean(cancelPermWhy))}
          error={actionError}
        />
      </>
    );
  }

  // Fallback when no source master move record is currently present: show latest Controller request state.
  if (last?.status === "failed" && last.error) {
    return (
      <CrossSiteFailureNotice
        operationID={last.id}
        updatedAt={last.updated_at}
        onViewTask={() => onNavigate("activity", { tab: "tasks", item: last.id })}
      >
        Last move to another site failed: {last.error}
      </CrossSiteFailureNotice>
    );
  }
  if (last?.status === "needs_attention") {
    return (
      <InlineAlert tone="warn" py="xs" role="status">
        <Group justify="space-between" align="center" gap="xs" wrap="wrap">
          <Text size="xs" style={{ flex: 1, minWidth: 0 }}>
            The last move to another site needs attention; read its task in Tasks.
            {last.error ? ` ${last.error}` : ""}
          </Text>
          <Button
            size="compact-xs"
            variant="subtle"
            color="orange"
            rightSection={<IconOpenExternal size={14} />}
            onClick={() => onNavigate("activity", { tab: "tasks", item: last.id })}
          >
            View task
          </Button>
        </Group>
      </InlineAlert>
    );
  }
  if (last?.status === "queued" || last?.status === "dispatched" || last?.status === "running") {
    return (
      <InlineAlert
        tone="info"
        color="indigo"
        py="xs"
        role="status"
        icon={<IconSite size={15} />}
      >
        <Group justify="space-between" align="center" gap="xs" wrap="wrap">
          <Text size="xs" style={{ flex: 1, minWidth: 0 }}>
            Move to another site requested; waiting for the source cluster master.
            {last.error ? ` ${last.error}` : ""}
          </Text>
          <Button
            size="compact-xs"
            variant="subtle"
            color="indigo"
            rightSection={<IconOpenExternal size={14} />}
            onClick={() => onNavigate("activity", { tab: "tasks", item: last.id })}
          >
            View task
          </Button>
        </Group>
      </InlineAlert>
    );
  }

  return null;
}
