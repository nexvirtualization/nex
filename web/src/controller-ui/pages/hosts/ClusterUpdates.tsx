// SPDX-License-Identifier: AGPL-3.0-only
// Updates drawer of the Hosts & cluster page: each host's own Nex Core update, and the rolling
// update of every host in the cluster. Its confirmations open above it.
import {
  ActionIcon,
  Box,
  Button,
  Checkbox,
  Group,
  Modal,
  Radio,
  SegmentedControl,
  Stack,
  Text,
  TextInput,
  Title,
  Tooltip,
} from "@mantine/core";
import {
  IconClose,
  IconHosts,
  IconHostUpdate,
  IconPause,
  IconPower,
  IconRefresh,
  IconReturn,
  IconStart,
} from "../../../icons";
import { ConfirmModal, InlineAlert, statusTone, type ControllerPageProps } from "../..";
import { allows, clusterPlace, refusal } from "../../../access";
import { CHANNELS, channelChoices, channelLabel } from "../../../channel";
import type { RunningVMsPolicy } from "../../../cluster-types";
import { relativeTime, statusLabel } from "../../../labels";
import type { Cluster, Host } from "../../../types";
import { ResizableDrawer } from "../../ResizableDrawer";
import { useReturnFocus } from "../../use-return-focus";
import { computeImageActions, formatRelease, hostCoreVersion, hostImageFromInventory } from "./host-updates";
import { hostReporting, hostUpdateState } from "./hosts-summary";
import { rolloutTaskOpen, type ClusterUpdates } from "./use-cluster-updates";

const ROLLOUT_STAGE_LABELS: Record<string, string> = {
  pending: "Waiting to stage",
  staged: "Staged",
  maintenance: "Entering maintenance",
  drain: "Stopping VMs",
  activate: "Activating",
  boot: "Rebooting",
  confirm: "Confirming release",
  release: "Leaving maintenance",
  restart: "Restarting VMs",
  soak: "Soaking",
  done: "Updated",
  rolled_back: "Rolled back",
};

const ROLLOUT_EVAC_STAGE_LABELS: Record<string, string> = {
  drain: "Moving VMs to other hosts",
  restart: "Returning VMs",
};

const ROLLOUT_PHASE_LABELS: Record<string, string> = {
  staging: "Staging on every host",
  controller: "Controller first",
  hosts: "Updating hosts",
  finalize: "Finalized",
};

const ACTIVATED_STAGES = new Set(["boot", "confirm", "release", "restart", "soak", "done"]);

const RUNNING_VMS_CHOICES: { value: RunningVMsPolicy; label: string; hint: string }[] = [
  {
    value: "evacuate",
    label: "Move running VMs to other hosts",
    hint: "Empties each host via live migration, updates it, then returns VMs.",
  },
  {
    value: "shutdown",
    label: "Shut down running VMs",
    hint: "Shuts down gracefully, then restarts on the same host.",
  },
  {
    value: "refuse",
    label: "Wait for VMs to be stopped",
    hint: "Waits for operators to stop each host's VMs before updating.",
  },
];

const ROLLOUT_PHASE_STEPS: readonly { key: string; label: string }[] = [
  { key: "staging", label: "Stage images" },
  { key: "controller", label: "Controller" },
  { key: "hosts", label: "Update hosts" },
  { key: "finalize", label: "Finalize" },
];

function rolloutStageLabel(stage: string, runningVMs?: string): string {
  return (
    (runningVMs === "evacuate" ? ROLLOUT_EVAC_STAGE_LABELS[stage] : undefined) ??
    ROLLOUT_STAGE_LABELS[stage] ??
    stage
  );
}

type UpdatesProps = {
  ctx: ControllerPageProps["ctx"];
  activeCluster: Cluster;
  updates: ClusterUpdates;
};

export function UpdatesDrawer({ ctx, activeCluster, updates, opened, onClose, onRefresh }: UpdatesProps & {
  opened: boolean;
  onClose: () => void;
  onRefresh: () => void;
}) {
  const { canRollout, activeClusterHosts, checkingAllHosts, handleCheckAllHosts } = updates;
  const checkAllWhy = ctx.unavailable
    ? "Controller inventory is unavailable."
    : ctx.busy
      ? "Another operation is in progress."
      : "";
  return (
    <ResizableDrawer
      opened={opened}
      onClose={onClose}
      title="Updates"
      className="hosts-updates"
      defaultWidth={560}
      storageKey="nex.controller.updates.width"
    >
      <Group justify="space-between" gap="xs">
        {canRollout && activeClusterHosts.length > 0 && (
          <Tooltip label={checkAllWhy} disabled={!checkAllWhy}>
            <span style={{ display: "inline-flex" }}>
              <Button
                size="xs"
                variant="light"
                color="nexBlue"
                leftSection={<IconRefresh size={16} aria-hidden="true" />}
                loading={checkingAllHosts}
                disabled={Boolean(checkAllWhy)}
                onClick={() => void handleCheckAllHosts()}
              >
                Check all hosts
              </Button>
            </span>
          </Tooltip>
        )}
        <Button
          size="xs"
          variant="default"
          leftSection={<IconRefresh size={16} aria-hidden="true" />}
          onClick={onRefresh}
        >
          Refresh status
        </Button>
      </Group>

      <ul className="hosts-list" aria-label="Host updates">
        {activeClusterHosts.map((host) => (
          <li key={host.id}>
            <HostUpdateEntry ctx={ctx} host={host} isMaster={activeCluster.master_host_id === host.id} updates={updates} />
          </li>
        ))}
      </ul>

      <section className="hosts-updates-all" aria-label="Update every host">
        <Title order={3} fz={17}>
          Update every host
        </Title>
        <Text size="sm" c="dimmed" mt={2} mb="md">
          Hosts update one at a time, the master last.
        </Text>
        {canRollout ? (
          <RollingUpdate ctx={ctx} updates={updates} />
        ) : (
          <Text size="sm" c="dimmed">
            {refusal("roll out host updates")}
          </Text>
        )}
      </section>
    </ResizableDrawer>
  );
}

function HostUpdateEntry({ ctx, host, isMaster, updates }: {
  ctx: ControllerPageProps["ctx"];
  host: Host;
  isMaster: boolean;
  updates: ClusterUpdates;
}) {
  const { canRollout, hostUpdateBusy, runHostImageAction, openHostUpdateModal, channelBlocker, setChannelChange } = updates;
  const name = host.hostname || host.id;
  const image = hostImageFromInventory(host);
  const reporting = hostReporting(host, ctx.unavailable);
  const state = hostUpdateState(image, reporting);
  const actions = computeImageActions(image, reporting ? "fresh" : "stale");
  const busyKind = hostUpdateBusy[host.id] || "";
  const blocked = !canRollout || Boolean(busyKind) || ctx.busy;
  const why = (reason: string) =>
    !canRollout
      ? refusal("update hosts")
      : reason ||
        (busyKind ? "An update operation is already in progress." : ctx.busy ? "Another operation is in progress." : "");
  const channel = image?.channel;
  const channelWhy = channelBlocker(host);
  const release =
    state.label === "Update available" ? image?.available : state.waiting ? image?.staged : undefined;

  return (
    <div className="hosts-update">
      <Group gap={12} wrap="nowrap">
        <IconHosts size={34} aria-hidden="true" />
        <Box style={{ flex: 1, minWidth: 0 }}>
          <Text fw={700} truncate>
            {name}
          </Text>
          <Text size="sm" c="dimmed">
            {isMaster ? "Master, " : ""}
            {image?.booted ? image.booted.label : hostCoreVersion(host)}
            {image?.booted?.slot ? `, slot ${image.booted.slot}` : ""}
          </Text>
        </Box>
        <Box ta="right">
          <Text size="sm" fw={600} className="hosts-tone" data-tone={state.tone}>
            {state.label}
          </Text>
          {release && (
            <Text size="sm" c="dimmed">
              {formatRelease(release, false)}
            </Text>
          )}
        </Box>
      </Group>

      {image?.failure && state.tone !== "info" && (
        <InlineAlert tone="error" p="xs">
          {image.failure.message}
        </InlineAlert>
      )}

      <Group gap="xs">
        <Text size="sm" c="dimmed">
          Release channel
        </Text>
        <Tooltip label={channelWhy} disabled={!channelWhy}>
          <span style={{ display: "inline-flex" }}>
            {channel ? (
              <SegmentedControl
                size="xs"
                color="nexBlue"
                aria-label={`Release channel for ${name}`}
                value={channel}
                disabled={Boolean(channelWhy)}
                onChange={(next) => {
                  if (channelWhy || next === channel) return;
                  setChannelChange({
                    hostID: host.id, clusterID: host.cluster_id, name,
                    currentChannel: channel, baseURL: image.base_url, channel: next,
                  });
                }}
                data={channelChoices(channel).map((c) => ({ label: c.label, value: c.id }))}
              />
            ) : <Text size="sm">Unknown</Text>}
          </span>
        </Tooltip>
      </Group>

      <Group gap={6}>
        <Tooltip label={why(actions.check.why)} disabled={!why(actions.check.why)}>
          <span style={{ display: "inline-flex" }}>
            <Button
              size="xs"
              variant="default"
              loading={busyKind === "check"}
              disabled={blocked || !actions.check.enabled}
              onClick={() => void runHostImageAction(host, "check")}
            >
              Check
            </Button>
          </span>
        </Tooltip>
        {actions.apply.enabled && (
          <Tooltip label={why("")} disabled={!why("")}>
            <span style={{ display: "inline-flex" }}>
              <Button
                size="xs"
                color="nexBlue"
                leftSection={<IconHostUpdate size={16} aria-hidden="true" />}
                loading={busyKind === "apply"}
                disabled={blocked}
                onClick={() => void runHostImageAction(host, "apply")}
              >
                Download &amp; stage
              </Button>
            </span>
          </Tooltip>
        )}
        {actions.activate.enabled && (
          <Tooltip label={why("")} disabled={!why("")}>
            <span style={{ display: "inline-flex" }}>
              <Button
                size="xs"
                color="teal"
                leftSection={<IconPower size={16} aria-hidden="true" />}
                loading={busyKind === "activate"}
                disabled={blocked}
                onClick={() => openHostUpdateModal(host, "activate")}
              >
                Reboot into update…
              </Button>
            </span>
          </Tooltip>
        )}
        {actions.cancel.enabled && (
          <Tooltip label={why("")} disabled={!why("")}>
            <span style={{ display: "inline-flex" }}>
              <Button
                size="xs"
                variant="subtle"
                color="orange"
                loading={busyKind === "cancel"}
                disabled={blocked}
                onClick={() => void runHostImageAction(host, "cancel")}
              >
                Cancel
              </Button>
            </span>
          </Tooltip>
        )}
        {actions.rollback.enabled && !actions.apply.enabled && !actions.activate.enabled && (
          <Tooltip label={why("")} disabled={!why("")}>
            <span style={{ display: "inline-flex" }}>
              <Button
                size="xs"
                variant="subtle"
                color="red"
                leftSection={<IconReturn size={16} aria-hidden="true" />}
                disabled={blocked}
                onClick={() => openHostUpdateModal(host, "rollback")}
              >
                Roll back…
              </Button>
            </span>
          </Tooltip>
        )}
      </Group>
    </div>
  );
}

function RollingUpdate({ ctx, updates }: { ctx: ControllerPageProps["ctx"]; updates: ClusterUpdates }) {
  const { data } = ctx;
  const {
    swapWhy,
    activeClusterHosts,
    rolloutView,
    rollout,
    rolloutReadError,
    rolloutTask,
    rolloutTaskKind,
    rolloutError,
    rolloutBusy,
    rolloutTargetInput,
    setRolloutTargetInput,
    setRolloutPolicy,
    effectivePolicy,
    setRolloutConfirm,
    submitRolloutReq,
    submitRolloutControl,
    clusterUpdateSummary,
    targetRelease,
    wantedReleaseDisplay,
  } = updates;
  const wantedSequence = targetRelease.sequence;
  const rolloutLive =
    rolloutView && rolloutReadError ? { ...rolloutView, connection: "unreachable" } : rolloutView;
  const rolloutFresh = rolloutLive?.connection === "fresh";
  const rolloutActive = rollout?.state === "running" || rollout?.state === "paused";
  const rolloutUnsupported = Boolean(rolloutView && !rolloutView.supported);
  const rolloutAwaiting = Boolean(
    rolloutTask && rolloutTaskOpen(rolloutTask) && rolloutTask.status === "needs_attention",
  );

  return (
    <Stack gap="md">
      {rolloutReadError && (
        <InlineAlert tone="error">
          <Text size="sm">{rolloutReadError}</Text>
        </InlineAlert>
      )}

      {rolloutUnsupported && (
        <InlineAlert tone="warn" role="status">
          <Text size="sm">
            Rolling cluster updates need image updates on every host in this cluster.
            Update hosts one at a time in the list above instead.
          </Text>
        </InlineAlert>
      )}

      {rolloutLive && !rolloutFresh && (
        <InlineAlert tone="warn" role="status">
          <Text size="sm">
            Cluster master is {rolloutLive.connection}; rollout actions wait until it
            reconnects.
          </Text>
        </InlineAlert>
      )}

      {rolloutError && (
        <InlineAlert tone="error">
          <Text size="sm">{rolloutError}</Text>
        </InlineAlert>
      )}

      {rolloutTask && (
        <InlineAlert
          tone={
            rolloutTask.status === "failed"
              ? "error"
              : rolloutTask.status === "succeeded"
                ? "ok"
                : "info"
          }
          role="status"
        >
          <Text size="sm">
            Rollout task ({rolloutTaskKind || "update"}):{" "}
            <strong>
              {rolloutAwaiting
                ? "Waiting for cluster acknowledgement"
                : statusLabel(rolloutTask.status)}
            </strong>
            {rolloutTask.error ? `: ${rolloutTask.error}` : ""}
          </Text>
        </InlineAlert>
      )}

      {rollout && (() => {
        const waitWhy =
          ctx.busy || rolloutBusy
            ? "Another operation is in progress."
            : rolloutAwaiting
              ? "Waiting for cluster acknowledgement."
              : !rolloutFresh
                ? "Cluster master is not reporting."
                : "";
        const pauseWhy =
          waitWhy ||
          (rollout.pause_requested
            ? "Pause has already been requested."
            : rollout.state !== "running"
              ? "Rollout is not currently running."
              : "");
        const resumeWhy =
          swapWhy ||
          waitWhy ||
          (rollout.state !== "paused"
            ? "Rollout is not paused."
            : rollout.pause?.code === "abort_cleanup_pending"
              ? "Abort cleanup is pending."
              : "");
        const abortWhy = waitWhy || (!rolloutActive ? "No active rollout to abort." : "");
        const activeStepIdx = Math.max(
          0,
          ROLLOUT_PHASE_STEPS.findIndex((s) => s.key === rollout.phase),
        );
        return (
          <Stack gap="sm">
            <Group justify="space-between" align="center" wrap="wrap" gap="xs">
              <Group gap="xs" wrap="wrap">
                <Text fw={700}>
                  {(() => {
                    const known = clusterUpdateSummary.knownReleases.find(
                      (r) => r.sequence === rollout.sequence,
                    );
                    return known?.label
                      ? `${known.label} (seq ${rollout.sequence})`
                      : `Release seq ${rollout.sequence}`;
                  })()}
                </Text>
                <Text size="sm" fw={600} className="hosts-tone" data-tone={statusTone(rollout.state)}>
                  {statusLabel(rollout.state)}
                </Text>
                <Text size="sm" fw={600}>
                  {ROLLOUT_PHASE_LABELS[rollout.phase] || rollout.phase}
                </Text>
                <Text size="sm" c="dimmed">
                  Started {relativeTime(rollout.created_at)}
                </Text>
              </Group>

              <Group gap={6} wrap="wrap">
                <Tooltip label={pauseWhy || undefined} disabled={!pauseWhy}>
                  <span style={{ display: "inline-flex" }}>
                    <Button
                      size="xs"
                      variant="default"
                      leftSection={<IconPause size={14} aria-hidden="true" />}
                      disabled={Boolean(pauseWhy)}
                      onClick={() => void submitRolloutControl("pause")}
                    >
                      Pause
                    </Button>
                  </span>
                </Tooltip>
                <Tooltip label={resumeWhy || undefined} disabled={!resumeWhy}>
                  <span style={{ display: "inline-flex" }}>
                    <Button
                      size="xs"
                      color="nexBlue"
                      leftSection={<IconStart size={14} aria-hidden="true" />}
                      disabled={Boolean(resumeWhy)}
                      onClick={() => void submitRolloutControl("resume")}
                    >
                      Resume
                    </Button>
                  </span>
                </Tooltip>
                <Tooltip label={abortWhy || undefined} disabled={!abortWhy}>
                  <span style={{ display: "inline-flex" }}>
                    <Button
                      size="xs"
                      variant="light"
                      color="red"
                      leftSection={<IconClose size={12} aria-hidden="true" />}
                      disabled={Boolean(abortWhy)}
                      onClick={() => setRolloutConfirm({ action: "abort" })}
                    >
                      Abort…
                    </Button>
                  </span>
                </Tooltip>
              </Group>
            </Group>

            <div className="hosts-stepper" aria-label="Rollout progress">
              {ROLLOUT_PHASE_STEPS.map((step, idx) => {
                const state =
                  rollout.state === "completed" || idx < activeStepIdx
                    ? "done"
                    : idx === activeStepIdx
                      ? rollout.state === "paused"
                        ? "paused"
                        : "active"
                      : "upcoming";
                return (
                  <div key={step.key} className="hosts-step" data-state={state}>
                    <span className="hosts-step-bar" aria-hidden="true" />
                    <span className="hosts-step-label">
                      {idx + 1}. {step.label}
                    </span>
                  </div>
                );
              })}
            </div>

            {rollout.pause && (
              <InlineAlert
                tone={rollout.pause.code === "operator_paused" ? "info" : "error"}
                p="xs"
              >
                <Text size="sm">{rollout.pause.message}</Text>
              </InlineAlert>
            )}

            <div>
              {rollout.hosts.map((rh) => {
                const hName =
                  data.hosts.find((h) => h.id === rh.host_id)?.hostname || rh.host_id;
                const canRollBack =
                  rolloutFresh &&
                  rollout.state === "paused" &&
                  ACTIVATED_STAGES.has(rh.stage);
                const chipTone =
                  rh.stage === "done"
                    ? "ok"
                    : rh.stage === "rolled_back"
                      ? "bad"
                      : rh.stage === "pending"
                        ? "muted"
                        : "info";
                return (
                  <div key={rh.host_id} className="hosts-rollout-host">
                    <span className="hosts-dot" data-tone={chipTone} aria-hidden="true" />
                    <Text fw={600}>
                      {hName}
                    </Text>
                    <Text size="sm" c="dimmed">
                      {rolloutStageLabel(rh.stage, rollout.running_vms)}
                    </Text>
                    {canRollBack && (
                      <Tooltip label={waitWhy} disabled={!waitWhy}>
                        <span style={{ display: "inline-flex" }}>
                          <Button
                            size="xs"
                            variant="subtle"
                            color="red"
                            leftSection={<IconReturn size={12} aria-hidden="true" />}
                            disabled={Boolean(waitWhy)}
                            onClick={() =>
                              setRolloutConfirm({ action: "rollback_host", host: rh })
                            }
                          >
                            Roll back
                          </Button>
                        </span>
                      </Tooltip>
                    )}
                  </div>
                );
              })}
            </div>
          </Stack>
        );
      })()}

      {/* Start new rollout controls (when no rollout active) */}
      {!rolloutActive && (() => {
        const readinessWhy = ctx.busy
          ? "Another operation is in progress."
          : rolloutUnsupported
            ? "Every host in this cluster must support image updates."
            : !rolloutFresh
              ? "Cluster master is not reporting."
              : targetRelease.error
                ? targetRelease.error
                : !wantedSequence
                  ? "Click Check all hosts above to detect the latest release, or enter a version or sequence."
                  : "";
        const startRolloutWhy = swapWhy || readinessWhy;
        const detectedLabel = clusterUpdateSummary.recommended
          ? formatRelease(clusterUpdateSummary.recommended, false)
          : "";
        return (
          <Stack gap="md">
            <Stack gap={4}>
              <TextInput
                label="Target release"
                placeholder={
                  detectedLabel
                    ? `${detectedLabel} (detected)`
                    : "Paste version (e.g. 0.9.8-dev.122) or sequence"
                }
                value={rolloutTargetInput}
                onChange={(e) => setRolloutTargetInput(e.currentTarget.value)}
                error={targetRelease.error || undefined}
                disabled={rolloutBusy || ctx.busy}
                rightSection={
                  rolloutTargetInput ? (
                    <ActionIcon
                      size="xs"
                      variant="subtle"
                      color="gray"
                      aria-label="Clear target release"
                      onClick={() => setRolloutTargetInput("")}
                    >
                      <IconClose size={12} aria-hidden="true" />
                    </ActionIcon>
                  ) : undefined
                }
              />
              {!targetRelease.error && (
                <Text size="sm" c="dimmed">
                  {targetRelease.source === "detected" ? (
                    <>
                      Ready to roll out{" "}
                      <Text span ff="monospace" fw={600} c="var(--nex-text)">
                        {wantedReleaseDisplay}
                      </Text>{" "}
                      — leave blank to use it, or paste a version/sequence to override.
                    </>
                  ) : targetRelease.source === "manual" ? (
                    <>
                      Targeting{" "}
                      <Text span ff="monospace" fw={600} c="var(--nex-text)">
                        {wantedReleaseDisplay}
                      </Text>
                      .
                    </>
                  ) : clusterUpdateSummary.partialCandidate ? (
                    <>
                      <Text span ff="monospace" fw={600} c="var(--nex-text)">
                        {formatRelease(clusterUpdateSummary.partialCandidate, false)}
                      </Text>{" "}
                      found;{" "}
                      {clusterUpdateSummary.partialCandidate.missingHostNames.length > 0 && (
                        <>
                          check{" "}
                          {clusterUpdateSummary.partialCandidate.missingHostNames.join(", ")}{" "}
                          (or click Check all hosts)
                          {clusterUpdateSummary.partialCandidate.offlineHostNames.length > 0
                            ? " and "
                            : "."}
                        </>
                      )}
                      {clusterUpdateSummary.partialCandidate.offlineHostNames.length > 0 && (
                        <>
                          wait for{" "}
                          {clusterUpdateSummary.partialCandidate.offlineHostNames.join(", ")}{" "}
                          to reconnect before rolling out.
                        </>
                      )}
                    </>
                  ) : (
                    "No newer release reported yet. Click Check all hosts above to check for updates, or paste a version or sequence number."
                  )}
                </Text>
              )}
            </Stack>

            <Radio.Group
              label="Running virtual machines during host updates"
              value={effectivePolicy}
              onChange={(val) => setRolloutPolicy(val as RunningVMsPolicy)}
            >
              <Stack gap={10} mt={8}>
                {RUNNING_VMS_CHOICES.map((c) => (
                  <Radio
                    key={c.value}
                    value={c.value}
                    label={c.label}
                    description={c.hint}
                    disabled={rolloutBusy || (c.value === "evacuate" && activeClusterHosts.length < 2)}
                  />
                ))}
              </Stack>
            </Radio.Group>

            <Group gap="xs" wrap="wrap">
              <Tooltip label={readinessWhy || undefined} disabled={!readinessWhy}>
                <span style={{ display: "inline-flex" }}>
                  <Button
                    size="sm"
                    variant="default"
                    loading={rolloutBusy}
                    disabled={
                      ctx.busy ||
                      !rolloutFresh ||
                      rolloutUnsupported ||
                      !wantedSequence
                    }
                    onClick={() => void submitRolloutReq("check")}
                  >
                    Check readiness
                  </Button>
                </span>
              </Tooltip>
              <Tooltip label={startRolloutWhy || undefined} disabled={!startRolloutWhy}>
                <span style={{ display: "inline-flex" }}>
                  <Button
                    size="sm"
                    color="nexBlue"
                    leftSection={<IconStart size={14} aria-hidden="true" />}
                    loading={rolloutBusy}
                    disabled={
                      ctx.busy ||
                      !rolloutFresh ||
                      rolloutUnsupported ||
                      !wantedSequence ||
                      Boolean(swapWhy)
                    }
                    onClick={() => setRolloutConfirm({ action: "start" })}
                  >
                    Start rolling update
                  </Button>
                </span>
              </Tooltip>
            </Group>
          </Stack>
        );
      })()}
    </Stack>
  );
}

export function UpdateModals({ ctx, activeCluster, updates }: Omit<UpdatesProps, "activeCluster"> & { activeCluster?: Cluster }) {
  const { data } = ctx;
  const {
    activeClusterHosts,
    rolloutConfirm,
    setRolloutConfirm,
    rolloutBusy,
    submitRolloutReq,
    submitRolloutControl,
    wantedReleaseDisplay,
    hostUpdateModal,
    setHostUpdateModal,
    hostUpdateBusy,
    hostShutdownVMs,
    setHostShutdownVMs,
    hostUpdateModalError,
    runHostImageAction,
    channelWhy,
    channelChange,
    setChannelChange,
    handleHostChannelChange,
  } = updates;
  useReturnFocus(Boolean(rolloutConfirm || hostUpdateModal));

  return (
    <>
      {channelChange && (
        <ConfirmModal
          opened
          onClose={() => setChannelChange(null)}
          onConfirm={async () => {
            await handleHostChannelChange();
            setChannelChange((current) => (current === channelChange ? null : current));
          }}
          title="Change release channel"
          description={
            <>
              Move <strong>{channelChange.name}</strong> from{" "}
              <strong>{channelLabel(channelChange.currentChannel)}</strong> to{" "}
              <strong>{channelLabel(channelChange.channel)}</strong>?
            </>
          }
          targetName={channelChange.name}
          requireTypedConfirmation={false}
          confirmLabel="Change channel"
          confirmColor="nexBlue"
          disabled={Boolean(channelWhy)}
          error={hostUpdateBusy[channelChange.hostID] === "channel" ? undefined : channelWhy || undefined}
        >
          {!CHANNELS.some((c) => c.id === channelChange.currentChannel) && (
            <InlineAlert tone="warn">
              You can't choose {channelLabel(channelChange.currentChannel)} here again after this change.
            </InlineAlert>
          )}
        </ConfirmModal>
      )}

      {/* Rollout Start confirmation modal */}
      {activeCluster && rolloutConfirm?.action === "start" && (
        <Modal
          opened
          onClose={rolloutBusy ? () => {} : () => setRolloutConfirm(undefined)}
          title="Start rolling cluster update?"
          centered
          radius="md"
          closeOnClickOutside={!rolloutBusy}
          closeOnEscape={!rolloutBusy}
        >
          <Stack gap="md">
            <Text size="xs" c="dimmed">
              Update {activeClusterHosts.length}{" "}
              {activeClusterHosts.length === 1 ? "host" : "hosts"} in{" "}
              <strong style={{ color: "var(--nex-text)" }}>{activeCluster.name}</strong> to{" "}
              <strong style={{ color: "var(--nex-text)" }}>{wantedReleaseDisplay}</strong>? Each
              host reboots one at a time, master last.
            </Text>
            <Group justify="flex-end" gap="sm">
              <Button
                variant="default"
                disabled={rolloutBusy}
                onClick={() => setRolloutConfirm(undefined)}
              >
                Keep as is
              </Button>
              <Button
                color="nexBlue"
                leftSection={<IconStart size={14} aria-hidden="true" />}
                loading={rolloutBusy}
                onClick={() => void submitRolloutReq("start")}
              >
                Start update
              </Button>
            </Group>
          </Stack>
        </Modal>
      )}

      {/* Rollout Abort exact-target ConfirmModal */}
      {activeCluster && rolloutConfirm?.action === "abort" && (
        <ConfirmModal
          opened
          onClose={() => {
            if (!rolloutBusy) setRolloutConfirm(undefined);
          }}
          onConfirm={() => submitRolloutControl("abort")}
          title={`Abort cluster update on ${activeCluster.name}?`}
          description={
            <Text size="xs">
              Hosts that already finished stay on the new release. The host in progress is taken out
              of maintenance and any stopped virtual machines are restarted.
            </Text>
          }
          targetName={activeCluster.name}
          targetNoun="cluster"
          confirmLabel="Abort update"
          confirmColor="red"
          busy={rolloutBusy}
        />
      )}

      {/* Rollout Rollback Host exact-target ConfirmModal */}
      {activeCluster && rolloutConfirm?.action === "rollback_host" && rolloutConfirm.host && (
        <ConfirmModal
          opened
          onClose={() => {
            if (!rolloutBusy) setRolloutConfirm(undefined);
          }}
          onConfirm={() => submitRolloutControl("rollback_host", rolloutConfirm.host)}
          title={`Roll back ${data.hosts.find((h) => h.id === rolloutConfirm.host!.host_id)?.hostname || rolloutConfirm.host.host_id}?`}
          description={
            <Text size="xs">
              Reboots this host immediately into its previous A/B slot release.
            </Text>
          }
          targetName={
            data.hosts.find((h) => h.id === rolloutConfirm.host!.host_id)?.hostname ||
            rolloutConfirm.host.host_id
          }
          targetNoun="host"
          confirmLabel="Roll back host"
          confirmColor="red"
          busy={rolloutBusy}
        />
      )}

      {/* Per-host Reboot into update & Roll back modals */}
      {(() => {
        if (!hostUpdateModal) return null;
        const targetHost = data.hosts.find((h) => h.id === hostUpdateModal.host.id);
        if (!targetHost) return null;
        const img = hostImageFromInventory(targetHost);
        const hFresh =
          !ctx.unavailable &&
          !targetHost.revoked &&
          targetHost.connection === "fresh";
        const imgActions = computeImageActions(img, hFresh ? "fresh" : "stale");
        const permOk = allows(ctx.access, "updates.apply", clusterPlace(data, targetHost.cluster_id));
        const busy = Boolean(hostUpdateBusy[targetHost.id]);
        const hostName = targetHost.hostname || targetHost.id;

        if (hostUpdateModal.action === "activate") {
          const blocker = !permOk ? refusal("update hosts") : imgActions.activate.why;
          return (
            <Modal
              opened
              onClose={busy ? () => {} : () => setHostUpdateModal(null)}
              title={`Reboot ${hostName} into staged update?`}
              centered
              radius="md"
              closeOnClickOutside={!busy}
              closeOnEscape={!busy}
            >
              <Stack gap="md">
                <Text size="xs" c="dimmed">
                  The host restarts into{" "}
                  <strong style={{ color: "var(--nex-text)" }}>
                    {formatRelease(img?.staged)}
                  </strong>
                  . It gets three boot tries; if the new release does not pass its health check,
                  Nex Core automatically returns to the previous slot.
                </Text>
                <Checkbox
                  size="xs"
                  checked={hostShutdownVMs}
                  onChange={(e) => setHostShutdownVMs(e.currentTarget.checked)}
                  label="Shut down running guests gracefully first (otherwise the host refuses to reboot while any guest runs)"
                  disabled={busy}
                />
                {(hostUpdateModalError || blocker) && (
                  <InlineAlert tone="error">
                    <Text size="xs">{hostUpdateModalError || blocker}</Text>
                  </InlineAlert>
                )}
                <Group justify="flex-end" gap="sm">
                  <Button
                    variant="default"
                    disabled={busy}
                    onClick={() => setHostUpdateModal(null)}
                  >
                    Cancel
                  </Button>
                  <Button
                    color="teal"
                    loading={busy}
                    disabled={Boolean(blocker) || ctx.busy}
                    onClick={() =>
                      void runHostImageAction(targetHost, "activate", {
                        shutdownVMs: hostShutdownVMs,
                        fromModal: true,
                      })
                    }
                  >
                    Reboot into update
                  </Button>
                </Group>
              </Stack>
            </Modal>
          );
        }

        const rollbackBlocker = !permOk ? refusal("update hosts") : imgActions.rollback.why;
        return (
          <ConfirmModal
            opened
            onClose={() => {
              if (!busy) setHostUpdateModal(null);
            }}
            onConfirm={() =>
              runHostImageAction(targetHost, "rollback", {
                shutdownVMs: hostShutdownVMs,
                fromModal: true,
              })
            }
            title={`Roll back ${hostName} to previous release?`}
            description={
              <Text size="xs">
                Reboots <strong>{hostName}</strong> immediately into{" "}
                <strong>{formatRelease(img?.previous)}</strong>.
              </Text>
            }
            targetName={hostName}
            targetNoun="host"
            confirmLabel="Roll back and reboot"
            confirmColor="red"
            busy={busy}
            disabled={Boolean(rollbackBlocker) || ctx.busy}
            error={hostUpdateModalError || rollbackBlocker || undefined}
          >
            <Checkbox
              size="xs"
              checked={hostShutdownVMs}
              onChange={(e) => setHostShutdownVMs(e.currentTarget.checked)}
              label="Shut down running guests gracefully first"
              disabled={busy}
            />
          </ConfirmModal>
        );
      })()}
    </>
  );
}
