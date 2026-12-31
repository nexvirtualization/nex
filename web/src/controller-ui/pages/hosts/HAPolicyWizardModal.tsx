// SPDX-License-Identifier: AGPL-3.0-only
// 5-step High Availability Policy Wizard modal
// (General, Triggers, Return & placement, Limits, Review).
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import {
  Alert,
  Badge,
  Box,
  Button,
  Card,
  Checkbox,
  Collapse,
  Divider,
  Group,
  Loader,
  Modal,
  NumberInput,
  Radio,
  ScrollArea,
  Select,
  SimpleGrid,
  Stack,
  Stepper,
  Text,
  TextInput,
} from "@mantine/core";
import {
  IconChevronDown,
  IconChevronRight,
  IconDelete,
  IconPlus,
  IconProtected,
} from "../../../icons";
import { InlineAlert } from "../..";
import type { AppHardware } from "../../../apps-model";
import {
  actionLabels,
  allowedActions,
  appliesTo,
  defaultTrigger,
  generalIssue,
  hardwareIssue,
  limitsIssue,
  networkKind,
  normalizePolicy,
  returnIssue,
  returnLabels,
  slug,
  targetHint,
  triggerIssue,
  triggerKinds,
  triggerLabel,
  triggerSentence,
  type ApplicationHardware,
  type ClusterHA,
  type HAPolicy,
  type HATrigger,
} from "../../../ha-policy";
import type { VM, VMDevice } from "../../../managed";
import type { API, Host, PCIDevice } from "../../../types";
import { usbSelection, usbSelector, type HardwareUSB, type USBDevice, type VMUSBDevice } from "../../../vm-usb";
import { naturalCompare } from "../workloads/workloads-model";

export const APP_HARDWARE_CAPABILITY = "app-hardware-v2";

export type HardwareApplication = {
  id: string;
  name: string;
  services: string[];
  hardware?: AppHardware[];
};

const HARDWARE_MODES: Record<"devices" | "none" | "disallow", string> = {
  devices: "Use these devices",
  none: "Run without hardware",
  disallow: "Do not run on this host",
};

const toggled = (list: string[] | undefined, id: string, on: boolean) =>
  on ? [...(list ?? []), id] : (list ?? []).filter((x) => x !== id);

const deviceHostOf = (a: HardwareApplication, service: string) =>
  a.hardware?.find((h) => h.service === service)?.host_id;

type HostHWPayload = {
  pci?: { devices?: PCIDevice[] };
  usb?: HardwareUSB;
};

type Holder = {
  assigned_vm_id?: string;
  assigned_application_id?: string;
  assigned_application_service?: string;
};

function holderReason(d: Holder, applicationID: string, service: string): string {
  if (d.assigned_vm_id) return "In use by a VM";
  if (
    d.assigned_application_id &&
    (d.assigned_application_id !== applicationID || d.assigned_application_service !== service)
  ) {
    return `In use by application ${d.assigned_application_id} · ${d.assigned_application_service || "unknown service"}`;
  }
  return "";
}

function appPCIReason(d: PCIDevice, applicationID: string, service: string): string {
  return (
    holderReason(d, applicationID, service) ||
    (d.application_assignable
      ? ""
      : d.application_blocker || "This device is not available to applications")
  );
}

function appUSBReason(d: USBDevice, applicationID: string, service: string): string {
  return holderReason(d, applicationID, service) || (d.assignable ? "" : d.reason || "Not assignable");
}

function FallbackHostDevicesEditor({
  api,
  host,
  applicationID,
  service,
  devices,
  usbDevices,
  disabled,
  onChangePCI,
  onChangeUSB,
}: {
  api: API;
  host?: Host;
  applicationID: string;
  service: string;
  devices: VMDevice[];
  usbDevices: VMUSBDevice[];
  disabled: boolean;
  onChangePCI: (next: VMDevice[]) => void;
  onChangeUSB: (next: VMUSBDevice[]) => void;
}) {
  const apiRef = useRef(api);
  apiRef.current = api;
  const [hw, setHw] = useState<HostHWPayload | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!host || host.revoked || host.connection !== "fresh") {
      setHw(null);
      return;
    }
    let disposed = false;
    setLoading(true);
    setError("");
    apiRef
      .current<HostHWPayload>(`hosts/${encodeURIComponent(host.id)}/hardware`)
      .then((res) => {
        if (!disposed) setHw(res);
      })
      .catch((err) => {
        if (!disposed) setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (!disposed) setLoading(false);
      });
    return () => {
      disposed = true;
    };
  }, [host?.id, host?.connection, host?.revoked]);

  const pciList = hw?.pci?.devices ?? [];
  const usbList = hw?.usb?.devices ?? [];
  const hostCapOk = Boolean(host?.capabilities?.includes(APP_HARDWARE_CAPABILITY));

  return (
    <Stack gap="xs" pl="md" mt="xs">
      {!hostCapOk && (
        <Text size="11px" c="dimmed">
          This host does not report <Text span ff="monospace">{APP_HARDWARE_CAPABILITY}</Text>.
        </Text>
      )}
      {loading && (
        <Group gap={6}>
          <Loader size={12} color="nexBlue" />
          <Text size="11px" c="dimmed">
            Loading host PCI &amp; USB devices…
          </Text>
        </Group>
      )}
      {error && (
        <Text size="11px" style={{ color: "var(--nex-delta-negative)" }}>
          Could not read host devices: {error}
        </Text>
      )}

      {pciList.length > 0 && (
        <Stack gap={4}>
          <Text size="11px" fw={600} c="dimmed">
            PCI devices
          </Text>
          {pciList.map((d) => {
            const selected = devices.some((x) => x.address === d.address);
            const blocker = appPCIReason(d, applicationID, service);
            return (
              <Checkbox
                key={d.address}
                size="xs"
                checked={selected}
                disabled={disabled || (!selected && Boolean(blocker))}
                label={`${d.vendor} ${d.class} [${d.address} ${d.vendor_id}:${d.device_id}]${blocker && !selected ? `: ${blocker}` : ""}`}
                onChange={(e) => {
                  if (e.currentTarget.checked) {
                    onChangePCI([
                      ...devices,
                      {
                        address: d.address,
                        vendor_id: d.vendor_id,
                        device_id: d.device_id,
                        name: `${d.vendor} ${d.class}`.trim(),
                      },
                    ]);
                  } else {
                    onChangePCI(devices.filter((x) => x.address !== d.address));
                  }
                }}
              />
            );
          })}
        </Stack>
      )}

      {usbList.length > 0 && (
        <Stack gap={4}>
          <Text size="11px" fw={600} c="dimmed">
            USB devices
          </Text>
          {usbList.map((u) => {
            const key = `${u.bus}:${u.address}:${u.device.vendor_id}:${u.device.product_id}`;
            const selected = usbDevices.some(
              (x) =>
                x.device &&
                x.device.vendor_id === u.device.vendor_id &&
                x.device.product_id === u.device.product_id &&
                (!x.device.serial || x.device.serial === u.device.serial),
            );
            const blocker = appUSBReason(u, applicationID, service);
            return (
              <Checkbox
                key={key}
                size="xs"
                checked={selected}
                disabled={disabled || (!selected && Boolean(blocker))}
                label={`${u.name || `${u.device.vendor_id}:${u.device.product_id}`} [${u.device.vendor_id}:${u.device.product_id}${u.device.serial ? ` · ${u.device.serial}` : ""}]${blocker && !selected ? `: ${blocker}` : ""}`}
                onChange={(e) => {
                  if (e.currentTarget.checked) {
                    onChangeUSB([...usbDevices, usbSelection(u, "device")]);
                  } else {
                    onChangeUSB(
                      usbDevices.filter(
                        (x) =>
                          !(
                            x.device &&
                            x.device.vendor_id === u.device.vendor_id &&
                            x.device.product_id === u.device.product_id &&
                            (!x.device.serial || x.device.serial === u.device.serial)
                          ),
                      ),
                    );
                  }
                }}
              />
            );
          })}
        </Stack>
      )}

      {(devices.length > 0 || usbDevices.length > 0) && !pciList.length && !usbList.length && !loading && (
        <Text size="11px" c="dimmed">
          Saved devices:{" "}
          {[
            ...devices.map((d) => `${d.name || d.address} [${d.address}]`),
            ...usbDevices.map((u) => `${u.name} [${usbSelector(u)}]`),
          ].join(", ")}
        </Text>
      )}
    </Stack>
  );
}

function TriggerEditorCard({
  trigger,
  hosts,
  disabled,
  onChange,
  onRemove,
}: {
  trigger: HATrigger;
  hosts: Host[];
  disabled: boolean;
  onChange: (patch: Partial<HATrigger>) => void;
  onRemove: () => void;
}) {
  const network = networkKind(trigger.kind);
  const issue = triggerIssue(trigger);
  const updateAction = (patch: Partial<HATrigger["action"]>) =>
    onChange({ action: { ...trigger.action, ...patch } });

  return (
    <Card className="nex-card" padding="sm" radius="md">
      <Stack gap="sm">
        <Group justify="space-between" align="center" wrap="nowrap">
          <Badge size="sm" variant="light" color="nexBlue" radius="sm">
            {triggerLabel(trigger.kind)}
          </Badge>
          <Button
            type="button"
            size="compact-xs"
            variant="subtle"
            color="red"
            leftSection={<IconDelete size={14} />}
            disabled={disabled}
            onClick={onRemove}
          >
            Remove
          </Button>
        </Group>

        {network && (
          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
            <TextInput
              size="xs"
              label="Target"
              placeholder={targetHint[trigger.kind]}
              value={trigger.target ?? ""}
              disabled={disabled}
              onChange={(e) => onChange({ target: e.currentTarget.value })}
            />
            <Select
              size="xs"
              label="Run the check from"
              value={trigger.from_host_id ?? ""}
              disabled={disabled}
              data={[
                { value: "", label: "Cluster master" },
                ...hosts.map((h) => ({ value: h.id, label: h.hostname || h.id })),
              ]}
              onChange={(val) => onChange({ from_host_id: val || undefined })}
            />
          </SimpleGrid>
        )}

        {trigger.kind !== "host-down" && (
          <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="sm">
            <NumberInput
              size="xs"
              label="Check every (seconds)"
              min={10}
              max={3600}
              value={trigger.interval_seconds ?? ""}
              disabled={disabled}
              onChange={(val) =>
                onChange({ interval_seconds: typeof val === "number" ? val : undefined })
              }
            />
            <NumberInput
              size="xs"
              label="Timeout (seconds)"
              min={1}
              max={60}
              value={trigger.timeout_seconds ?? ""}
              disabled={disabled}
              onChange={(val) =>
                onChange({ timeout_seconds: typeof val === "number" ? val : undefined })
              }
            />
            <NumberInput
              size="xs"
              label="Failures in a row"
              min={1}
              max={10}
              value={trigger.failures ?? ""}
              disabled={disabled}
              onChange={(val) => onChange({ failures: typeof val === "number" ? val : undefined })}
            />
          </SimpleGrid>
        )}

        {trigger.kind === "http" && (
          <Stack gap="xs">
            <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="sm">
              <NumberInput
                size="xs"
                label="Expected status"
                placeholder="Any 2xx or 3xx"
                min={100}
                max={599}
                value={trigger.expect_status ?? ""}
                disabled={disabled}
                onChange={(val) =>
                  onChange({ expect_status: typeof val === "number" ? val : undefined })
                }
              />
              <TextInput
                size="xs"
                label="Page must contain"
                maxLength={256}
                value={trigger.expect_text ?? ""}
                disabled={disabled}
                onChange={(e) => onChange({ expect_text: e.currentTarget.value })}
              />
              <NumberInput
                size="xs"
                label="Slowest answer (ms)"
                placeholder="No limit"
                min={100}
                max={60000}
                value={trigger.max_response_ms ?? ""}
                disabled={disabled}
                onChange={(val) =>
                  onChange({ max_response_ms: typeof val === "number" ? val : undefined })
                }
              />
            </SimpleGrid>
            <Checkbox
              size="xs"
              checked={Boolean(trigger.skip_tls_verify)}
              disabled={disabled}
              label="Skip TLS verification (self-signed certificate)"
              onChange={(e) => onChange({ skip_tls_verify: e.currentTarget.checked })}
            />
          </Stack>
        )}

        <Group align="flex-end" gap="md" wrap="wrap">
          <Select
            size="xs"
            label="Then"
            value={trigger.action.kind}
            disabled={disabled}
            data={(allowedActions[trigger.kind] || []).map((a) => ({
              value: a,
              label: actionLabels[a] ?? a,
            }))}
            onChange={(val) => {
              if (val) updateAction({ kind: val });
            }}
            style={{ flex: "1 1 200px" }}
          />
          <Checkbox
            size="xs"
            mb={6}
            checked={Boolean(trigger.action.ask) && trigger.action.kind !== "notify"}
            disabled={disabled || trigger.action.kind === "notify"}
            label="Ask before acting"
            onChange={(e) => updateAction({ ask: e.currentTarget.checked })}
          />
        </Group>

        {issue && (
          <InlineAlert tone="error" radius="sm" p="xs">
            <Text size="xs">{issue}</Text>
          </InlineAlert>
        )}
      </Stack>
    </Card>
  );
}

export type HAPolicyWizardModalProps = {
  opened: boolean;
  policy: HAPolicy;
  isNew: boolean;
  ha: ClusterHA;
  vms: VM[];
  hosts: Host[];
  api: API;
  applications: HardwareApplication[];
  hardwareSupported: boolean;
  onSave: (policy: HAPolicy, makeDefault: boolean) => Promise<void>;
  onClose: () => void;
};

export function HAPolicyWizardModal({
  opened,
  policy,
  isNew,
  ha,
  vms,
  hosts,
  api,
  applications,
  hardwareSupported,
  onSave,
  onClose,
}: HAPolicyWizardModalProps) {
  const [draft, setDraft] = useState<HAPolicy>(policy);
  const [tagsText, setTagsText] = useState((policy.tags ?? []).join(", "));
  const [makeDefault, setMakeDefault] = useState(!isNew && ha.default_policy_id === policy.id);
  const [step, setStep] = useState(0);
  const [vmSearch, setVmSearch] = useState("");
  const [triggerKind, setTriggerKind] = useState(triggerKinds[0].kind);
  const [appHwOpen, setAppHwOpen] = useState(Boolean(policy.application_hardware?.length));
  const [appServiceChoice, setAppServiceChoice] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const wasOpenedRef = useRef(false);

  // Guard initialization with wasOpenedRef so SSE refreshes never reset an open wizard.
  useEffect(() => {
    const justOpened = opened && !wasOpenedRef.current;
    wasOpenedRef.current = opened;
    if (!justOpened) return;
    setDraft(policy);
    setTagsText((policy.tags ?? []).join(", "));
    setMakeDefault(!isNew && ha.default_policy_id === policy.id);
    setStep(0);
    setVmSearch("");
    setTriggerKind(triggerKinds[0].kind);
    setAppHwOpen(Boolean(policy.application_hardware?.length));
    setAppServiceChoice("");
    setBusy(false);
    setError("");
  }, [opened, policy, isNew, ha.default_policy_id]);

  const edit = (patch: Partial<HAPolicy>) => setDraft((prev) => ({ ...prev, ...patch }));
  const triggers = draft.triggers ?? [];
  const setTrigger = (idx: number, patch: Partial<HATrigger>) =>
    edit({ triggers: triggers.map((t, n) => (n === idx ? { ...t, ...patch } : t)) });
  const hasTrigger = (kind: string) => triggers.some((t) => t.kind === kind);

  const stepIssue = [
    generalIssue(draft) || hardwareIssue(draft),
    triggers.length
      ? (triggers.map(triggerIssue).find(Boolean) ?? "")
      : draft.application_hardware?.length
        ? ""
        : "Add at least one trigger.",
    returnIssue(draft),
    limitsIssue(draft),
    "",
  ][step];

  const otherPolicyName = (vmID: string) =>
    ha.policies?.find((p) => p.id !== draft.id && p.vm_ids?.includes(vmID))?.name;

  const filteredVMs = useMemo(
    () =>
      vms
        .filter((v) => v.name.toLowerCase().includes(vmSearch.trim().toLowerCase()))
        .sort((a, b) => naturalCompare(a.name, b.name)),
    [vms, vmSearch],
  );

  const knownTags = useMemo(
    () => [...new Set(vms.flatMap((v) => v.spec?.tags ?? []))].sort(),
    [vms],
  );

  const quiet = draft.limits.quiet_hours;
  const updateLimits = (patch: Partial<HAPolicy["limits"]>) =>
    edit({ limits: { ...draft.limits, ...patch } });

  const saved = useMemo(
    () =>
      normalizePolicy({
        ...draft,
        id: draft.id || slug(draft.name, ha.policies?.map((p) => p.id)),
      }),
    [draft, ha.policies],
  );

  const appServiceOptions = useMemo(() => {
    const existing = draft.application_hardware ?? [];
    return applications.flatMap((a) =>
      a.services.map((service) => {
        const val = JSON.stringify([a.id, service]);
        const inactive = !deviceHostOf(a, service);
        const taken = existing.some((v) => v.application_id === a.id && v.service === service);
        return {
          value: val,
          label: `${a.name} · ${service}${inactive ? " (no devices)" : ""}`,
          disabled: taken,
        };
      }),
    );
  }, [applications, draft.application_hardware]);

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (busy || stepIssue) return;
    if (step < 4) {
      setStep((s) => s + 1);
      return;
    }
    setBusy(true);
    setError("");
    try {
      await onSave(saved, makeDefault);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  };

  const renderHostCheckList = (field: "preferred_host_ids" | "avoid_host_ids", label: string) => (
    <Box p="sm" className="nex-subtle-box" bdrs="sm">
      <Stack gap="xs">
        <Text size="xs" fw={600}>
          {label}
        </Text>
        {hosts.length === 0 ? (
          <Text size="xs" c="dimmed">
            No hosts in this cluster.
          </Text>
        ) : (
          hosts.map((h) => (
            <Checkbox
              key={h.id}
              size="xs"
              disabled={busy}
              checked={Boolean(draft.placement[field]?.includes(h.id))}
              label={h.hostname || h.id}
              onChange={(e) =>
                edit({
                  placement: {
                    ...draft.placement,
                    [field]: toggled(draft.placement[field], h.id, e.currentTarget.checked),
                  },
                })
              }
            />
          ))
        )}
      </Stack>
    </Box>
  );

  const hostName = (id: string) => hosts.find((h) => h.id === id)?.hostname || id;

  return (
    <Modal
      opened={opened}
      onClose={busy ? () => {} : onClose}
      title={
        <Group gap="xs" wrap="nowrap">
          <IconProtected size={28} />
          <div>
            <Text fw={700} size="sm">
              {isNew ? "Create HA policy" : `Edit policy · ${policy.name}`}
            </Text>
            <Text size="xs" c="dimmed">
              Step {step + 1} of 5 · Stored on the cluster master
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
      <form onSubmit={handleSubmit}>
        <Stack gap="md">
          <Stepper
            active={step}
            onStepClick={(next) => {
              if (!busy && next < step) setStep(next);
            }}
            size="xs"
            color="nexBlue"
            styles={{
              steps: { flexWrap: "wrap", rowGap: "var(--mantine-spacing-xs)" },
            }}
          >
            <Stepper.Step label="General" />
            <Stepper.Step label="Triggers" />
            <Stepper.Step label="Return & placement" />
            <Stepper.Step label="Limits" />
            <Stepper.Step label="Review" />
          </Stepper>

          {error && (
            <InlineAlert tone="error">
              <Text size="xs">{error}</Text>
            </InlineAlert>
          )}

          {/* General settings */}
          {step === 0 && (
            <Stack gap="sm">
              <TextInput
                size="xs"
                label="Policy name"
                required
                maxLength={200}
                value={draft.name}
                disabled={busy}
                onChange={(e) => edit({ name: e.currentTarget.value })}
                data-autofocus
              />

              <Stack gap={4}>
                <TextInput
                  size="xs"
                  label="Tags"
                  description="Every VM with one of these tags follows this policy, unless another policy names it directly."
                  placeholder="database, web"
                  value={tagsText}
                  disabled={busy}
                  onChange={(e) => {
                    const val = e.currentTarget.value;
                    setTagsText(val);
                    edit({ tags: val.split(/[\s,]+/).filter(Boolean) });
                  }}
                />
                {knownTags.length > 0 && (
                  <Group gap={4} wrap="wrap">
                    <Text size="11px" c="dimmed">
                      Cluster VM tags:
                    </Text>
                    {knownTags.map((tag) => {
                      const active = (draft.tags ?? []).includes(tag);
                      return (
                        <Badge
                          key={tag}
                          component="button"
                          type="button"
                          aria-pressed={active}
                          disabled={busy}
                          size="xs"
                          variant={active ? "filled" : "light"}
                          color="nexBlue"
                          radius="sm"
                          className="mantine-focus-auto"
                          style={{ cursor: busy ? "not-allowed" : "pointer", border: "none" }}
                          onClick={() => {
                            if (busy) return;
                            const nextTags = active
                              ? (draft.tags ?? []).filter((t) => t !== tag)
                              : [...new Set([...(draft.tags ?? []).filter(Boolean), tag])];
                            edit({ tags: nextTags });
                            setTagsText(nextTags.join(", "));
                          }}
                        >
                          {tag}
                        </Badge>
                      );
                    })}
                  </Group>
                )}
              </Stack>

              <Box p="sm" className="nex-subtle-box" bdrs="sm">
                <Stack gap="xs">
                  <Group justify="space-between" align="center">
                    <Text size="xs" fw={600}>
                      Direct VM assignment ({draft.vm_ids?.length ?? 0} selected)
                    </Text>
                  </Group>
                  <TextInput
                    size="xs"
                    placeholder="Search VMs by name"
                    aria-label="Search VMs by name"
                    value={vmSearch}
                    disabled={busy}
                    onChange={(e) => setVmSearch(e.currentTarget.value)}
                  />
                  <ScrollArea.Autosize mah={160}>
                    <Stack gap={6}>
                      {filteredVMs.map((v) => {
                        const existing = otherPolicyName(v.id);
                        return (
                          <Checkbox
                            key={v.id}
                            size="xs"
                            disabled={busy}
                            checked={Boolean(draft.vm_ids?.includes(v.id))}
                            label={
                              <Group gap={6} wrap="wrap">
                                <Text size="xs">{v.name}</Text>
                                {existing && (
                                  <Text size="11px" c="dimmed">
                                    currently in {existing}
                                  </Text>
                                )}
                              </Group>
                            }
                            onChange={(e) =>
                              edit({ vm_ids: toggled(draft.vm_ids, v.id, e.currentTarget.checked) })
                            }
                          />
                        );
                      })}
                      {filteredVMs.length === 0 && (
                        <Group justify="space-between" align="center" gap="xs" wrap="wrap">
                          <Text size="xs" c="dimmed">
                            {vmSearch.trim()
                              ? `No VMs match "${vmSearch.trim()}".`
                              : "No VMs in this cluster."}
                          </Text>
                          {vmSearch.trim() && (
                            <Button
                              type="button"
                              size="compact-xs"
                              variant="subtle"
                              color="nexBlue"
                              disabled={busy}
                              onClick={() => setVmSearch("")}
                            >
                              Clear filter
                            </Button>
                          )}
                        </Group>
                      )}
                    </Stack>
                  </ScrollArea.Autosize>
                </Stack>
              </Box>

              {/* Optional Application hardware fallback */}
              <Box
                p="xs"
                style={{
                  border: "1px solid var(--nex-border-subtle)",
                  borderRadius: "var(--mantine-radius-sm)",
                }}
              >
                <Button
                  type="button"
                  size="compact-xs"
                  variant="subtle"
                  color="gray"
                  leftSection={
                    appHwOpen ? <IconChevronDown size={13} /> : <IconChevronRight size={13} />
                  }
                  onClick={() => setAppHwOpen((v) => !v)}
                >
                  Application hardware fallback (optional)
                  {draft.application_hardware?.length
                    ? ` · ${draft.application_hardware.length} configured`
                    : ""}
                </Button>
                <Collapse in={appHwOpen}>
                  <Stack gap="sm" mt="xs">
                    {!hardwareSupported && (
                      <InlineAlert tone="warn" radius="sm" p="xs">
                        <Text size="xs">
                          The cluster master is not ready for application hardware. Check its Core
                          update and fallback images.
                        </Text>
                      </InlineAlert>
                    )}
                    <Text size="xs" c="dimmed">
                      Choose what a service with passthrough devices does on hosts other than its
                      device host. Hosts not listed run the service without hardware. These choices
                      apply even when automatic HA is off.
                    </Text>
                    <Group align="flex-end" gap="xs" wrap="wrap">
                      <Select
                        size="xs"
                        label="Add application service"
                        placeholder="Select a service"
                        value={appServiceChoice || null}
                        disabled={busy || !hardwareSupported}
                        data={appServiceOptions}
                        onChange={(val) => setAppServiceChoice(val || "")}
                        style={{ flex: "1 1 220px" }}
                      />
                      <Button
                        type="button"
                        size="xs"
                        variant="default"
                        disabled={busy || !hardwareSupported || !appServiceChoice}
                        onClick={() => {
                          if (!appServiceChoice) return;
                          const [application_id, service] = JSON.parse(appServiceChoice) as [
                            string,
                            string,
                          ];
                          edit({
                            application_hardware: [
                              ...(draft.application_hardware ?? []),
                              { application_id, service, hosts: [] },
                            ],
                          });
                          setAppServiceChoice("");
                        }}
                      >
                        Add service
                      </Button>
                    </Group>

                    {(draft.application_hardware ?? []).map((entry, idx) => {
                      const app = applications.find((a) => a.id === entry.application_id);
                      const deviceHost = app && deviceHostOf(app, entry.service);
                      const hostIDs = [
                        ...new Set([
                          ...hosts.map((h) => h.id),
                          ...entry.hosts.map((h) => h.host_id),
                        ]),
                      ].filter((id) => id !== deviceHost);
                      const updateHosts = (nextHosts: ApplicationHardware["hosts"]) =>
                        edit({
                          application_hardware: (draft.application_hardware ?? []).map((item, i) =>
                            i === idx ? { ...item, hosts: nextHosts } : item,
                          ),
                        });
                      return (
                        <Card
                          key={`${entry.application_id}:${entry.service}`}
                          className="nex-card"
                          padding="xs"
                          radius="sm"
                        >
                          <Stack gap="xs">
                            <Group justify="space-between" align="center">
                              <Text size="xs" fw={600}>
                                {app?.name || `${entry.application_id} (unknown application)`} ·{" "}
                                {entry.service}
                              </Text>
                              <Button
                                type="button"
                                size="compact-xs"
                                variant="subtle"
                                color="red"
                                disabled={busy || !hardwareSupported}
                                onClick={() =>
                                  edit({
                                    application_hardware: (draft.application_hardware ?? []).filter(
                                      (_, i) => i !== idx,
                                    ),
                                  })
                                }
                              >
                                Remove service
                              </Button>
                            </Group>
                            {app && !deviceHost && (
                              <Text size="11px" c="dimmed">
                                Inactive: this service has no passthrough devices.
                              </Text>
                            )}
                            {deviceHost && (
                              <Text size="11px" c="dimmed">
                                {hostName(deviceHost)}: Uses the application&apos;s devices
                              </Text>
                            )}
                            {hostIDs.map((hid) => {
                              const hObj = hosts.find((h) => h.id === hid);
                              const mapping = entry.hosts.find((x) => x.host_id === hid);
                              const rest = entry.hosts.filter((x) => x.host_id !== hid);
                              return (
                                <Box key={hid}>
                                  <Select
                                    size="xs"
                                    label={hObj?.hostname || `${hid} (unknown host)`}
                                    value={mapping?.mode ?? "none"}
                                    disabled={busy || !hardwareSupported}
                                    data={Object.entries(HARDWARE_MODES).map(([mode, text]) => ({
                                      value: mode,
                                      label: text,
                                    }))}
                                    onChange={(val) => {
                                      if (!val || val === "none") updateHosts(rest);
                                      else
                                        updateHosts([
                                          ...rest,
                                          { host_id: hid, mode: val as "devices" | "disallow" },
                                        ]);
                                    }}
                                  />
                                  {mapping?.mode === "devices" && (
                                    <FallbackHostDevicesEditor
                                      api={api}
                                      host={hObj}
                                      applicationID={entry.application_id}
                                      service={entry.service}
                                      devices={mapping.devices ?? []}
                                      usbDevices={mapping.usb_devices ?? []}
                                      disabled={busy || !hardwareSupported}
                                      onChangePCI={(devices) =>
                                        updateHosts([...rest, { ...mapping, devices }])
                                      }
                                      onChangeUSB={(usb_devices) =>
                                        updateHosts([...rest, { ...mapping, usb_devices }])
                                      }
                                    />
                                  )}
                                </Box>
                              );
                            })}
                          </Stack>
                        </Card>
                      );
                    })}
                  </Stack>
                </Collapse>
              </Box>

              <Checkbox
                size="xs"
                checked={makeDefault}
                disabled={busy}
                label="Set as the default policy, for VMs no policy names or tags"
                onChange={(e) => setMakeDefault(e.currentTarget.checked)}
              />
            </Stack>
          )}

          {/* Triggers */}
          {step === 1 && (
            <Stack gap="sm">
              <Text size="xs" c="dimmed">
                These triggers and actions apply to VMs only. Application hardware fallback uses the
                service mappings; it does not use guest-agent checks or live VM moves.
              </Text>

              {triggers.map((t, i) => (
                <TriggerEditorCard
                  key={t.id}
                  trigger={t}
                  hosts={hosts}
                  disabled={busy}
                  onChange={(patch) => setTrigger(i, patch)}
                  onRemove={() => edit({ triggers: triggers.filter((_, n) => n !== i) })}
                />
              ))}

              {triggers.length === 0 && (
                <Alert color="gray" variant="light" radius="md">
                  <Text size="xs">
                    {draft.application_hardware?.length
                      ? "No VM triggers configured."
                      : "A policy needs at least one trigger."}
                  </Text>
                </Alert>
              )}

              <Box p="sm" className="nex-subtle-box" bdrs="sm">
                <Stack gap="xs">
                  <Group align="flex-end" gap="sm" wrap="wrap">
                    <Select
                      size="xs"
                      label="Add a trigger"
                      value={triggerKind}
                      disabled={busy}
                      data={triggerKinds.map((k) => ({
                        value: k.kind,
                        label: k.label,
                        disabled: k.kind === "host-down" && hasTrigger(k.kind),
                      }))}
                      onChange={(val) => {
                        if (val) setTriggerKind(val);
                      }}
                      style={{ flex: "1 1 200px" }}
                    />
                    <Button
                      type="button"
                      size="xs"
                      variant="light"
                      color="nexBlue"
                      leftSection={<IconPlus size={13} />}
                      disabled={busy || (triggerKind === "host-down" && hasTrigger(triggerKind))}
                      onClick={() =>
                        edit({
                          triggers: [
                            ...triggers,
                            defaultTrigger(
                              triggerKind,
                              triggers.map((t) => t.id),
                            ),
                          ],
                        })
                      }
                    >
                      Add trigger
                    </Button>
                  </Group>
                  <Text size="11px" c="dimmed">
                    {triggerKinds.find((k) => k.kind === triggerKind)?.help}
                    {triggerKind === "host-down" && hasTrigger(triggerKind)
                      ? " This policy already has one."
                      : ""}
                  </Text>
                </Stack>
              </Box>
            </Stack>
          )}

          {/* Return and placement */}
          {step === 2 && (
            <Stack gap="md">
              <Radio.Group
                size="xs"
                label="When the original host is back"
                value={draft.return.mode}
                onChange={(mode) =>
                  edit({
                    return:
                      mode === "stay"
                        ? { mode }
                        : { mode, after_minutes: draft.return.after_minutes || 10 },
                  })
                }
              >
                <Group gap="md" mt={6} wrap="wrap">
                  {Object.entries(returnLabels).map(([mode, label]) => (
                    <Radio key={mode} size="xs" value={mode} label={label} disabled={busy} />
                  ))}
                </Group>
              </Radio.Group>

              {draft.return.mode !== "stay" && (
                <NumberInput
                  size="xs"
                  label="Minutes the host must be healthy first"
                  min={1}
                  max={1440}
                  value={draft.return.after_minutes ?? ""}
                  disabled={busy}
                  maw={240}
                  onChange={(val) =>
                    edit({
                      return: {
                        ...draft.return,
                        after_minutes: typeof val === "number" ? val : undefined,
                      },
                    })
                  }
                />
              )}

              <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
                {renderHostCheckList("preferred_host_ids", "Preferred hosts")}
                {renderHostCheckList("avoid_host_ids", "Hosts to avoid")}
              </SimpleGrid>

              <Checkbox
                size="xs"
                checked={Boolean(draft.placement.spread)}
                disabled={busy}
                label="Keep these VMs on different hosts"
                onChange={(e) =>
                  edit({
                    placement: {
                      ...draft.placement,
                      spread: e.currentTarget.checked || undefined,
                    },
                  })
                }
              />
            </Stack>
          )}

          {/* Limits */}
          {step === 3 && (
            <Stack gap="md">
              <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="sm">
                <NumberInput
                  size="xs"
                  label="Priority (0 to 100; higher restarts first)"
                  min={0}
                  max={100}
                  value={draft.limits.priority ?? ""}
                  disabled={busy}
                  onChange={(val) =>
                    updateLimits({ priority: typeof val === "number" ? val : undefined })
                  }
                />
                <NumberInput
                  size="xs"
                  label="Most actions per hour, per VM"
                  min={1}
                  max={60}
                  value={draft.limits.max_actions_per_hour ?? ""}
                  disabled={busy}
                  onChange={(val) =>
                    updateLimits({
                      max_actions_per_hour: typeof val === "number" ? val : NaN,
                    })
                  }
                />
                <NumberInput
                  size="xs"
                  label="Cooldown between actions (minutes)"
                  min={0}
                  max={1440}
                  value={draft.limits.cooldown_minutes ?? ""}
                  disabled={busy}
                  onChange={(val) =>
                    updateLimits({ cooldown_minutes: typeof val === "number" ? val : undefined })
                  }
                />
              </SimpleGrid>

              <Checkbox
                size="xs"
                checked={Boolean(quiet)}
                disabled={busy}
                label="Only notify during quiet hours"
                onChange={(e) =>
                  updateLimits({
                    quiet_hours: e.currentTarget.checked
                      ? {
                          start: "22:00",
                          end: "06:00",
                          time_zone: Intl.DateTimeFormat().resolvedOptions().timeZone,
                        }
                      : undefined,
                  })
                }
              />

              {quiet && (
                <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="sm">
                  <TextInput
                    size="xs"
                    type="time"
                    label="From"
                    value={quiet.start}
                    disabled={busy}
                    onChange={(e) =>
                      updateLimits({ quiet_hours: { ...quiet, start: e.currentTarget.value } })
                    }
                  />
                  <TextInput
                    size="xs"
                    type="time"
                    label="To"
                    value={quiet.end}
                    disabled={busy}
                    onChange={(e) =>
                      updateLimits({ quiet_hours: { ...quiet, end: e.currentTarget.value } })
                    }
                  />
                  <TextInput
                    size="xs"
                    label="Time zone"
                    value={quiet.time_zone}
                    disabled={busy}
                    onChange={(e) =>
                      updateLimits({ quiet_hours: { ...quiet, time_zone: e.currentTarget.value } })
                    }
                  />
                </SimpleGrid>
              )}

              <Checkbox
                size="xs"
                checked={Boolean(draft.exclude_from_balancing)}
                disabled={busy}
                label="Exclude these VMs from balancing"
                onChange={(e) => edit({ exclude_from_balancing: e.currentTarget.checked })}
              />
            </Stack>
          )}

          {/* Review */}
          {step === 4 && (
            <Card className="nex-card" padding="md" radius="md">
              <Stack gap="xs">
                <Group justify="space-between" align="center" wrap="wrap">
                  <Text fw={700} size="sm">
                    {saved.name}
                  </Text>
                  {makeDefault && (
                    <Badge size="xs" variant="light" color="nexBlue" radius="sm">
                      Default policy
                    </Badge>
                  )}
                </Group>

                <Text size="xs" c="dimmed">
                  {appliesTo(saved) || "No VMs named yet."}
                  {makeDefault ? " Default policy for VMs no policy names or tags." : ""}
                </Text>

                {saved.application_hardware && saved.application_hardware.length > 0 && (
                  <>
                    <Divider />
                    <Stack gap={4}>
                      <Text size="xs" fw={600}>
                        Application hardware fallback
                      </Text>
                      {saved.application_hardware.map((a) => {
                        const app = applications.find((x) => x.id === a.application_id);
                        const devHost = app && deviceHostOf(app, a.service);
                        return (
                          <Box key={`${a.application_id}:${a.service}`}>
                            <Text size="xs" fw={600}>
                              {app?.name || a.application_id} · {a.service}
                            </Text>
                            {a.hosts
                              .filter((h) => h.host_id !== devHost)
                              .map((h) => (
                                <Text
                                  key={h.host_id}
                                  size="11px"
                                  pl="sm"
                                  c="dimmed"
                                >
                                  {hostName(h.host_id)}: {HARDWARE_MODES[h.mode]}
                                  {h.mode === "devices"
                                    ? ` · ${[
                                        ...(h.devices ?? []).map(
                                          (d) =>
                                            `${d.name || d.address} [${d.address} ${d.vendor_id}:${d.device_id}]`,
                                        ),
                                        ...(h.usb_devices ?? []).map(
                                          (u) => `${u.name} [${usbSelector(u)}]`,
                                        ),
                                      ].join(", ")}`
                                    : ""}
                                </Text>
                              ))}
                          </Box>
                        );
                      })}
                    </Stack>
                  </>
                )}

                <Divider />

                <Stack gap={4}>
                  <Text size="xs" fw={600}>
                    Triggers ({saved.triggers?.length ?? 0})
                  </Text>
                  {(saved.triggers ?? []).map((t) => (
                    <Text key={t.id} size="xs">
                      • {triggerSentence(t)}
                    </Text>
                  ))}
                </Stack>

                <Divider />

                <Text size="xs" c="dimmed">
                  {saved.return.mode === "stay"
                    ? "Moved VMs stay where they are."
                    : saved.return.mode === "move-back"
                      ? `Moved VMs move back after the original host has been healthy for ${saved.return.after_minutes} minutes.`
                      : `You are asked to move VMs back after the original host has been healthy for ${saved.return.after_minutes} minutes.`}
                </Text>

                <Text size="xs" c="dimmed">
                  Priority {saved.limits.priority ?? 0} · At most {saved.limits.max_actions_per_hour}{" "}
                  actions an hour per VM, {saved.limits.cooldown_minutes ?? 0} minutes apart
                  {saved.limits.quiet_hours
                    ? `; only notifying from ${saved.limits.quiet_hours.start} to ${saved.limits.quiet_hours.end} (${saved.limits.quiet_hours.time_zone})`
                    : ""}
                  .{saved.exclude_from_balancing ? " Excluded from balancing." : ""}
                </Text>
              </Stack>
            </Card>
          )}

          {stepIssue && (
            <InlineAlert tone="error">
              <Text size="xs">{stepIssue}</Text>
            </InlineAlert>
          )}

          <Group justify="space-between" align="center" mt={4}>
            <Button type="button" variant="default" disabled={busy} onClick={onClose}>
              Cancel
            </Button>
            <Group gap="sm">
              <Button
                type="button"
                variant="default"
                disabled={busy || step === 0}
                onClick={() => setStep((s) => Math.max(0, s - 1))}
              >
                Back
              </Button>
              <Button
                type="submit"
                color="nexBlue"
                loading={busy}
                disabled={busy || Boolean(stepIssue)}
              >
                {step < 4 ? "Next" : isNew ? "Create policy" : "Save policy"}
              </Button>
            </Group>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}
