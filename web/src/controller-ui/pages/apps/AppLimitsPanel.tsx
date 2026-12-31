// SPDX-License-Identifier: AGPL-3.0-only
// How an application's copies update, restart, check their health and use CPU and memory.
// Core renders these into the Swarm deploy; a field left empty keeps Core's or the package's default.
import { useEffect, useState, type ReactNode } from "react";
import {
  Accordion,
  ActionIcon,
  Button,
  Checkbox,
  Group,
  NumberInput,
  Paper,
  Select,
  SimpleGrid,
  Stack,
  Text,
  TextInput,
} from "@mantine/core";
import { IconDelete, IconPlus } from "../../../icons";
import type { AppHealthCheck, AppRedundancy, AppResources } from "../../../apps-model";

// A number field where empty means 0, Core's default. scale converts the shown unit to the stored
// one (1000 for CPUs to millicores, 1024 for GiB to MiB); the typed text is kept so "0." survives.
function Amount({
  label,
  value,
  onChange,
  max,
  min = 0,
  scale = 1,
  placeholder = "Default",
}: {
  label: string;
  value?: number;
  onChange: (n: number) => void;
  max: number;
  min?: number;
  scale?: number;
  placeholder?: string;
}) {
  const [text, setText] = useState<string | number>(value ? value / scale : "");
  const stored = (t: string | number) => Math.round(Number(t || 0) * scale);
  useEffect(() => {
    if (stored(text) !== (value ?? 0)) setText(value ? value / scale : "");
  }, [value]); // only an outside change of value replaces what was typed
  const belowMiB = scale === 1024 && Number(text) > 0 && stored(text) === 0;
  return (
    <NumberInput
      size="xs"
      label={label}
      min={min}
      max={max}
      allowDecimal={scale !== 1}
      allowNegative={false}
      placeholder={placeholder}
      value={text}
      error={belowMiB ? "Enter at least 1 MiB (0.0009765625 GiB)." : undefined}
      onChange={(v) => {
        setText(v);
        const n = stored(v);
        onChange(Number.isFinite(n) ? n : 0);
      }}
    />
  );
}

const healthKind = (h: AppHealthCheck) =>
  h.disable ? "off" : h.http_path !== undefined ? "http" : h.command !== undefined ? "command" : "package";

// scalable is whether the package can run several copies.
export function AppLimitsPanel({
  redundancy,
  services,
  scalable,
  defaultOpen,
  onChange,
}: {
  redundancy: AppRedundancy;
  services: string[];
  scalable: boolean;
  defaultOpen: boolean;
  onChange: (r: AppRedundancy) => void;
}) {
  const r = redundancy;
  const set = (patch: Partial<AppRedundancy>) => onChange({ ...r, ...patch });
  const update = r.update ?? {};
  const restart = r.restart ?? {};

  // One row per part; each part appears at most once in a list.
  function rows<T extends { service: string }>(
    items: T[],
    addLabel: string,
    save: (items: T[]) => void,
    render: (item: T, patch: (p: Partial<T>) => void) => ReactNode,
    colsFor?: (item: T) => number
  ) {
    const free = services.filter((s) => !items.some((i) => i.service === s));
    return (
      <Stack gap="xs">
        {items.map((item, i) => {
          const patch = (p: Partial<T>) => save(items.map((x, n) => (n === i ? { ...x, ...p } : x)));
          return (
            <Paper key={item.service || i} p="xs" radius="md" withBorder>
              <Stack gap="xs">
                <Group gap="xs" align="flex-end" wrap="nowrap">
                  <Select
                    size="xs"
                    label="Part"
                    style={{ flex: 1 }}
                    value={item.service || null}
                    data={services.filter((s) => s === item.service || free.includes(s))}
                    onChange={(v) => patch({ service: v ?? "" } as Partial<T>)}
                  />
                  <ActionIcon
                    variant="subtle"
                    color="red"
                    size="input-xs"
                    aria-label={`Remove ${item.service || "row"}`}
                    onClick={() => save(items.filter((_, n) => n !== i))}
                  >
                    <IconDelete size={14} aria-hidden="true" />
                  </ActionIcon>
                </Group>
                <SimpleGrid cols={{ base: 1, sm: colsFor ? colsFor(item) : 2 }} spacing="xs">
                  {render(item, patch)}
                </SimpleGrid>
              </Stack>
            </Paper>
          );
        })}
        {free.length > 0 && (
          <Group>
            <Button
              size="compact-xs"
              variant="light"
              leftSection={<IconPlus size={12} />}
              onClick={() => save([...items, { service: free[0] } as T])}
            >
              {addLabel}
            </Button>
          </Group>
        )}
      </Stack>
    );
  }

  return (
    <Accordion variant="contained" radius="md" defaultValue={defaultOpen ? "limits" : null}>
      <Accordion.Item value="limits">
        <Accordion.Control>
          <Text size="xs" fw={700}>
            Updates, restarts, health checks and limits
          </Text>
        </Accordion.Control>
        <Accordion.Panel>
          <Stack gap="md">
            {/* Only parts that run several copies are replaced copy by copy; one copy stops first. */}
            {scalable && (
              <Stack gap="xs">
                <Text size="xs" fw={700}>
                  Updates
                </Text>
                <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="xs">
                  <Select
                    size="xs"
                    label="Order"
                    value={update.order ?? ""}
                    data={[
                      { value: "", label: "Default" },
                      { value: "start-first", label: "Start the new copy before stopping the old one" },
                      { value: "stop-first", label: "Stop the old copy first" },
                    ]}
                    onChange={(v) =>
                      set({ update: { ...update, order: (v ?? "") as typeof update.order } })
                    }
                  />
                  <Select
                    size="xs"
                    label="If an update fails"
                    value={update.failure_action ?? ""}
                    data={[
                      { value: "", label: "Default (go back to the old version)" },
                      { value: "rollback", label: "Go back to the old version" },
                      { value: "pause", label: "Pause the update" },
                      { value: "continue", label: "Carry on" },
                    ]}
                    onChange={(v) =>
                      set({
                        update: { ...update, failure_action: (v ?? "") as typeof update.failure_action },
                      })
                    }
                  />
                  <Amount
                    label="Copies replaced at a time"
                    max={32}
                    value={update.parallelism}
                    onChange={(parallelism) => set({ update: { ...update, parallelism } })}
                  />
                  <Amount
                    label="Wait between copies (seconds)"
                    max={3600}
                    value={update.delay_seconds}
                    onChange={(delay_seconds) => set({ update: { ...update, delay_seconds } })}
                  />
                  <Amount
                    label="Watch each new copy for (seconds)"
                    max={3600}
                    value={update.monitor_seconds}
                    onChange={(monitor_seconds) => set({ update: { ...update, monitor_seconds } })}
                  />
                </SimpleGrid>
              </Stack>
            )}

            <Stack gap="xs">
              <Text size="xs" fw={700}>
                Restarts
              </Text>
              <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="xs">
                <Select
                  size="xs"
                  label="Restart a copy"
                  value={restart.condition ?? ""}
                  data={[
                    { value: "", label: "Default (whenever it stops)" },
                    { value: "on-failure", label: "When it fails" },
                    { value: "any", label: "Whenever it stops" },
                    { value: "none", label: "Never" },
                  ]}
                  onChange={(v) =>
                    set({ restart: { ...restart, condition: (v ?? "") as typeof restart.condition } })
                  }
                />
                <Amount
                  label="Wait before restarting (seconds)"
                  max={3600}
                  value={restart.delay_seconds}
                  onChange={(delay_seconds) => set({ restart: { ...restart, delay_seconds } })}
                />
                <Amount
                  label="Restarts allowed"
                  max={100}
                  placeholder="No limit"
                  value={restart.max_attempts}
                  onChange={(max_attempts) => set({ restart: { ...restart, max_attempts } })}
                />
                <Amount
                  label="Counted over (seconds)"
                  max={86400}
                  value={restart.window_seconds}
                  onChange={(window_seconds) => set({ restart: { ...restart, window_seconds } })}
                />
              </SimpleGrid>
            </Stack>

            <Stack gap="xs">
              <Text size="xs" fw={700}>
                Health checks
              </Text>
              <Text size="xs" c="dimmed">
                A part keeps its package&apos;s own check unless you change it here. A copy that stays
                unhealthy is replaced.
              </Text>
              {rows(r.health ?? [], "Change a health check", (health) => set({ health }), (h, patch) => (
                <>
                  <Select
                    size="xs"
                    label="Check"
                    value={healthKind(h)}
                    data={[
                      { value: "package", label: "The package's own check" },
                      { value: "command", label: "Run a command" },
                      { value: "http", label: "Fetch a web page" },
                      { value: "off", label: "Turn it off" },
                    ]}
                    onChange={(kind) =>
                      patch({
                        command: kind === "command" ? "" : undefined,
                        http_path: kind === "http" ? "/" : undefined,
                        port: kind === "http" ? h.port : undefined,
                        disable: kind === "off" || undefined,
                        ...(kind === "off"
                          ? {
                              interval_seconds: undefined,
                              timeout_seconds: undefined,
                              retries: undefined,
                              start_period_seconds: undefined,
                            }
                          : {}),
                      })
                    }
                  />
                  {healthKind(h) === "command" && (
                    <TextInput
                      size="xs"
                      label="Command"
                      required
                      maxLength={256}
                      ff="monospace"
                      placeholder="curl -f http://localhost/"
                      value={h.command ?? ""}
                      onChange={(e) => patch({ command: e.currentTarget.value })}
                    />
                  )}
                  {healthKind(h) === "http" && (
                    <>
                      <TextInput
                        size="xs"
                        label="Path"
                        required
                        maxLength={256}
                        ff="monospace"
                        value={h.http_path ?? ""}
                        onChange={(e) => patch({ http_path: e.currentTarget.value })}
                      />
                      <Amount
                        label="Port inside it"
                        min={1}
                        max={65535}
                        placeholder=""
                        value={h.port}
                        onChange={(port) => patch({ port })}
                      />
                    </>
                  )}
                  {healthKind(h) !== "off" && (
                    <>
                      <Amount
                        label="Every (seconds)"
                        max={3600}
                        value={h.interval_seconds}
                        onChange={(interval_seconds) => patch({ interval_seconds })}
                      />
                      <Amount
                        label="Timeout (seconds)"
                        max={600}
                        value={h.timeout_seconds}
                        onChange={(timeout_seconds) => patch({ timeout_seconds })}
                      />
                      <Amount
                        label="Failures before unhealthy"
                        max={20}
                        value={h.retries}
                        onChange={(retries) => patch({ retries })}
                      />
                      <Amount
                        label="Grace after start (seconds)"
                        max={3600}
                        value={h.start_period_seconds}
                        onChange={(start_period_seconds) => patch({ start_period_seconds })}
                      />
                    </>
                  )}
                </>
              ), (h) => (healthKind(h) === "off" ? 1 : 2))}
            </Stack>

            <Stack gap="xs">
              <Text size="xs" fw={700}>
                CPU and memory
              </Text>
              <Text size="xs" c="dimmed">
                Limits and reservations apply to each copy, inside what the hosts let applications
                use. Shared memory counts against the copy&apos;s memory.{" "}
                A field left empty, and Run an init process left unticked, keeps the package&apos;s own setting.
              </Text>
              {rows<AppResources>(r.resources ?? [], "Limit a part", (resources) => set({ resources }), (x, patch) => (
                <>
                  <Amount
                    label="CPU limit (CPUs)"
                    max={256}
                    scale={1000}
                    placeholder="None"
                    value={x.cpu_millis}
                    onChange={(cpu_millis) => patch({ cpu_millis })}
                  />
                  <Amount
                    label="Memory limit (GiB)"
                    max={4096}
                    scale={1024}
                    placeholder="None"
                    value={x.memory_mib}
                    onChange={(memory_mib) => patch({ memory_mib })}
                  />
                  <Amount
                    label="CPU reserved (CPUs)"
                    max={256}
                    scale={1000}
                    placeholder="None"
                    value={x.reserve_cpu_millis}
                    onChange={(reserve_cpu_millis) => patch({ reserve_cpu_millis })}
                  />
                  <Amount
                    label="Memory reserved (GiB)"
                    max={4096}
                    scale={1024}
                    placeholder="None"
                    value={x.reserve_memory_mib}
                    onChange={(reserve_memory_mib) => patch({ reserve_memory_mib })}
                  />
                  <Amount
                    label="Shared memory (GiB)"
                    max={Math.min(16384, x.memory_mib || 16384) / 1024}
                    scale={1024}
                    value={x.shared_memory_mib}
                    onChange={(shared_memory_mib) => patch({ shared_memory_mib })}
                  />
                  <Amount
                    label="Open files limit"
                    min={1024}
                    max={1048576}
                    value={x.open_files}
                    onChange={(open_files) => patch({ open_files })}
                  />
                  <Amount
                    label="Wait before stopping (seconds)"
                    min={1}
                    max={3600}
                    value={x.stop_seconds}
                    onChange={(stop_seconds) => patch({ stop_seconds })}
                  />
                  <Group align="center" mt={{ base: 4, sm: 0 }} mih={{ sm: 30 }} style={{ alignSelf: "end" }}>
                    <Checkbox
                      size="xs"
                      label="Run an init process"
                      checked={Boolean(x.init)}
                      onChange={(e) => patch({ init: e.currentTarget.checked || undefined })}
                    />
                  </Group>
                </>
              ))}
            </Stack>
          </Stack>
        </Accordion.Panel>
      </Accordion.Item>
    </Accordion>
  );
}

const orderWords = {
  "start-first": "start the new copy, then stop the old one",
  "stop-first": "stop the old copy, then start the new one",
};
const failureWords = { rollback: "roll back", pause: "pause", continue: "carry on" };
const restartWords = { "on-failure": "when a copy fails", any: "whenever a copy stops", none: "never" };
const cores = (millis: number) => `${millis / 1000} CPU`;
const mib = (n: number) => (n >= 1024 ? `${+(n / 1024).toFixed(2)} GiB` : `${n} MiB`);
// Parts are strings or a falsy field (0, false, undefined) that was not chosen.
const sentence = (parts: unknown[]) => {
  const text = parts.filter((p): p is string => typeof p === "string" && p !== "").join(", ");
  return text ? text[0].toUpperCase() + text.slice(1) : "Default";
};

// The chosen update, restart, health and limit settings in words, one row per thing changed.
export function redundancyRows(r: AppRedundancy = {}): [string, string][] {
  const u = r.update ?? {};
  const re = r.restart ?? {};
  const out: [string, string][] = [];
  if (Object.values(u).some(Boolean)) {
    out.push(["Updates", sentence([
      u.order && orderWords[u.order],
      u.parallelism && `${u.parallelism} at a time`,
      u.delay_seconds && `${u.delay_seconds} s apart`,
      u.monitor_seconds && `watched for ${u.monitor_seconds} s`,
      u.failure_action && `on failure, ${failureWords[u.failure_action]}`,
    ])]);
  }
  if (Object.values(re).some(Boolean)) {
    out.push(["Restarts", sentence([
      re.condition && restartWords[re.condition],
      re.delay_seconds && `after ${re.delay_seconds} s`,
      re.max_attempts && `at most ${re.max_attempts} times${re.window_seconds ? ` in ${re.window_seconds} s` : ""}`,
    ])]);
  }
  for (const h of r.health ?? []) {
    out.push([`Health check (${h.service})`, h.disable ? "Off" : sentence([
      h.http_path ? `fetches ${h.http_path} on port ${h.port}` : h.command ? `runs ${h.command}` : "the package's own",
      h.interval_seconds && `every ${h.interval_seconds} s`,
      h.timeout_seconds && `times out after ${h.timeout_seconds} s`,
      h.retries && `${h.retries} tries`,
      h.start_period_seconds && `${h.start_period_seconds} s to start`,
    ])]);
  }
  for (const x of r.resources ?? []) {
    out.push([`Limits (${x.service})`, sentence([
      x.cpu_millis && `at most ${cores(x.cpu_millis)}`,
      x.memory_mib && `at most ${mib(x.memory_mib)}`,
      x.reserve_cpu_millis && `keeps ${cores(x.reserve_cpu_millis)}`,
      x.reserve_memory_mib && `keeps ${mib(x.reserve_memory_mib)}`,
      x.shared_memory_mib && `${mib(x.shared_memory_mib)} shared memory`,
      x.open_files && `${x.open_files} open files`,
      x.stop_seconds && `${x.stop_seconds} s to stop`,
      x.init && "runs an init process",
    ])]);
  }
  return out;
}
