// SPDX-License-Identifier: AGPL-3.0-only
// The schedule, retention and destination steps of the backup policy editor.
import { Button, Group, NumberInput, SegmentedControl, Select, Text, TextInput } from "@mantine/core";
import { repositoryHealth, repositoryTarget, weekdayLabels, type BackupRepository } from "../../../backup-types";
import { backupKindLabel } from "../../../labels";
import { GoogleDriveIcon, repositoryOption } from "./GoogleDriveConnect";
import { DRIVE_HOURS, HOUR_STEPS, LOCAL_TZ, TIME_ZONES, chooseRepository, driveLimitText, plural, policyStatus, type Frequency, type PolicyForm, type ScheduledRun } from "./policy-model";

// Leaving a number field keeps what was typed, so a wrong number is refused instead of changed.
const keepTyped = { clampBehavior: "none", trimLeadingZeroesOnBlur: false } as const;
const helpBelow = { inputWrapperOrder: ["label", "input", "description", "error"] as ("label" | "input" | "description" | "error")[] };

type StepProps = { form: PolicyForm; disabled: boolean; onChange: (change: Partial<PolicyForm>) => void };

const two = (n: number | string) => String(n).padStart(2, "0");

export function ScheduleStep({ form, disabled, onChange, runs, drive }: StepProps & {
  runs: ScheduledRun[];
  // The chosen repository is on Google Drive, which takes at most two runs a day.
  drive: boolean;
}) {
  const zones = TIME_ZONES.includes(form.time_zone) ? TIME_ZONES : [form.time_zone, ...TIME_ZONES];
  const status = policyStatus(form);
  return (
    <div className="bp-fields">
      <div>
        <Text size="sm" fw={500} mb={4} id="bp-repeat">Repeat</Text>
        <SegmentedControl
          aria-labelledby="bp-repeat"
          value={form.frequency}
          disabled={disabled}
          onChange={(frequency) => onChange({ frequency: frequency as Frequency, hours_before: undefined, ...(drive && frequency === "hourly" ? { every_hours: DRIVE_HOURS } : {}) })}
          data={[
            { value: "hourly", label: drive ? `Every ${DRIVE_HOURS} hours` : "Hourly" },
            { value: "daily", label: "Daily" },
            { value: "weekly", label: "Weekly" },
            { value: "monthly", label: "Monthly" },
          ]}
        />
      </div>
      {form.frequency === "weekly" && (
        <div role="group" aria-labelledby="bp-days">
          <Text size="sm" fw={500} mb={4} id="bp-days">Days</Text>
          <Group gap={6}>
            {weekdayLabels.map((label, day) => {
              const on = form.weekdays.includes(day);
              return (
                <Button key={label} type="button" size="compact-sm" variant={on ? "filled" : "default"} aria-pressed={on} disabled={disabled}
                  onClick={() => onChange({ weekdays: on ? form.weekdays.filter((d) => d !== day) : [...form.weekdays, day].sort() })}>
                  {label}
                </Button>
              );
            })}
          </Group>
        </div>
      )}
      <div className="bp-field-row">
        {form.frequency === "hourly" && (!drive || form.every_hours < DRIVE_HOURS) && (
          <Select
            label="Interval"
            value={String(form.every_hours)}
            disabled={disabled}
            allowDeselect={false}
            onChange={(hours) => hours && onChange({ every_hours: Number(hours), hours_before: undefined })}
            data={HOUR_STEPS.filter((h) => !drive || h >= DRIVE_HOURS).map((h) => ({ value: String(h), label: h === 1 ? "Every hour" : `Every ${h} hours` }))}
          />
        )}
        {form.frequency === "monthly" && (
          <NumberInput label="Day of month (1–28)" min={1} max={28} {...keepTyped} value={form.month_day} disabled={disabled}
            onChange={(month_day) => onChange({ month_day })} />
        )}
        {form.frequency === "hourly" ? (
          <NumberInput label="Minute (0–59)" min={0} max={59} {...keepTyped} value={form.minute} disabled={disabled}
            onChange={(minute) => onChange({ minute })} />
        ) : (
          <TextInput label="Start time" type="time" disabled={disabled}
            value={form.hour === "" || form.minute === "" ? "" : `${two(form.hour)}:${two(form.minute)}`}
            onChange={(e) => {
              const [hour, minute] = e.currentTarget.value.split(":");
              onChange(minute ? { hour: Number(hour), minute: Number(minute) } : { hour: "", minute: "" });
            }} />
        )}
        <Select
          label="Time zone"
          searchable
          allowDeselect={false}
          value={form.time_zone}
          disabled={disabled}
          onChange={(time_zone) => time_zone && onChange({ time_zone })}
          data={zones.map((z) => ({ value: z, label: z.replace(/_/g, " ") }))}
        />
      </div>
      {runs.length > 0 && (
        <div>
          <Text size="sm" fw={500} mb={4}>Next runs</Text>
          <ol className="bp-runs">{runs.map((run) => <li key={run.at}>{run.label}</li>)}</ol>
          <Text size="xs" c="dimmed">
            {status === "active"
              ? form.time_zone === LOCAL_TZ ? "" : `Times are in ${form.time_zone.replace(/_/g, " ")}.`
              : `The policy is ${status === "off" ? "off" : "paused"}, so these runs are skipped.`}
          </Text>
        </div>
      )}
    </div>
  );
}

export function RetentionStep({ form, disabled, onChange }: StepProps) {
  return (
    <div className="bp-fields">
      <div className="bp-field-row">
        <NumberInput label="Keep latest backups per workload" min={0} max={365} {...keepTyped} {...helpBelow} value={form.keep_latest} disabled={disabled}
          onChange={(keep_latest) => onChange({ keep_latest })} description="0 to 365. 0 keeps by days only." />
        <NumberInput label="Keep backups for days" min={0} max={3650} {...keepTyped} {...helpBelow} value={form.keep_days} disabled={disabled}
          onChange={(keep_days) => onChange({ keep_days })} description="0 to 3650. 0 turns this off." />
      </div>
      <Text size="xs" c="dimmed">With both set, a backup stays while either one covers it.</Text>
    </div>
  );
}

export function DestinationStep({ form, disabled, onChange, repos, ownCapture }: StepProps & {
  repos: BackupRepository[];
  // Selected VMs whose saved override keeps its own capture mode.
  ownCapture: number;
}) {
  const repo = repos.find((r) => r.id === form.repository_id);
  const everyTwelve = repo?.kind === "gdrive" && form.frequency === "hourly" && form.every_hours === DRIVE_HOURS;
  return (
    <div className="bp-fields">
      <Select
        label="Backup repository"
        placeholder="Choose a repository"
        {...helpBelow}
        value={form.repository_id || null}
        disabled={disabled}
        onChange={(id) => onChange(chooseRepository(form, id ?? "", repos))}
        data={repos.map((r) => ({ value: r.id, label: `${r.name} (${backupKindLabel(r.kind)} · ${repositoryHealth(r)})` }))}
        leftSection={repo?.kind === "gdrive" ? <GoogleDriveIcon size={18} /> : undefined}
        renderOption={repositoryOption(repos)}
        description={repo ? repositoryTarget(repo) : repos.length ? undefined : "Add a repository under Backups, Repositories first."}
      />
      {repo?.health?.error && <Text size="xs" c="orange" mt={-10}>{repo.health.error}</Text>}
      {everyTwelve && <Text size="xs" mt={-10} role="status">{driveLimitText} The schedule is every {DRIVE_HOURS} hours.</Text>}
      <Select
        label="VM capture mode"
        {...helpBelow}
        value={form.capture_mode}
        disabled={disabled}
        allowDeselect={false}
        onChange={(capture_mode) => capture_mode && onChange({ capture_mode })}
        data={[
          { value: "auto", label: "Automatic" },
          { value: "quiesced", label: "Quiesced (guest agent)" },
          { value: "crash", label: "Online (crash-consistent)" },
          { value: "stopped", label: "Stopped only" },
        ]}
        description={ownCapture ? `Applies to every VM in this policy except ${plural(ownCapture, "VM")} with its own setting.` : "Applies to every VM in this policy."}
      />
      <NumberInput label="Backups at once" min={1} max={32} {...keepTyped} {...helpBelow} value={form.at_once} disabled={disabled}
        onChange={(at_once) => onChange({ at_once })}
        description="1 to 32 VMs and applications at the same time. The rest wait their turn." />
    </div>
  );
}
