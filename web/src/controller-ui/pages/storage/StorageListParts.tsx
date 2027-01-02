// SPDX-License-Identifier: AGPL-3.0-only
// Controls shared by the repository list and the ISO library.
import { useEffect, useState, type ReactNode } from "react";
import {
  ActionIcon,
  Button,
  Checkbox,
  NativeSelect,
  Popover,
  Stack,
  Tooltip,
  type ButtonProps,
} from "@mantine/core";
import { useClipboard } from "@mantine/hooks";
import {
  IconArrowDown,
  IconArrowUp,
  IconCheck,
  IconChevronDown,
  IconClose,
  IconCopy,
  IconError,
  IconSuccess,
  IconUnknown,
  IconWaiting,
  IconWarning,
} from "../../../icons";
import { statusTone } from "../..";
import { statusLabel } from "../../../labels";
import type { FilterOption, Sort } from "./storage-view";

const TONE_ICONS = {
  ok: IconSuccess,
  info: IconWaiting,
  warn: IconWarning,
  bad: IconError,
};

export function StatusText({ status, label }: { status: string; label?: string }) {
  const tone = statusTone(status);
  const Icon = status === "stale" ? IconUnknown : tone === "neutral" ? null : TONE_ICONS[tone];
  return (
    <span className="st-status" data-tone={status === "stale" ? "unknown" : tone}>
      {Icon ? <Icon size={14} aria-hidden="true" /> : <i aria-hidden="true" />}
      {label ?? (status === "stale" ? "Unknown" : statusLabel(status))}
    </span>
  );
}

// A blocked control stays focusable so its reason can be read with the keyboard too.
export function RowAction({
  label,
  tip,
  blocker = "",
  color = "gray",
  onClick,
  children,
}: {
  label: string;
  tip: string;
  blocker?: string;
  color?: string;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <Tooltip label={blocker || tip} withArrow multiline maw={280} events={{ hover: true, focus: true, touch: false }}>
      <ActionIcon
        size={28}
        variant="subtle"
        color={color}
        aria-label={label}
        aria-disabled={blocker ? true : undefined}
        data-disabled={blocker ? true : undefined}
        onClick={blocker ? undefined : onClick}
      >
        {children}
      </ActionIcon>
    </Tooltip>
  );
}

export function GatedButton({
  tip,
  blocker = "",
  onClick,
  ...button
}: ButtonProps & { tip: string; blocker?: string; onClick: () => void }) {
  return (
    <Tooltip label={blocker || tip} withArrow multiline maw={280} events={{ hover: true, focus: true, touch: false }}>
      <Button
        size="xs"
        color="nexBlue"
        {...button}
        aria-disabled={blocker ? true : undefined}
        data-disabled={blocker ? true : undefined}
        onClick={blocker ? undefined : onClick}
      />
    </Tooltip>
  );
}

export function CopyValue({ value, label }: { value: string; label: string }) {
  const clipboard = useClipboard({ timeout: 1500 });
  const text = clipboard.error ? "Could not copy. Select the text instead." : clipboard.copied ? "Copied" : label;
  return (
    <Tooltip label={text} withArrow events={{ hover: true, focus: true, touch: true }}>
      <button type="button" className="st-copy" aria-label={text} onClick={() => clipboard.copy(value)}>
        {clipboard.copied ? <IconCheck size={12} /> : <IconCopy size={14} />}
      </button>
    </Tooltip>
  );
}

export function SortHeader<K extends string>({
  column,
  label,
  sort,
  descFirst = false,
  onSort,
}: {
  column: K;
  label: string;
  sort: Sort<K>;
  descFirst?: boolean;
  onSort: (sort: Sort<K>) => void;
}) {
  const active = sort.by === column;
  const Arrow = active && sort.desc ? IconArrowDown : IconArrowUp;
  return (
    <th
      role="columnheader"
      scope="col"
      data-col={column}
      aria-sort={active ? (sort.desc ? "descending" : "ascending") : undefined}
    >
      <button type="button" onClick={() => onSort({ by: column, desc: active ? !sort.desc : descFirst })}>
        {label}
        <Arrow size={10} className="st-sort" data-active={active || undefined} />
      </button>
    </th>
  );
}

// The column headers are hidden on narrow screens, where this takes over.
export function SortSelect<K extends string>({
  options,
  sort,
  onSort,
}: {
  options: { value: K; label: string; desc?: boolean }[];
  sort: Sort<K>;
  onSort: (sort: Sort<K>) => void;
}) {
  return (
    <NativeSelect
      className="st-sort-select"
      size="xs"
      aria-label="Sort by"
      value={sort.by}
      onChange={(event) => {
        const next = options.find((option) => option.value === event.currentTarget.value);
        if (next) onSort({ by: next.value, desc: Boolean(next.desc) });
      }}
      data={options.map(({ value, label }) => ({ value, label: `Sort: ${label}` }))}
    />
  );
}

export function FilterChip({
  label,
  options,
  value,
  missingLabel,
  onChange,
}: {
  label: string;
  options: FilterOption[];
  value: string[];
  missingLabel?: (value: string) => string;
  onChange: (value: string[]) => void;
}) {
  const [opened, setOpened] = useState(false);
  const known = new Set(options.map((option) => option.value));
  const mergedOptions: FilterOption[] = [...options];
  for (const item of value) {
    if (known.has(item)) continue;
    known.add(item);
    mergedOptions.push({ value: item, label: missingLabel?.(item) ?? item, count: 0 });
  }
  const empty = mergedOptions.length === 0;
  useEffect(() => {
    if (empty) setOpened(false);
  }, [empty]);
  const chosen =
    value.length === 1
      ? mergedOptions.find((option) => option.value === value[0])?.label ?? "1 selected"
      : `${value.length} selected`;
  return (
    <Popover
      opened={!empty && opened}
      onChange={(next) => setOpened(!empty && next)}
      position="bottom-start"
      shadow="md"
      trapFocus
      returnFocus
    >
      <Popover.Target>
        <button
          type="button"
          className="st-chip"
          disabled={empty}
          data-active={value.length > 0 || undefined}
          onClick={empty ? undefined : () => setOpened((open) => !open)}
        >
          {value.length ? `${label}: ${chosen}` : label}
          <IconChevronDown size={10} />
        </button>
      </Popover.Target>
      <Popover.Dropdown p="xs" aria-label={`Filter by ${label.toLowerCase()}`}>
        <Checkbox.Group value={value} onChange={onChange}>
          <Stack gap={2} className="st-filter-options">
            {mergedOptions.map((option) => (
              <Checkbox
                key={option.value}
                size="xs"
                value={option.value}
                label={
                  <>
                    {option.label} <span>{option.count}</span>
                  </>
                }
              />
            ))}
          </Stack>
        </Checkbox.Group>
      </Popover.Dropdown>
    </Popover>
  );
}

export function ClearFilters({ onClick }: { onClick: () => void }) {
  return (
    <button type="button" className="st-clear" onClick={onClick}>
      <IconClose size={10} />
      Clear filters
    </button>
  );
}
