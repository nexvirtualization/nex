// SPDX-License-Identifier: AGPL-3.0-only
// Tag list editor shared by the VM drawer and the application dialog: chips, removal, and an
// autocompleting input. A chip offers its colour picker when the screen passes onColour.
import { useState } from "react";
import { ActionIcon, Button, Combobox, Group, Stack, Text, TextInput, useCombobox } from "@mantine/core";
import { IconClose } from "../icons";
import { normaliseTag } from "../tag-colours";
import { TagChip } from "./TagChip";
import { TagColourPicker } from "./TagColourPicker";

export function TagEditor({
  value,
  onChange,
  suggestions,
  clusterColours,
  onColour,
  max = 16,
  disabled,
  size = "xs",
  chipsPosition = "top",
  inputId,
}: {
  value: string[];
  onChange: (next: string[]) => void;
  suggestions: string[];
  clusterColours?: Record<string, string>;
  onColour?: (tag: string, hex: string) => void;
  max?: number;
  disabled?: boolean;
  size?: "xs" | "sm";
  chipsPosition?: "top" | "bottom";
  inputId?: string;
}) {
  const [text, setText] = useState("");
  const [error, setError] = useState("");
  const combobox = useCombobox();
  const typed = text.trim().toLowerCase();
  const options = suggestions.filter((tag) => !value.includes(tag) && tag.includes(typed)).slice(0, 10);

  const colourOf = (tag: string) => (clusterColours && Object.hasOwn(clusterColours, tag) ? clusterColours[tag] : null);

  const add = (raw: string) => {
    if (!raw.trim()) return;
    const tag = normaliseTag(raw);
    if (!tag) {
      setError("Tags must be 1–32 lowercase letters, digits, or hyphens.");
      return;
    }
    if (!value.includes(tag)) {
      if (value.length >= max) {
        setError(`At most ${max} tags. Remove one to add another.`);
        return;
      }
      onChange([...value, tag].sort());
    }
    setText("");
    setError("");
  };

  const showChips = value.length > 0 || chipsPosition === "top" || Boolean(disabled);
  const chipsRow = showChips ? (
    <Group gap={6} wrap="wrap">
      {value.length === 0 ? (
        <Text size="xs" c="dimmed">
          No tags
        </Text>
      ) : (
        value.map((tag) => (
          <Group key={tag} gap={2} wrap="nowrap">
            {onColour && <TagColourPicker tag={tag} value={colourOf(tag)} onChange={(hex) => onColour(tag, hex)} />}
            <TagChip tag={tag} clusterColour={colourOf(tag)} />
            {!disabled && (
              <ActionIcon
                size="sm"
                variant="subtle"
                color="gray"
                aria-label={`Remove tag ${tag}`}
                onClick={() => onChange(value.filter((t) => t !== tag))}
              >
                <IconClose size={12} aria-hidden="true" />
              </ActionIcon>
            )}
          </Group>
        ))
      )}
    </Group>
  ) : null;

  const inputRow = !disabled ? (
    <Group gap="xs" wrap="nowrap" align="flex-start">
      <Combobox
        store={combobox}
        onOptionSubmit={(tag) => {
          add(tag);
          combobox.closeDropdown();
        }}
      >
        <Combobox.Target>
          <TextInput
            id={inputId}
            size={size}
            style={{ flex: 1 }}
            aria-label={inputId ? undefined : "Add a tag"}
            placeholder="Add a tag (e.g. production, db)"
            maxLength={32}
            value={text}
            error={error || undefined}
            onChange={(e) => {
              setText(e.currentTarget.value);
              setError("");
              combobox.openDropdown();
              combobox.resetSelectedOption();
            }}
            onFocus={() => combobox.openDropdown()}
            onBlur={() => combobox.closeDropdown()}
            onKeyDown={(e) => {
              // A highlighted suggestion is added through onOptionSubmit instead.
              if (e.key === "Enter" && !(combobox.dropdownOpened && combobox.getSelectedOptionIndex() !== -1)) {
                e.preventDefault();
                add(text);
              }
            }}
          />
        </Combobox.Target>
        <Combobox.Dropdown hidden={options.length === 0}>
          <Combobox.Options>
            {options.map((tag) => (
              <Combobox.Option key={tag} value={tag}>
                {tag}
              </Combobox.Option>
            ))}
          </Combobox.Options>
        </Combobox.Dropdown>
      </Combobox>
      <Button size={size} variant="light" color="nexBlue" disabled={!text.trim()} onClick={() => add(text)}>
        Add
      </Button>
    </Group>
  ) : null;

  return (
    <Stack gap={6}>
      {chipsPosition === "top" ? (
        <>
          {chipsRow}
          {inputRow}
        </>
      ) : (
        <>
          {inputRow}
          {chipsRow}
        </>
      )}
    </Stack>
  );
}
