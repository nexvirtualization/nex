// SPDX-License-Identifier: AGPL-3.0-only
// Popover for choosing a tag colour: twelve presets, a custom colour, or none.
import { useEffect, useState } from "react";
import { Button, ColorPicker, ColorSwatch, Group, Popover, Stack, Text, Tooltip, UnstyledButton } from "@mantine/core";
import { errorText } from "../apps-model";
import { TAG_COLOUR_PRESETS } from "../tag-colours";
import type { API, Operation } from "../types";
import type { ControllerPageProps } from "./page-types";

// Asks the cluster master to set a tag's colour, or clear it with "", and tells the operator how it went.
export async function changeTagColour(
  api: API,
  onNotify: ControllerPageProps["onNotify"],
  clusterId: string,
  tag: string,
  colour: string,
) {
  try {
    const operation = await api<Operation>(
      `clusters/${encodeURIComponent(clusterId)}/tag-colours/${encodeURIComponent(tag)}`,
      "PUT",
      { request_id: crypto.randomUUID(), colour },
    );
    onNotify("Tag colour change requested.", { tone: "info", operationID: operation.id });
  } catch (err) {
    onNotify(errorText(err), { tone: "error" });
  }
}

export function TagColourPicker({
  tag,
  value,
  onChange,
  disabled,
  disabledReason,
}: {
  tag: string;
  value: string | null;
  onChange: (hex: string) => void;
  disabled?: boolean;
  disabledReason?: string;
}) {
  const [opened, setOpened] = useState(false);
  const [custom, setCustom] = useState(value || "#5b5bd6");
  useEffect(() => setCustom(value || "#5b5bd6"), [value]);

  const pick = (hex: string) => {
    setOpened(false);
    onChange(hex.toLowerCase());
  };

  return (
    <Popover opened={opened && !disabled} onChange={setOpened} position="bottom-start" withArrow shadow="md">
      <Popover.Target>
        <Tooltip label={disabledReason} disabled={!disabled || !disabledReason}>
          <span>
            <ColorSwatch
              component="button"
              type="button"
              size={22}
              color={value || "var(--mantine-color-gray-4)"}
              disabled={disabled}
              aria-label={disabled && disabledReason ? `Colour for tag ${tag} (${disabledReason})` : `Colour for tag ${tag}`}
              aria-haspopup="dialog"
              aria-expanded={opened && !disabled}
              onClick={() => setOpened(o => !o)}
              style={{ cursor: disabled ? "not-allowed" : "pointer" }}
            />
          </span>
        </Tooltip>
      </Popover.Target>
      <Popover.Dropdown>
        <Stack gap="sm" w={220}>
          <Group gap={6}>
            {TAG_COLOUR_PRESETS.map(preset => (
              <UnstyledButton key={preset.hex} aria-label={preset.name} aria-pressed={preset.hex === value} title={preset.name} onClick={() => pick(preset.hex)}>
                <ColorSwatch size={24} color={preset.hex} withShadow={preset.hex === value} />
              </UnstyledButton>
            ))}
          </Group>
          <Text size="xs" fw={600} c="dimmed">Custom</Text>
          {/* Keyboard moves fire change-end on every arrow press, so a custom colour is applied by a button. */}
          <ColorPicker format="hex" size="sm" fullWidth value={custom} onChange={setCustom} />
          <Button variant="light" size="compact-sm" onClick={() => pick(custom)}>Use this colour</Button>
          <Button variant="subtle" size="compact-sm" onClick={() => pick("")}>Clear colour</Button>
        </Stack>
      </Popover.Dropdown>
    </Popover>
  );
}
