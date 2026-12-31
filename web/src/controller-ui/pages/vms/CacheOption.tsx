// SPDX-License-Identifier: AGPL-3.0-only
import { Group, Tooltip, type SelectProps } from "@mantine/core";
import { IconInformation } from "../../../icons";
import { cacheTips } from "../../../vm-create-model";

/** A cache mode in a Select's list, with an info icon explaining what it does and when to use it. */
export const renderCacheOption: SelectProps["renderOption"] = ({ option }) => (
  <Group justify="space-between" wrap="nowrap" gap="xs" w="100%">
    <span>{option.label}</span>
    <Tooltip label={cacheTips[option.value]} multiline w={300} withArrow position="right">
      <IconInformation size={16} aria-label={cacheTips[option.value]} style={{ flexShrink: 0 }} />
    </Tooltip>
  </Group>
);
