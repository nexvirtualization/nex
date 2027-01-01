// SPDX-License-Identifier: AGPL-3.0-only
// The searchable host bridge list for creating and editing a shared network.
import { useId, useState } from "react";
import { Badge, Box, Button, Checkbox, CloseButton, Group, Stack, Text, TextInput } from "@mantine/core";
import { IconSearch } from "../../../icons";
import { StatusBadge } from "../..";
import type { HostBridge } from "../../../managed";
import { bridgeMatches, bridgeChoices, isTicked, leftOutText, toggleBridge } from "../../../shared-network";
import type { Host } from "../../../types";
import type { Network, VM } from "./NetworkModals";

// More rows than this scroll in a list of fixed height, so the dialog does not jump while searching.
const visibleRows = 7;
// The theme's input border is too faint for an empty box on a dark row.
const boxEdge = { borderColor: "var(--mantine-color-dimmed)" };

export function SharedBridgePicker({
  hosts,
  networks,
  vms,
  edited,
  value,
  disabled,
  onChange,
}: {
  hosts: Host[];
  networks: Network[];
  vms: VM[];
  edited?: Network;
  value: HostBridge[];
  disabled: boolean;
  onChange: (next: HostBridge[]) => void;
}) {
  const id = useId();
  const [query, setQuery] = useState("");
  // The rows ticked when the filter was turned on, so unticking one leaves it there to tick again.
  const [tickedOnly, setTickedOnly] = useState<HostBridge[] | null>(null);
  const choices = bridgeChoices(hosts, networks, vms, value, edited);
  const shown = choices.filter((c) => bridgeMatches(c, query.trim()) && (!tickedOnly || isTicked(tickedOnly, c)));
  const hidden = value.filter((v) => !isTicked(shown, v)).length;
  const leftOut = leftOutText(hosts, value);

  return (
    <Box role="group" aria-labelledby={`${id}-title`} aria-describedby={`${id}-help`}>
      <Text id={`${id}-title`} size="xs" fw={600}>
        Host bridges
      </Text>
      <Text id={`${id}-help`} size="xs" c="dimmed" mb={8}>
        Tick the same physical network on each host. One bridge per host.
      </Text>

      {choices.length === 0 ? (
        <Text size="sm" c="dimmed" ta="center" py="lg">
          No host here has a bridge to share. A bridge needs a NIC in it.
        </Text>
      ) : (
        <Stack gap={8}>
          <TextInput
            size="xs"
            aria-label="Search host bridges"
            placeholder="Search host, bridge or NIC"
            leftSection={<IconSearch size={14} aria-hidden="true" />}
            value={query}
            disabled={disabled}
            onChange={(e) => setQuery(e.currentTarget.value)}
            // Escape clears a search first; the dialog takes the next one.
            data-mantine-stop-propagation={query ? true : undefined}
            onKeyDown={(e) => {
              if (e.key === "Enter") e.preventDefault();
              if (e.key === "Escape") setQuery("");
            }}
            rightSection={
              query && <CloseButton size="sm" aria-label="Clear search" disabled={disabled} onClick={() => setQuery("")} />
            }
          />
          <Group justify="space-between" gap="xs">
            <Text size="xs" c="dimmed" role="status">
              {value.length} of {hosts.length} {hosts.length === 1 ? "host" : "hosts"} ticked
              {hidden > 0 && ` · ${hidden} not shown`}
            </Text>
            <Checkbox
              size="xs"
              label="Ticked only"
              styles={tickedOnly ? undefined : { input: boxEdge }}
              checked={Boolean(tickedOnly)}
              disabled={disabled || (!tickedOnly && !value.length)}
              onChange={(e) => setTickedOnly(e.currentTarget.checked ? value : null)}
            />
          </Group>
          <Stack gap={6} p={4} style={choices.length > visibleRows ? { height: 320, overflowY: "auto" } : undefined}>
            {shown.length === 0 && (
              <Stack align="center" gap={6} py="lg">
                <Text size="sm" c="dimmed">
                  No bridges match
                </Text>
                <Button
                  type="button"
                  size="compact-xs"
                  variant="light"
                  color="nexBlue"
                  onClick={() => {
                    setQuery("");
                    setTickedOnly(null);
                  }}
                >
                  Show all
                </Button>
              </Stack>
            )}
            {shown.map((c) => {
              const on = isTicked(value, c);
              const off = disabled || c.locked;
              return (
                <Checkbox.Card
                  key={`${c.host_id}/${c.bridge}`}
                  checked={on}
                  disabled={off}
                  onClick={() => onChange(toggleBridge(value, c))}
                  aria-label={[`${c.bridge} on ${c.hostname}`, c.ports.join(", "), c.management && "management", c.state, c.note]
                    .filter(Boolean)
                    .join(", ")}
                  radius="sm"
                  p="7px 10px"
                  style={{
                    flexShrink: 0,
                    backgroundColor: "var(--nex-surface-subtle)",
                    borderColor: on ? "var(--mantine-color-nexBlue-5)" : "var(--nex-border)",
                  }}
                >
                  <Group gap="sm" wrap="nowrap">
                    <Checkbox.Indicator size="sm" disabled={off} style={on ? undefined : boxEdge} />
                    <Group gap="0 12px" style={{ flex: 1, minWidth: 0 }}>
                      <Text size="sm" fw={600} c={c.locked ? "dimmed" : undefined} style={{ flex: "0 1 170px" }} truncate>
                        {c.hostname}
                      </Text>
                      <Text size="xs" ff="monospace" style={{ flex: "1 1 130px" }} truncate>
                        {c.bridge}
                        {c.ports.length > 0 && (
                          <Text span size="xs" c="dimmed">
                            {" "}
                            on {c.ports.join(", ")}
                          </Text>
                        )}
                      </Text>
                      {c.note && (
                        <Text size="xs" c="dimmed">
                          {c.note}
                        </Text>
                      )}
                    </Group>
                    {c.management && (
                      <Badge size="xs" variant="light" color="orange" style={{ flexShrink: 0 }}>
                        Mgmt
                      </Badge>
                    )}
                    {c.state && <StatusBadge status={c.state} label={c.state.toUpperCase()} size="xs" />}
                  </Group>
                </Checkbox.Card>
              );
            })}
          </Stack>
        </Stack>
      )}

      {leftOut && (
        <Text size="xs" c="dimmed" mt={8}>
          {leftOut}
        </Text>
      )}
    </Box>
  );
}
