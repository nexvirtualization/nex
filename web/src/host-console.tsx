// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useRef } from "react";
import { Anchor, Button, Card, Group, Stack, Text } from "@mantine/core";
import { IconConsole } from "./icons";
import { useTerminal } from "./terminal";
import type { Host } from "./types";

export function HostConsole({ host, disabled, popout, open }: {
  host: Host;
  disabled: string;
  popout?: string;
  open: (id: string) => Promise<string>;
}) {
  return <HostTerminal key={host.id} disabled={disabled} popout={popout} open={() => open(host.id)} />;
}

function HostTerminal({ disabled, popout, open }: { disabled: string; popout?: string; open: () => Promise<string> }) {
  const terminal = useTerminal({ closed: "The connection to the host closed." });
  const openRef = useRef(open);
  openRef.current = open;
  const auto = useRef(true);
  // Opening the host console is the request to connect; keep Connect available after Disconnect or end.
  useEffect(() => {
    if (disabled || !auto.current) return;
    auto.current = false;
    void terminal.connect(() => openRef.current());
  }, [disabled]);
  return (
    <Card className="nex-card" p="sm" style={{ flex: 1, display: "flex", flexDirection: "column", gap: 10 }}>
      <Group justify="space-between" align="center" wrap="wrap" gap="xs">
        <Group gap="xs" align="center">
          <IconConsole size={28} aria-hidden="true" />
          <Text fw={700} size="sm">Console</Text>
          {terminal.badge}
        </Group>
        <Group gap="xs" align="center" wrap="wrap">
          {terminal.actions}
          {popout && <Anchor size="xs" fw={600} href={popout} target="_blank" rel="noopener">Open in new window</Anchor>}
          {terminal.live
            ? <Button type="button" size="compact-xs" variant="default" onClick={terminal.disconnect}>Disconnect</Button>
            : <Button type="button" size="compact-xs" color="nexBlue" disabled={Boolean(disabled)} leftSection={<IconConsole size={14} aria-hidden="true" />} onClick={() => void terminal.connect(open)}>Connect</Button>}
        </Group>
      </Group>
      <Stack gap="xs" style={{ flex: 1, minHeight: 0 }}>
        {disabled && !terminal.live && <Text size="xs" style={{ color: "var(--nex-text-muted)" }}>{disabled}</Text>}
        {terminal.display}
      </Stack>
    </Card>
  );
}
