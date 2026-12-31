// SPDX-License-Identifier: AGPL-3.0-only
// An application's Console tab: a terminal in one of its running containers. The Controller issues
// a ticket for the host the chosen copy runs on; that host checks the container is this
// application's, runs the command with a terminal and relays it in console frames (apps-model).
// Until it connects the tab is a small panel; the last command and user are kept in this browser.
import { useState } from "react";
import { Button, Card, Group, Select, Stack, Text, TextInput } from "@mantine/core";
import { IconConsole } from "./icons";
import { useTerminal } from "./terminal";
import type { API, Data } from "./types";
import { readPreference, writePreference } from "./dock";
import {
  appBase, consoleRefusal, copyLabels,
  type AppStatus,
} from "./apps-model";

const commands = [
  { value: "", label: "Auto (/bin/bash, else /bin/sh)" },
  { value: "/bin/sh", label: "/bin/sh" },
  { value: "/bin/ash", label: "/bin/ash" },
  { value: "custom", label: "Custom command" },
];
// The last command and user, a browser preference only.
const lastKey = "nex.app-console";
function lastConsole(): { command: string; custom: string; user: string } {
  let last: { command?: unknown; custom?: unknown; user?: unknown } = {};
  try { last = JSON.parse(readPreference(lastKey) || "{}"); } catch { /* none kept */ }
  const text = (v: unknown) => typeof v === "string" ? v : "";
  return { command: commands.some(c => c.value === last.command) ? text(last.command) : "", custom: text(last.custom).slice(0, 256), user: text(last.user).slice(0, 65) };
}

export function AppConsole({ api, data, clusterID, app, reportBlock }: { api: API; data: Data; clusterID: string; app: AppStatus; reportBlock: string }) {
  const copies = reportBlock ? [] : app.copies ?? [];
  const labels = copyLabels(copies, id => data.hosts.find(h => h.id === id)?.hostname ?? id);
  const [task, setTask] = useState("");
  const [last] = useState(lastConsole);
  const [command, setCommand] = useState(last.command);
  const [custom, setCustom] = useState(last.custom);
  const [user, setUser] = useState(last.user);
  const terminal = useTerminal({ closed: "The connection to the copy closed." });
  const { live } = terminal;
  const chosen = copies.find(c => c.task === task) ?? copies[0];
  const refusal = reportBlock ? reportBlock
    : !chosen ? "No copy of this application is running now."
    : consoleRefusal(data.hosts.find(h => h.id === chosen.host_id));

  async function connect() {
    if (!chosen || live) return;
    writePreference(lastKey, JSON.stringify({ command, custom, user }));
    await terminal.connect(async () => {
      const ticket = await api<{ websocket: string }>(`${appBase(clusterID, app.application.id)}/console`, "POST", { task: chosen.task, command: command === "custom" ? custom.trim() : command, user: user.trim() });
      return `wss://${location.host}${ticket.websocket}`;
    });
  }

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
        </Group>
      </Group>

      <form onSubmit={e => { e.preventDefault(); void connect(); }}>
        <Group align="flex-end" gap="sm" wrap="wrap">
          <Select
            label="Copy"
            size="xs"
            w={200}
            value={chosen?.task ?? ""}
            disabled={live || !copies.length}
            data={copies.map((c, i) => ({ value: c.task, label: labels[i] }))}
            onChange={v => setTask(v ?? "")}
          />
          <Select
            label="Command"
            size="xs"
            w={220}
            value={command}
            disabled={live}
            data={commands}
            onChange={v => setCommand(v ?? "")}
          />
          {command === "custom" && (
            <TextInput
              label="Custom command"
              size="xs"
              w={240}
              value={custom}
              maxLength={256}
              disabled={live}
              placeholder="/usr/bin/psql -U postgres"
              spellCheck={false}
              autoComplete="off"
              styles={{ input: { fontFamily: "var(--mantine-font-family-monospace)" } }}
              onChange={e => setCustom(e.currentTarget.value)}
            />
          )}
          <TextInput
            label="User"
            size="xs"
            w={180}
            value={user}
            maxLength={65}
            disabled={live}
            placeholder="The app's default user"
            spellCheck={false}
            autoComplete="off"
            onChange={e => setUser(e.currentTarget.value)}
          />
          {live ? (
            <Button type="button" size="xs" variant="default" onClick={terminal.disconnect}>Disconnect</Button>
          ) : (
            <Button
              type="submit"
              size="xs"
              color="nexBlue"
              leftSection={<IconConsole size={14} aria-hidden="true" />}
              disabled={Boolean(refusal) || (command === "custom" && !custom.trim())}
            >
              Connect
            </Button>
          )}
        </Group>
      </form>

      <Stack gap="xs" style={{ flex: 1, minHeight: 0 }}>
        {refusal && !live && <Text size="xs" style={{ color: "var(--nex-text-muted)" }}>{refusal}</Text>}
        {terminal.display}
      </Stack>

      <Text size="xs" style={{ color: "var(--nex-text-muted)" }}>
        The console runs as the administrator inside the app unless you enter a user, such as a name or a number like 1000. A custom command is split at spaces and runs without a shell. Select text and press Ctrl+Shift+C to copy it; press Ctrl+Shift+V to paste. While the terminal has focus every key goes to the app; click outside it to use the page. Leaving this tab ends the session.
      </Text>
    </Card>
  );
}
