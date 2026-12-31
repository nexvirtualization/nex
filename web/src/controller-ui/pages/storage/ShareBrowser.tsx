// SPDX-License-Identifier: AGPL-3.0-only
// NFS export and SMB share browser shared by the storage and backup repository forms. The cluster
// master lists the server transiently (POST storage/discover); registration still verifies the choice.
import { useEffect, useRef, useState } from "react";
import { Badge, Button, Code, Group, Loader, Paper, ScrollArea, Stack, Text } from "@mantine/core";
import { IconArrowUp, IconFolder } from "../../../icons";
import { InlineAlert } from "../..";
import type { StorageSource } from "../../../managed";
import type { API } from "../../../types";

export type ShareKind = "nfs" | "smb";

type ShareCandidate = { path?: string; browsable: boolean; existing?: boolean; source?: StorageSource };

type Listing = { status: string; error?: string; candidates?: ShareCandidate[] };

type Probe = {
  kind: ShareKind;
  path: string;
  base: string;
  candidates: ShareCandidate[];
  loading: boolean;
  error: string;
};

export type ShareBrowserOptions = {
  api: API;
  clusterID: string;
  hostID: string;
  server: string;
  credentials?: { username: string; secret: string; domain?: string };
  onSelect: (kind: ShareKind, container: string, directory: string) => void;
};

// useShareBrowser returns browse/close actions and the listing panel to render in the form.
export function useShareBrowser(options: ShareBrowserOptions) {
  const optionsRef = useRef(options);
  optionsRef.current = options;
  const abortRef = useRef<AbortController | null>(null);
  const [probe, setProbe] = useState<Probe | null>(null);

  useEffect(() => () => abortRef.current?.abort(), []);

  function close() {
    abortRef.current?.abort();
    abortRef.current = null;
    setProbe(null);
  }

  async function browse(kind: ShareKind, path = "", base = "") {
    abortRef.current?.abort();
    const abort = new AbortController();
    abortRef.current = abort;
    setProbe({ kind, path, base, candidates: [], loading: true, error: "" });
    const { api, clusterID, hostID, server, credentials } = optionsRef.current;
    try {
      const result = await api<Listing>(
        "storage/discover",
        "POST",
        {
          request_id: crypto.randomUUID(),
          cluster_id: clusterID,
          host_id: hostID,
          kind,
          server: server.trim(),
          ...(path ? { path } : {}),
          ...(kind === "smb" ? { credentials } : {}),
        },
        undefined,
        undefined,
        abort.signal,
      );
      if (abort.signal.aborted) return;
      const ok = result.status === "succeeded";
      setProbe({
        kind,
        path,
        base,
        candidates: ok ? (result.candidates || []).filter((c) => c.browsable) : [],
        loading: false,
        error: ok ? result.error || "" : result.error || "Discovery did not complete.",
      });
    } catch (e) {
      if (!abort.signal.aborted) {
        setProbe({ kind, path, base, candidates: [], loading: false, error: (e as Error).message });
      }
    }
  }

  function select(candidate: ShareCandidate) {
    if (!probe || !candidate.path) return;
    if (probe.kind === "smb") {
      const [share, ...dir] = candidate.path.replace(/^\//, "").split("/");
      options.onSelect("smb", share, dir.join("/"));
    } else {
      const root = probe.base || candidate.source?.nfs?.export || candidate.path;
      const dir =
        candidate.path === root
          ? ""
          : candidate.path.startsWith(`${root}/`)
            ? candidate.path.slice(root.length + 1)
            : "";
      options.onSelect("nfs", root, dir);
    }
    close();
  }

  const panel = probe && (
    <Paper p="sm" radius="md" withBorder>
      <Stack gap="xs">
        <Group justify="space-between" wrap="wrap" gap="xs">
          <Text size="xs" fw={600}>
            {probe.kind === "smb" ? "SMB shared folders" : "NFS exports"} ·{" "}
            <Code fz="xs">
              {probe.kind === "smb"
                ? `//${options.server}${probe.path}`
                : `${options.server}:${probe.path || "/"}`}
            </Code>
          </Text>
          <Group gap={4}>
            <Button
              type="button"
              size="compact-xs"
              variant="default"
              leftSection={<IconArrowUp size={12} />}
              disabled={probe.loading || !probe.path}
              onClick={() => {
                if (probe.kind === "nfs" && probe.path === probe.base) {
                  void browse(probe.kind);
                  return;
                }
                const parent = probe.path.slice(0, probe.path.lastIndexOf("/")) || "";
                void browse(probe.kind, parent, parent ? probe.base : "");
              }}
            >
              Up
            </Button>
            <Button type="button" size="compact-xs" variant="subtle" onClick={close}>
              Close
            </Button>
          </Group>
        </Group>
        {probe.loading ? (
          <Group gap="xs">
            <Loader size="xs" color="nexBlue" />
            <Text size="xs" c="dimmed">
              Probing server via cluster master…
            </Text>
          </Group>
        ) : probe.error ? (
          <InlineAlert tone="error">{probe.error}</InlineAlert>
        ) : probe.candidates.length === 0 ? (
          <Text size="xs" c="dimmed">
            No browsable folders reported here. Enter the path manually or go up.
          </Text>
        ) : (
          <ScrollArea.Autosize mah={180}>
            <Stack gap={4}>
              {probe.candidates.map((cand, idx) => (
                <Group key={`${cand.path}-${idx}`} justify="space-between" wrap="nowrap" gap="xs">
                  <Group gap={6} wrap="nowrap" style={{ minWidth: 0 }}>
                    <IconFolder size={14} style={{ flexShrink: 0 }} />
                    <Text size="xs" truncate>
                      {cand.path}
                    </Text>
                    {cand.existing && (
                      <Badge size="xs" variant="light" color="teal">
                        Existing repo
                      </Badge>
                    )}
                  </Group>
                  <Group gap={4} wrap="nowrap">
                    <Button
                      type="button"
                      size="compact-xs"
                      variant="subtle"
                      onClick={() => {
                        if (!cand.path) return;
                        const nextBase =
                          probe.base ||
                          (probe.kind === "nfs"
                            ? cand.source?.nfs?.export || cand.path
                            : cand.source?.smb?.share || "");
                        void browse(probe.kind, cand.path, nextBase);
                      }}
                    >
                      Open
                    </Button>
                    <Button
                      type="button"
                      size="compact-xs"
                      variant="light"
                      color="nexBlue"
                      onClick={() => select(cand)}
                    >
                      Use
                    </Button>
                  </Group>
                </Group>
              ))}
            </Stack>
          </ScrollArea.Autosize>
        )}
      </Stack>
    </Paper>
  );

  return { browse, close, panel };
}
