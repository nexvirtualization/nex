// SPDX-License-Identifier: AGPL-3.0-only
// Core's /describe supplies setup requirements and services before installation.
// Account permissions determine whether the operator can install the app.
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  ActionIcon,
  Anchor,
  Badge,
  Box,
  Button,
  Card,
  Divider,
  Grid,
  Group,
  Loader,
  Modal,
  Paper,
  SimpleGrid,
  Stack,
  Table,
  Text,
  Tooltip,
  UnstyledButton,
} from "@mantine/core";
import {
  IconAppUpdate,
  IconChevronLeft,
  IconChevronRight,
  IconClose,
  IconDownload,
  IconFullScreen,
  IconHosts,
  IconImageMissing,
  IconOpenExternal,
  IconShow,
  IconSuccess,
} from "../../../icons";
import { InlineAlert, StatusBadge } from "../..";
import { allows, refusal } from "../../../access";
import {
  appsReportBlock,
  appsBase,
  appState,
  entryLogo,
  errorText,
  updateLabel,
  type AppField,
  type AppForm,
  type Application,
  type AppStatus,
  type CatalogueEntry,
} from "../../../apps-model";
import { relativeTime, releaseVersion } from "../../../labels";
import type { ShellContext } from "../../../shell-types";
import type { Cluster } from "../../../types";
import { AppIconPlate, safeAppOpenURL } from "./AppInstallModal";


function shownVersion(v?: string): string {
  const trimmed = v?.trim() ?? "";
  return trimmed && trimmed.toLowerCase() !== "latest" ? trimmed : "";
}

function formatCategoryLabel(raw: string): string {
  if (!raw) return "General";
  if (raw.length <= 2) return raw.toUpperCase();
  const clean = raw.replace(/-/g, " ");
  return clean.charAt(0).toUpperCase() + clean.slice(1);
}

function categoryBadgeColor(category: string): string {
  const key = category.toLowerCase();
  if (key.includes("security") || key.includes("auth") || key.includes("infra") || key.includes("net")) {
    return "nexBlue";
  }
  return "gray";
}

function safeExternalURL(raw?: string): string | undefined {
  const trimmed = raw?.trim() ?? "";
  if (!trimmed || !/^https?:\/\/[^\s]+$/i.test(trimmed)) return undefined;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return undefined;
    return parsed.toString();
  } catch {
    return undefined;
  }
}

function externalLinkLabel(url: string): string {
  try {
    const u = new URL(url);
    const host = u.host.replace(/^www\./i, "");
    const path = u.pathname.replace(/\/+$/, "");
    const full = `${host}${path}${u.hash}`;
    return full.length > 48 ? `${full.slice(0, 47)}…` : full;
  } catch {
    return url.replace(/^https?:\/\//i, "").replace(/\/+$/, "");
  }
}

export function catalogueScreenshotURL(
  clusterID: string,
  catalogueID: string,
  appID: string,
  path: string
): string {
  const file = path.replace(/^screenshots\//, "");
  return `/api/v1/${appsBase(clusterID)}/catalogue/${encodeURIComponent(catalogueID)}/${encodeURIComponent(appID)}/screenshots/${encodeURIComponent(file)}`;
}

// What setup asks for, in the wizard's order: folders, then ports, then the other settings.
export function setupGroups(fields: AppField[]) {
  const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;
  return (
    [
      ["Storage", (f: AppField) => f.kind === "storage", "folder"],
      ["Network", (f: AppField) => f.kind === "port", "port"],
      ["Settings", (f: AppField) => f.kind !== "storage" && f.kind !== "port", "setting"],
    ] as const
  )
    .map(([title, test, word]) => {
      const list = fields.filter(test);
      return { title, count: plural(list.length, word), fields: list };
    })
    .filter((g) => g.fields.length > 0);
}

// A new problem report on the catalogue's issue form, filled in with this setup: the package, the
// Catalogue and Core versions, and an install's state. Never host names, addresses, errors or settings.
export function catalogueIssueURL(
  issuesURL: string,
  entry: CatalogueEntry,
  commit?: string,
  coreVersion?: string,
  install?: AppStatus
): string {
  const setup = [
    `Package: ${entry.app_id}${entry.version ? ` ${entry.version}` : ""} (digest ${entry.digest.slice(0, 12)})`,
    commit && `Catalogue commit: ${commit}`,
    coreVersion && `Nex Core: ${coreVersion}`,
    install
      ? `Installed: ${install.state}, ${install.running} of ${install.wanted} copies running`
      : "Not installed yet",
  ]
    .filter(Boolean)
    .join("\n");
  const fields = new URLSearchParams({
    title: `${entry.name}: `,
    app: entry.app_id,
    version: entry.version ?? "",
    setup,
  });
  return `${issuesURL}${issuesURL.includes("?") ? "&" : "?"}${fields}`;
}

// Related apps: those the package says it works with, then others of its category.
export function relatedCatalogueApps(
  entries: CatalogueEntry[],
  entry: CatalogueEntry,
  more = 4
) {
  const others = entries.filter(
    (e) => !(e.catalogue_id === entry.catalogue_id && e.app_id === entry.app_id)
  );
  const works = (entry.works_with ?? [])
    .map((id) => others.find((e) => e.catalogue_id === entry.catalogue_id && e.app_id === id))
    .filter((e): e is CatalogueEntry => Boolean(e));
  const same = others
    .filter((e) => e.category === entry.category && !works.includes(e))
    .sort((a, b) => a.name.localeCompare(b.name))
    .slice(0, more);
  return { works, same };
}

function formatDateIfSet(at?: string): string | undefined {
  if (!at || at.startsWith("0001-")) return undefined;
  return relativeTime(at);
}

// Description formatter: paragraphs at blank lines, and runs of "- " or "* " lines as bulleted lists.
function FormattedDescription({ text }: { text: string }) {
  const blocks = text
    .split(/\n\s*\n/)
    .map((b) => b.trim())
    .filter(Boolean);

  return (
    <Stack gap="xs">
      {blocks.map((block, i) => {
        const lines = block.split("\n");
        const isList = lines.every((l) => /^\s*[-*]\s+/.test(l));
        if (isList) {
          return (
            <Box
              key={i}
              component="ul"
              my={0}
              pl="md"
              style={{ fontSize: "var(--mantine-font-size-xs)" }}
            >
              {lines.map((line, j) => (
                <Box key={j} component="li" mb={3} style={{ lineHeight: 1.55 }}>
                  {line.replace(/^\s*[-*]\s+/, "")}
                </Box>
              ))}
            </Box>
          );
        }
        return (
          <Text
            key={i}
            size="xs"
            lh={1.6}
            style={{ whiteSpace: "pre-line" }}
          >
            {block}
          </Text>
        );
      })}
    </Stack>
  );
}

// Screenshot gallery

function ScreenshotGallery({
  name,
  shots,
  activeIndex,
  onSelectIndex,
  brokenShots,
  onShotError,
  lightboxOpen,
  onLightboxChange,
}: {
  name: string;
  shots: string[];
  activeIndex: number;
  onSelectIndex: (idx: number) => void;
  brokenShots: string[];
  onShotError: (src: string) => void;
  lightboxOpen: boolean;
  onLightboxChange: (open: boolean) => void;
}) {
  const validShots = useMemo(
    () => shots.filter((s) => !brokenShots.includes(s)),
    [shots, brokenShots]
  );

  const current = validShots.length > 0 ? Math.min(activeIndex, validShots.length - 1) : 0;
  const currentSrc = validShots[current];

  const step = (delta: number) => {
    if (validShots.length <= 1) return;
    onSelectIndex((current + delta + validShots.length) % validShots.length);
  };

  useEffect(() => {
    if (!lightboxOpen || validShots.length <= 1) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "ArrowLeft") {
        e.preventDefault();
        onSelectIndex((current - 1 + validShots.length) % validShots.length);
      } else if (e.key === "ArrowRight") {
        e.preventDefault();
        onSelectIndex((current + 1) % validShots.length);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [lightboxOpen, current, validShots.length, onSelectIndex]);

  if (shots.length === 0) return null;

  if (validShots.length === 0) {
    return (
      <Paper
        p="md"
        radius="md"
        className="nex-subtle-box"
      >
        <Group gap="xs" justify="center" py="sm">
          <IconImageMissing size={16} />
          <Text size="xs" c="dimmed">
            Screenshots could not be loaded from the cluster master.
          </Text>
        </Group>
      </Paper>
    );
  }

  const altFor = (i: number) => `${name} screenshot ${i + 1} of ${validShots.length}`;

  return (
    <Stack gap="xs">
      <Box
        pos="relative"
        className="nex-subtle-box"
        style={{
          borderRadius: "var(--mantine-radius-md)",
          overflow: "hidden",
        }}
      >
        <UnstyledButton
          aria-label={`View ${altFor(current)} full size`}
          onClick={() => onLightboxChange(true)}
          style={{
            display: "block",
            width: "100%",
            aspectRatio: "16 / 9",
            maxHeight: 360,
            cursor: "zoom-in",
            overflow: "hidden",
          }}
        >
          <img
            src={currentSrc}
            alt={altFor(current)}
            width={960}
            height={540}
            onError={() => onShotError(currentSrc)}
            style={{
              display: "block",
              width: "100%",
              height: "100%",
              objectFit: "contain",
            }}
          />
        </UnstyledButton>

        {validShots.length > 1 && (
          <>
            <ActionIcon
              variant="default"
              size="md"
              radius="md"
              aria-label="Previous screenshot"
              onClick={() => step(-1)}
              style={{
                position: "absolute",
                left: 10,
                top: "50%",
                transform: "translateY(-50%)",
              }}
            >
              <IconChevronLeft size={16} aria-hidden="true" />
            </ActionIcon>
            <ActionIcon
              variant="default"
              size="md"
              radius="md"
              aria-label="Next screenshot"
              onClick={() => step(1)}
              style={{
                position: "absolute",
                right: 10,
                top: "50%",
                transform: "translateY(-50%)",
              }}
            >
              <IconChevronRight size={16} aria-hidden="true" />
            </ActionIcon>
          </>
        )}

        <Tooltip label="View full size" withArrow>
          <ActionIcon
            variant="default"
            size="sm"
            radius="sm"
            aria-label="Enlarge screenshot"
            onClick={() => onLightboxChange(true)}
            style={{
              position: "absolute",
              right: 10,
              bottom: 10,
            }}
          >
            <IconFullScreen size={14} aria-hidden="true" />
          </ActionIcon>
        </Tooltip>
      </Box>

      {validShots.length > 1 && (
        <Group gap={6} wrap="nowrap" style={{ overflowX: "auto", paddingBottom: 2 }}>
          {validShots.map((src, i) => {
            const active = i === current;
            return (
              <UnstyledButton
                type="button"
                key={src}
                className="nex-card-hover"
                aria-label={`Show screenshot ${i + 1}`}
                aria-current={active ? "true" : undefined}
                onClick={() => onSelectIndex(i)}
                style={{
                  flex: "0 0 auto",
                  width: 92,
                  aspectRatio: "16 / 9",
                  borderRadius: "var(--mantine-radius-sm)",
                  overflow: "hidden",
                  backgroundColor: "var(--nex-surface-subtle)",
                  border: active
                    ? "2px solid var(--mantine-color-nexBlue-filled)"
                    : "1px solid var(--nex-border)",
                  opacity: active ? 1 : 0.78,
                  cursor: "pointer",
                }}
              >
                <img
                  src={src}
                  alt=""
                  width={184}
                  height={104}
                  loading="lazy"
                  onError={() => onShotError(src)}
                  style={{
                    display: "block",
                    width: "100%",
                    height: "100%",
                    objectFit: "cover",
                  }}
                />
              </UnstyledButton>
            );
          })}
        </Group>
      )}

      {/* Full-size Lightbox Modal */}
      <Modal
        opened={lightboxOpen && Boolean(currentSrc)}
        onClose={() => onLightboxChange(false)}
        centered
        size="90%"
        radius="md"
        title={
          <Group gap="xs">
            <Text size="sm" fw={700}>
              {name}
            </Text>
            <Badge size="xs" variant="light" color="gray">
              {current + 1} of {validShots.length}
            </Badge>
          </Group>
        }
      >
        <Stack gap="sm">
          <Box
            className="nex-subtle-box"
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              width: "100%",
              aspectRatio: "16 / 9",
              borderRadius: "var(--mantine-radius-md)",
              overflow: "hidden",
              maxHeight: "74vh",
            }}
          >
            {currentSrc && (
              <img
                src={currentSrc}
                alt={altFor(current)}
                width={1280}
                height={720}
                onError={() => onShotError(currentSrc)}
                style={{
                  display: "block",
                  maxWidth: "100%",
                  maxHeight: "74vh",
                  width: "auto",
                  height: "auto",
                  objectFit: "contain",
                }}
              />
            )}
          </Box>
          <Group justify="space-between" align="center">
            <Group gap="xs">
              {validShots.length > 1 && (
                <>
                  <Button
                    size="xs"
                    variant="default"
                    leftSection={<IconChevronLeft size={14} />}
                    onClick={() => step(-1)}
                  >
                    Previous
                  </Button>
                  <Button
                    size="xs"
                    variant="default"
                    rightSection={<IconChevronRight size={14} />}
                    onClick={() => step(1)}
                  >
                    Next
                  </Button>
                </>
              )}
            </Group>
            <Button size="xs" variant="light" color="nexBlue" onClick={() => onLightboxChange(false)}>
              Close
            </Button>
          </Group>
        </Stack>
      </Modal>
    </Stack>
  );
}


export function CatalogueEntryModal({
  opened,
  cluster,
  entry,
  ctx,
  onClose,
  onInstall,
  onInspectApp,
  onReinstallKept,
  onClearKept,
  onSelectEntry,
  onConfigureHosts,
}: {
  opened: boolean;
  cluster: Cluster | null;
  entry: CatalogueEntry | null;
  ctx: ShellContext;
  onClose: () => void;
  onInstall: (clusterID: string, entry: CatalogueEntry) => void;
  onInspectApp: (clusterID: string, appID: string) => void;
  onReinstallKept?: (clusterID: string, kept: Application) => void;
  onClearKept?: (clusterID: string, kept: Application, removedAt: string, clusterName?: string) => void;
  onSelectEntry?: (entry: CatalogueEntry) => void;
  onConfigureHosts?: () => void;
}) {
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  const clusterID = cluster?.id ?? "";
  const entryCatalogueID = entry?.catalogue_id ?? "";
  const entryAppID = entry?.app_id ?? "";
  const entryDigest = entry?.digest ?? "";

  const [form, setForm] = useState<AppForm | null>(null);
  const [formLoading, setFormLoading] = useState(false);
  const [formError, setFormError] = useState("");
  const [shotIndex, setShotIndex] = useState(0);
  const [brokenShots, setBrokenShots] = useState<string[]>([]);
  const [lightboxOpen, setLightboxOpen] = useState(false);

  // Reset on open or an entry change so SSE refreshes preserve the current selection.
  const wasOpenedRef = useRef(false);
  const loadedKeyRef = useRef("");

  useEffect(() => {
    if (!opened || !clusterID || !entryCatalogueID || !entryAppID) {
      wasOpenedRef.current = false;
      loadedKeyRef.current = "";
      return;
    }

    const nextKey = `${clusterID}:${entryCatalogueID}:${entryAppID}:${entryDigest}`;
    if (wasOpenedRef.current && loadedKeyRef.current === nextKey) {
      return;
    }
    wasOpenedRef.current = true;
    loadedKeyRef.current = nextKey;

    setForm(null);
    setFormError("");
    setFormLoading(true);
    setShotIndex(0);
    setBrokenShots([]);
    setLightboxOpen(false);

    let cancelled = false;
    apiRef
      .current<AppForm>(`${appsBase(clusterID)}/describe`, "POST", {
        catalogue_id: entryCatalogueID,
        app_id: entryAppID,
      })
      .then(
        (reply) => {
          if (cancelled) return;
          setForm(reply);
          setFormLoading(false);
        },
        (err) => {
          if (cancelled) return;
          setFormError(errorText(err));
          setFormLoading(false);
        }
      );

    return () => {
      cancelled = true;
    };
  }, [opened, clusterID, entryCatalogueID, entryAppID, entryDigest]);

  const report = clusterID ? ctx.apps?.reports[clusterID] : undefined;
  const catalogue = clusterID ? ctx.apps?.catalogues[clusterID] : undefined;
  const source = catalogue?.sources.find((s) => s.id === entryCatalogueID);
  const master = cluster ? ctx.data.hosts.find((h) => h.id === cluster.master_host_id) : undefined;
  const reportBlock = appsReportBlock(report, ctx.unavailable);
  const stale = Boolean(reportBlock);

  const installs = useMemo(() => {
    if (!entry || !report) return [];
    return report.applications.filter(
      (a) =>
        a.application.source.kind === "catalogue" &&
        a.application.source.catalogue_id === entry.catalogue_id &&
        a.application.source.app_id === entry.app_id
    );
  }, [entry, report]);

  const keptForEntry = useMemo(() => {
    if (!entry || !report?.kept) return [];
    return report.kept.filter(
      (k) =>
        k.application.source.kind === "catalogue" &&
        k.application.source.catalogue_id === entry.catalogue_id &&
        k.application.source.app_id === entry.app_id
    );
  }, [entry, report]);

  const related = useMemo(() => {
    if (!entry || !catalogue?.entries) return { works: [], same: [] };
    return relatedCatalogueApps(catalogue.entries, entry);
  }, [catalogue?.entries, entry]);

  const screenshots = useMemo(() => {
    if (!clusterID || !entry?.screenshots?.length) return [];
    return entry.screenshots.map((path) =>
      catalogueScreenshotURL(clusterID, entry.catalogue_id, entry.app_id, path)
    );
  }, [clusterID, entry]);

  if (!cluster || !entry) {
    return (
      <Modal opened={opened} onClose={onClose} centered size="xl" radius="md" title="Package details">
        <Text size="xs" c="dimmed">
          No catalogue package selected.
        </Text>
      </Modal>
    );
  }

  const first = installs[0];
  const firstState = first ? appState(first, stale) : null;
  const firstOpenURL = first && !stale ? safeAppOpenURL(first) : undefined;

  const canManage = allows(ctx.access, "app.manage", {
    cluster_id: cluster.id,
    site_id: cluster.site_id,
  });
  const canDelete = allows(ctx.access, "app.delete", {
    cluster_id: cluster.id,
    site_id: cluster.site_id,
  });
  const clearBlockReason = !canDelete
    ? refusal("remove applications")
    : stale
      ? reportBlock
      : !report
        ? "Reading the applications report…"
        : "";
  const noHostsReason =
    "No host in this cluster runs applications. Turn one on under Updates & Runtime.";

  const baseBlockReason = !canManage
    ? refusal("install applications")
    : stale
      ? reportBlock
      : !report
        ? "Reading the applications report…"
        : !report.hosts.some((h) => h.enabled)
          ? noHostsReason
          : entry.incompatible || "";

  const formBlockers = form?.blockers ?? [];
  const installDisabled = Boolean(baseBlockReason) || formBlockers.length > 0;
  const installTooltip = [baseBlockReason, ...formBlockers].filter(Boolean).join(" ");

  const displayedReasons = [
    ...(baseBlockReason && !stale ? [baseBlockReason] : []),
    ...formBlockers.filter((b) => b !== baseBlockReason),
  ];

  const versionText = shownVersion(form?.version) || shownVersion(entry.version);
  const categoryLabelText = formatCategoryLabel(entry.category);
  const portsText = entry.ports?.map((p) => `${p.port}/${p.protocol}`).join(", ");
  const memoryText = entry.memory_mib
    ? `About ${entry.memory_mib >= 1024 ? `${+(entry.memory_mib / 1024).toFixed(1)} GiB` : `${entry.memory_mib} MiB`}`
    : undefined;
  const groups = form ? setupGroups(form.fields) : [];

  const websiteURL = safeExternalURL(entry.website);
  const docsURL = safeExternalURL(entry.docs_url);
  const releaseNotesURL = safeExternalURL(entry.release_notes_url);
  const sourceURL = safeExternalURL(entry.source_url);
  const issuesBaseURL = safeExternalURL(source?.issues_url);
  const reportIssueHref = issuesBaseURL
    ? catalogueIssueURL(
        issuesBaseURL,
        entry,
        source?.commit,
        releaseVersion(master?.inventory?.agent_version || ""),
        first
      )
    : undefined;

  const postInstallNote = form?.post_install || entry.post_install;
  const firstSignInNote = form?.first_sign_in || entry.first_sign_in;
  const updatedLabel = formatDateIfSet(entry.updated_at);
  const addedLabel = formatDateIfSet(entry.added_at);

  const storageName = (target: string) =>
    target === "host"
      ? "the host it ran on"
      : ctx.data.storage.find((s) => s.id === target)?.name ?? target;

  const facts: { label: string; value: ReactNode }[] = [
    ...(installs.length > 0
      ? [
          {
            label: "Installed as",
            value: (
              <Group gap={6} wrap="wrap">
                {installs.map((inst) => (
                  <Anchor
                    key={inst.application.id}
                    component="button"
                    type="button"
                    size="xs"
                    fw={600}
                    onClick={() => {
                      onClose();
                      onInspectApp(cluster.id, inst.application.id);
                    }}
                  >
                    {inst.application.settings.name}
                  </Anchor>
                ))}
              </Group>
            ),
          },
        ]
      : []),
    ...(versionText ? [{ label: "Version", value: <Text size="xs" ff="monospace" fw={600}>{versionText}</Text> }] : []),
    { label: "Category", value: categoryLabelText },
    ...(entry.license ? [{ label: "Licence", value: entry.license }] : []),
    {
      label: "Copies",
      value: entry.scalable || entry.scale?.length ? "One or several" : "One",
    },
    ...(portsText ? [{ label: "Ports", value: <Text size="xs" ff="monospace">{portsText}</Text> }] : []),
    ...(memoryText ? [{ label: "Memory", value: memoryText }] : []),
  ];

  const handleInstallClick = () => {
    if (installDisabled) return;
    onClose();
    onInstall(cluster.id, entry);
  };

  const renderExternalLinkRow = (label: string, url?: string) => {
    if (!url) return null;
    return (
      <Group justify="space-between" align="flex-start" gap="xs" wrap="nowrap">
        <Text size="xs" c="dimmed" style={{ flexShrink: 0 }}>
          {label}
        </Text>
        <Anchor
          href={url}
          target="_blank"
          rel="noopener noreferrer"
          size="xs"
          ta="right"
          style={{ wordBreak: "break-word" }}
          title={url}
        >
          {externalLinkLabel(url)} <IconOpenExternal size={12} style={{ verticalAlign: "-1px" }} />
        </Anchor>
      </Group>
    );
  };

  return (
    <Modal
      opened={opened}
      onClose={onClose}
      centered
      size="xl"
      radius="md"
      title={
        <Group gap="xs" wrap="nowrap">
          <Text size="sm" fw={700}>
            {entry.name}
          </Text>
          <Badge
            variant="light"
            color={categoryBadgeColor(entry.category)}
            size="xs"
            radius="sm"
            styles={{ label: { textTransform: "none", fontWeight: 600 } }}
          >
            {categoryLabelText}
          </Badge>
          {source && (
            <Badge
              variant="light"
              color={source.official === false ? "orange" : "nexBlue"}
              size="xs"
              radius="sm"
              styles={{ label: { textTransform: "none", fontWeight: 600 } }}
            >
              {source.name || entry.catalogue_id}
            </Badge>
          )}
        </Group>
      }
    >
      <Stack gap="md">
        {/* Hero Header */}
        <Paper
          p="md"
          radius="md"
          className="nex-subtle-box"
        >
          <Group justify="space-between" align="flex-start" wrap="wrap" gap="md">
            <Group align="flex-start" gap="md" wrap="nowrap" style={{ flex: 1, minWidth: 220 }}>
              <AppIconPlate
                src={entryLogo(entry)}
                name={entry.name}
                id={entry.app_id}
                size={56}
              />
              <Box style={{ flex: 1, minWidth: 0 }}>
                <Group gap="xs" wrap="wrap" align="center">
                  <Text size="lg" fw={700} lh={1.2}>
                    {entry.name}
                  </Text>
                  {versionText && (
                    <Badge variant="light" color="gray" size="xs" ff="monospace">
                      v{versionText}
                    </Badge>
                  )}
                  {first && firstState && (
                    <StatusBadge
                      status={stale ? "unknown" : first.state}
                      label={firstState.label}
                      size="xs"
                    />
                  )}
                  {first?.update_digest && (
                    <Badge
                      variant="light"
                      color="violet"
                      size="xs"
                      leftSection={<IconAppUpdate size={12} aria-hidden="true" />}
                    >
                      {first.update_images
                        ? "Newer image"
                        : updateLabel(first.update_version)}
                    </Badge>
                  )}
                </Group>

                <Text size="xs" mt={6} lh={1.5} c="dimmed">
                  {entry.summary}
                  {source?.name ? ` · from ${source.name}` : ""}
                </Text>

                {entry.tags && entry.tags.length > 0 && (
                  <Group gap={5} mt={8} wrap="wrap">
                    {entry.tags.map((tag) => (
                      <Badge
                        key={tag}
                        size="xs"
                        variant="outline"
                        color="gray"
                        radius="sm"
                        styles={{ label: { textTransform: "none", fontWeight: 500 } }}
                      >
                        {tag}
                      </Badge>
                    ))}
                  </Group>
                )}
              </Box>
            </Group>

            {/* Primary & Installed Actions */}
            <Group gap="xs" wrap="wrap" style={{ flexShrink: 0 }}>
              {first ? (
                <>
                  {firstOpenURL && (
                    <Button
                      component="a"
                      href={firstOpenURL}
                      target="_blank"
                      rel="noopener noreferrer"
                      size="xs"
                      color="nexBlue"
                      rightSection={<IconOpenExternal size={14} />}
                    >
                      Open web UI
                    </Button>
                  )}
                  <Button
                    size="xs"
                    variant="default"
                    leftSection={<IconShow size={14} />}
                    onClick={() => {
                      onClose();
                      onInspectApp(cluster.id, first.application.id);
                    }}
                  >
                    {installs.length > 1 ? "Manage" : `Manage ${first.application.settings.name}`}
                  </Button>
                  <Tooltip label={installTooltip} disabled={!installTooltip} withArrow>
                    <Button
                      size="xs"
                      variant="light"
                      color="nexBlue"
                      disabled={installDisabled}
                      leftSection={<IconDownload size={14} />}
                      onClick={handleInstallClick}
                    >
                      Install another copy
                    </Button>
                  </Tooltip>
                </>
              ) : (
                <Tooltip label={installTooltip} disabled={!installTooltip} withArrow>
                  <Button
                    size="sm"
                    color="nexBlue"
                    disabled={installDisabled}
                    leftSection={<IconDownload size={15} />}
                    onClick={handleInstallClick}
                  >
                    Install
                  </Button>
                </Tooltip>
              )}
            </Group>
          </Group>

          {/* Facts Strip */}
          {facts.length > 0 && (
            <>
              <Divider my="sm" style={{ borderColor: "var(--nex-border-subtle)" }} />
              <SimpleGrid cols={{ base: 2, sm: 3, md: Math.min(facts.length, 6) }} spacing="xs">
                {facts.map((fact) => (
                  <Box key={fact.label}>
                    <Text size="10.5px" fw={600} c="dimmed">
                      {fact.label}
                    </Text>
                    <Box mt={2}>
                      {typeof fact.value === "string" ? (
                        <Text size="xs" fw={600}>
                          {fact.value}
                        </Text>
                      ) : (
                        fact.value
                      )}
                    </Box>
                  </Box>
                ))}
              </SimpleGrid>
            </>
          )}
        </Paper>

        {/* Stale data and installation warnings */}
        {stale && (
          <InlineAlert tone="warn">
            <Text size="xs">
              <strong>{cluster.name}</strong>: {reportBlock}
            </Text>
          </InlineAlert>
        )}

        {displayedReasons.length > 0 && (
          <InlineAlert
            tone="warn"
            title="Cannot install right now"
          >
            <Stack gap={4}>
              {displayedReasons.map((reason, idx) => (
                <Group key={idx} justify="space-between" align="center" gap="xs" wrap="wrap">
                  <Text size="xs">{reason}</Text>
                  {reason === noHostsReason && onConfigureHosts && (
                    <Button
                      size="compact-xs"
                      variant="light"
                      color="orange"
                      leftSection={<IconHosts size={14} />}
                      onClick={() => {
                        onClose();
                        onConfigureHosts();
                      }}
                    >
                      Configure app hosts
                    </Button>
                  )}
                </Group>
              ))}
            </Stack>
          </InlineAlert>
        )}

        {form?.warnings && form.warnings.length > 0 && (
          <InlineAlert
            tone="warn"
            title="Package notes"
          >
            <Stack gap={4}>
              {form.warnings.map((w, i) => (
                <Text key={i} size="xs">
                  {w}
                </Text>
              ))}
            </Stack>
          </InlineAlert>
        )}

        {/* Main Content + Details Sidebar */}
        <Grid gutter="md" align="flex-start">
          {/* Left Column: Screenshots, About, Setup Requirements, What it Runs, Kept Data */}
          <Grid.Col span={{ base: 12, md: 8 }}>
            <Stack gap="md">
            {screenshots.length > 0 && (
              <ScreenshotGallery
                name={entry.name}
                shots={screenshots}
                activeIndex={shotIndex}
                onSelectIndex={setShotIndex}
                brokenShots={brokenShots}
                onShotError={(src) =>
                  setBrokenShots((prev) => (prev.includes(src) ? prev : [...prev, src]))
                }
                lightboxOpen={lightboxOpen}
                onLightboxChange={setLightboxOpen}
              />
            )}

            {/* About */}
            <Card className="nex-card" padding="md" radius="md">
              <Text size="sm" fw={700} mb="xs">
                About
              </Text>
              <FormattedDescription text={entry.description || entry.summary} />
            </Card>

            {/* Post-install / First sign-in guidance */}
            {(postInstallNote || firstSignInNote) && (
              <Card className="nex-card" padding="md" radius="md">
                <Text size="sm" fw={700} mb="xs">
                  After installation
                </Text>
                <Stack gap="xs">
                  {firstSignInNote && (
                    <Box>
                      <Text size="xs" fw={600} mb={2}>
                        First sign-in
                      </Text>
                      <Text size="xs" lh={1.55} c="dimmed" style={{ whiteSpace: "pre-line" }}>
                        {firstSignInNote}
                      </Text>
                    </Box>
                  )}
                  {postInstallNote && (
                    <Box>
                      <Text size="xs" fw={600} mb={2}>
                        Setup notes
                      </Text>
                      <Text size="xs" lh={1.55} c="dimmed" style={{ whiteSpace: "pre-line" }}>
                        {postInstallNote}
                      </Text>
                    </Box>
                  )}
                </Stack>
              </Card>
            )}

            {/* What setup asks for */}
            <Card className="nex-card" padding="md" radius="md">
              <Text size="sm" fw={700} mb="xs">
                What setup asks for
              </Text>
              {formError ? (
                <Text size="xs" c="orange">
                  {formError}
                </Text>
              ) : formLoading || !form ? (
                <Group gap="xs">
                  <Loader size="xs" color="nexBlue" />
                  <Text size="xs" c="dimmed">
                    Asking the cluster master…
                  </Text>
                </Group>
              ) : groups.length > 0 ? (
                <Stack gap="sm">
                  {groups.map((g) => (
                    <Box key={g.title}>
                      <Group gap={6} mb={4}>
                        <Text size="xs" fw={700}>
                          {g.title}
                        </Text>
                        <Text size="xs" c="dimmed">
                          · {g.count}
                        </Text>
                      </Group>
                      <Box
                        component="ul"
                        my={0}
                        pl="md"
                        style={{ fontSize: "var(--mantine-font-size-xs)" }}
                      >
                        {g.fields.map((f) => (
                          <Box key={f.variable} component="li" mb={2} style={{ lineHeight: 1.5 }}>
                            {f.label === "Tz" ? "Time zone" : f.label}
                            {f.required && !f.default ? (
                              <Text span size="xs" c="dimmed">
                                {" "}
                                (required)
                              </Text>
                            ) : null}
                          </Box>
                        ))}
                      </Box>
                    </Box>
                  ))}
                </Stack>
              ) : (
                <Text size="xs" c="dimmed">
                  Nothing; it is ready to install.
                </Text>
              )}
            </Card>

            {/* What it runs */}
            {form?.runs && form.runs.length > 0 && (
              <Card className="nex-card" padding="md" radius="md">
                <Text size="sm" fw={700} mb="xs">
                  What it runs
                </Text>
                <Box style={{ overflowX: "auto" }}>
                  <Table className="nex-table" fz="xs">
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>Part</Table.Th>
                        <Table.Th>Software</Table.Th>
                        <Table.Th>Version</Table.Th>
                        <Table.Th>Copies</Table.Th>
                        <Table.Th>Ports</Table.Th>
                        <Table.Th>Folders</Table.Th>
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {form.runs.map((r) => {
                        const rv = shownVersion(r.version);
                        return (
                          <Table.Tr key={r.service}>
                            <Table.Td fw={600}>{r.service}</Table.Td>
                            <Table.Td>
                              <Text
                                size="xs"
                                ff="monospace"
                                title={r.image}
                                style={{ wordBreak: "break-all" }}
                              >
                                {r.image}
                              </Text>
                            </Table.Td>
                            <Table.Td>
                              {rv ? (
                                <Text
                                  size="xs"
                                  ff="monospace"
                                  title={rv}
                                  truncate
                                  maw={120}
                                >
                                  {rv}
                                </Text>
                              ) : (
                                "-"
                              )}
                            </Table.Td>
                            <Table.Td>{r.scales ? "One or several" : "One"}</Table.Td>
                            <Table.Td>
                              <Text size="xs" ff="monospace">
                                {r.ports?.map((p) => `${p.target}/${p.protocol || "tcp"}`).join(", ") ||
                                  "-"}
                              </Text>
                            </Table.Td>
                            <Table.Td>
                              <Text size="xs" ff="monospace">
                                {r.folders?.map((f) => f.path).join(", ") || "-"}
                              </Text>
                            </Table.Td>
                          </Table.Tr>
                        );
                      })}
                    </Table.Tbody>
                  </Table>
                </Box>
              </Card>
            )}

            {/* Kept Data from earlier removed installs */}
            {keptForEntry.length > 0 && (
              <Card className="nex-card" padding="md" radius="md">
                <Text size="sm" fw={700} mb="xs">
                  Removed applications with kept data
                </Text>
                <Stack gap="xs">
                  {keptForEntry.map(({ application: keptApp, removed_at }) => {
                    const places = [
                      ...new Set((keptApp.settings.storage ?? []).map((st) => storageName(st.target))),
                    ];
                    return (
                      <Group
                        key={keptApp.id}
                        justify="space-between"
                        align="center"
                        wrap="wrap"
                        gap="xs"
                      >
                        <Box>
                          <Text size="xs" fw={700}>
                            {keptApp.settings.name}
                          </Text>
                          <Text size="xs" c="dimmed">
                            Removed {relativeTime(removed_at)}
                            {places.length
                              ? `. Its folders are kept on ${places.join(" and ")}.`
                              : "."}
                          </Text>
                        </Box>
                        {(onReinstallKept || onClearKept) && (
                          <Group gap="xs" wrap="wrap">
                            {onReinstallKept && (
                              <Tooltip label={baseBlockReason} disabled={!baseBlockReason} withArrow>
                                <span>
                                  <Button
                                    size="compact-xs"
                                    variant="light"
                                    color="nexBlue"
                                    disabled={Boolean(baseBlockReason)}
                                    onClick={() => {
                                      onClose();
                                      onReinstallKept(cluster.id, keptApp);
                                    }}
                                  >
                                    {places.length
                                      ? "Install again with its old folders"
                                      : "Install again"}
                                  </Button>
                                </span>
                              </Tooltip>
                            )}
                            {onClearKept && (
                              <Tooltip
                                label={clearBlockReason}
                                disabled={!clearBlockReason}
                                withArrow
                              >
                                <span>
                                  <Button
                                    size="compact-xs"
                                    variant="subtle"
                                    color="gray"
                                    leftSection={<IconClose size={13} aria-hidden="true" />}
                                    disabled={Boolean(clearBlockReason)}
                                    onClick={() => {
                                      onClose();
                                      onClearKept(cluster.id, keptApp, removed_at, cluster.name);
                                    }}
                                  >
                                    Clear…
                                  </Button>
                                </span>
                              </Tooltip>
                            )}
                          </Group>
                        )}
                      </Group>
                    );
                  })}
                </Stack>
              </Card>
            )}
            </Stack>
          </Grid.Col>

          {/* Right Column: Metadata Details & Issue Link */}
          <Grid.Col span={{ base: 12, md: 4 }}>
            <Stack gap="md">
            <Card className="nex-card" padding="md" radius="md">
              <Text size="sm" fw={700} mb="sm">
                Details
              </Text>
              <Stack gap="xs">
                {entry.publisher && (
                  <Group justify="space-between" align="flex-start" gap="xs" wrap="nowrap">
                    <Text size="xs" c="dimmed" style={{ flexShrink: 0 }}>
                      Publisher
                    </Text>
                    <Text size="xs" fw={600} ta="right" style={{ minWidth: 0, wordBreak: "break-word" }}>
                      {entry.publisher}
                    </Text>
                  </Group>
                )}
                {renderExternalLinkRow("Website", websiteURL)}
                {renderExternalLinkRow("Documentation", docsURL)}
                {renderExternalLinkRow("Release notes", releaseNotesURL)}
                {renderExternalLinkRow("Source code", sourceURL)}
                {entry.license && (
                  <Group justify="space-between" align="flex-start" gap="xs" wrap="nowrap">
                    <Text size="xs" c="dimmed" style={{ flexShrink: 0 }}>
                      Licence
                    </Text>
                    <Text size="xs" ta="right" style={{ minWidth: 0, wordBreak: "break-word" }}>
                      {entry.license}
                    </Text>
                  </Group>
                )}
                {updatedLabel && (
                  <Group justify="space-between" align="flex-start" gap="xs" wrap="nowrap">
                    <Text size="xs" c="dimmed" style={{ flexShrink: 0 }}>
                      Updated
                    </Text>
                    <Text size="xs" ta="right">
                      {updatedLabel}
                    </Text>
                  </Group>
                )}
                {addedLabel && (
                  <Group justify="space-between" align="flex-start" gap="xs" wrap="nowrap">
                    <Text size="xs" c="dimmed" style={{ flexShrink: 0 }}>
                      Added
                    </Text>
                    <Text size="xs" ta="right">
                      {addedLabel}
                    </Text>
                  </Group>
                )}
                {entry.architectures && entry.architectures.length > 0 && (
                  <Group justify="space-between" align="flex-start" gap="xs" wrap="nowrap">
                    <Text size="xs" c="dimmed" style={{ flexShrink: 0 }}>
                      Processors
                    </Text>
                    <Text size="xs" ff="monospace" ta="right" style={{ minWidth: 0, wordBreak: "break-word" }}>
                      {entry.architectures.join(", ")}
                    </Text>
                  </Group>
                )}
                {source && (
                  <>
                    <Divider my={4} style={{ borderColor: "var(--nex-border-subtle)" }} />
                    <Box>
                      <Group justify="space-between" align="flex-start" gap="xs" wrap="nowrap">
                        <Text size="xs" c="dimmed" style={{ flexShrink: 0 }}>
                          Catalogue
                        </Text>
                        <Text size="xs" fw={600} ta="right" style={{ minWidth: 0, wordBreak: "break-word" }}>
                          {source.name || source.id}
                        </Text>
                      </Group>
                      <Text size="11px" mt={4} lh={1.45} c="dimmed">
                        {source.official
                          ? "The catalogue Nex Core reads; apps join it by review in its public repository."
                          : "Third-party catalogue source. Nex Core reads packages as published without reviewing them."}
                      </Text>
                    </Box>
                  </>
                )}
                {cluster && (
                  <Group justify="space-between" align="flex-start" gap="xs" wrap="nowrap">
                    <Text size="xs" c="dimmed" style={{ flexShrink: 0 }}>
                      Target cluster
                    </Text>
                    <Text size="xs" fw={600} ta="right" style={{ minWidth: 0, wordBreak: "break-word" }}>
                      {cluster.name}
                    </Text>
                  </Group>
                )}
              </Stack>
            </Card>

            {reportIssueHref && (
              <Card className="nex-card" padding="md" radius="md">
                <Text size="sm" fw={700} mb={6}>
                  Package issues
                </Text>
                <Text size="xs" mb="xs" lh={1.45} c="dimmed">
                  Opens the catalogue issue tracker pre-filled with this package ID and version (never
                  host names, addresses, or settings).
                </Text>
                <Anchor
                  href={reportIssueHref}
                  target="_blank"
                  rel="noopener noreferrer"
                  size="xs"
                  fw={600}
                >
                  Report a package issue <IconOpenExternal size={14} style={{ verticalAlign: "-1px" }} />
                </Anchor>
              </Card>
            )}
            </Stack>
          </Grid.Col>
        </Grid>

        {/* Related Apps: Works with & More in Category */}
        {(related.works.length > 0 || related.same.length > 0) && onSelectEntry && (
          <Stack gap="sm" mt={4}>
            {related.works.length > 0 && (
              <Box>
                <Text size="xs" fw={700} mb="xs">
                  Works with
                </Text>
                <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="xs">
                  {related.works.map((rel) => {
                    const relInstalled = Boolean(
                      report?.applications.some(
                        (a) =>
                          a.application.source.kind === "catalogue" &&
                          a.application.source.catalogue_id === rel.catalogue_id &&
                          a.application.source.app_id === rel.app_id
                      )
                    );
                    return (
                      <UnstyledButton
                        type="button"
                        key={`${rel.catalogue_id}:${rel.app_id}`}
                        className="nex-subtle-box nex-card-hover"
                        onClick={() => onSelectEntry(rel)}
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: 10,
                          padding: "8px 10px",
                          borderRadius: "var(--mantine-radius-md)",
                          textAlign: "left",
                          cursor: "pointer",
                        }}
                      >
                        <AppIconPlate
                          src={entryLogo(rel)}
                          name={rel.name}
                          id={rel.app_id}
                          size={32}
                        />
                        <Box style={{ flex: 1, minWidth: 0 }}>
                          <Group gap={6} wrap="nowrap">
                            <Text size="xs" fw={700} truncate>
                              {rel.name}
                            </Text>
                            {relInstalled && (
                              <IconSuccess
                                size={14}
                                style={{ flexShrink: 0 }}
                              />
                            )}
                          </Group>
                          <Text size="11px" truncate c="dimmed">
                            {rel.summary}
                          </Text>
                        </Box>
                      </UnstyledButton>
                    );
                  })}
                </SimpleGrid>
              </Box>
            )}

            {related.same.length > 0 && (
              <Box>
                <Text size="xs" fw={700} mb="xs">
                  More in {categoryLabelText}
                </Text>
                <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="xs">
                  {related.same.map((rel) => {
                    const relInstalled = Boolean(
                      report?.applications.some(
                        (a) =>
                          a.application.source.kind === "catalogue" &&
                          a.application.source.catalogue_id === rel.catalogue_id &&
                          a.application.source.app_id === rel.app_id
                      )
                    );
                    return (
                      <UnstyledButton
                        type="button"
                        key={`${rel.catalogue_id}:${rel.app_id}`}
                        className="nex-subtle-box nex-card-hover"
                        onClick={() => onSelectEntry(rel)}
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: 10,
                          padding: "8px 10px",
                          borderRadius: "var(--mantine-radius-md)",
                          textAlign: "left",
                          cursor: "pointer",
                        }}
                      >
                        <AppIconPlate
                          src={entryLogo(rel)}
                          name={rel.name}
                          id={rel.app_id}
                          size={32}
                        />
                        <Box style={{ flex: 1, minWidth: 0 }}>
                          <Group gap={6} wrap="nowrap">
                            <Text size="xs" fw={700} truncate>
                              {rel.name}
                            </Text>
                            {relInstalled && (
                              <IconSuccess
                                size={14}
                                style={{ flexShrink: 0 }}
                              />
                            )}
                          </Group>
                          <Text size="11px" truncate c="dimmed">
                            {rel.summary}
                          </Text>
                        </Box>
                      </UnstyledButton>
                    );
                  })}
                </SimpleGrid>
              </Box>
            )}
          </Stack>
        )}
      </Stack>
    </Modal>
  );
}
