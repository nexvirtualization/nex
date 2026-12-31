// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import {
  ActionIcon,
  Badge,
  Box,
  Button,
  Card,
  Checkbox,
  Code,
  Divider,
  FileButton,
  Group,
  Input,
  Loader,
  Modal,
  NumberInput,
  Paper,
  PasswordInput,
  Radio,
  ScrollArea,
  Select,
  SimpleGrid,
  Stack,
  Stepper,
  Switch,
  Text,
  Textarea,
  TextInput,
  Tooltip,
} from "@mantine/core";
import {
  IconAppUpdate,
  IconApplication,
  IconArrowLeft,
  IconArrowRight,
  IconCheck,
  IconDelete,
  IconDownload,
  IconHosts,
  IconKey,
  IconNetworks,
  IconOpenExternal,
  IconPlus,
  IconRefresh,
  IconSettings,
  IconStorage,
  IconUpload,
  IconWaiting,
} from "../../../icons";
import { InlineAlert, StatusBadge, type ControllerPageProps } from "../..";
import { allows, clusterPlace, refusal } from "../../../access";
import {
  appsReportBlock,
  appBase,
  appDNSName,
  appsBase,
  attachmentText,
  entryLogo,
  errorText,
  logoSrc,
  networkChoices,
  networkName,
  sendApps,
  swarmNetworkSummary,
  updateApp,
  usesHostStorage,
  type AppDNSServer,
  type AppEnv,
  type AppExtraHost,
  type AppField,
  type AppForm,
  type AppHealthCheck,
  type AppMount,
  type AppNetwork,
  type AppPort,
  type AppRedundancy,
  type AppResources,
  type AppSettings,
  type AppStatus,
  type AppSwarmAttachment,
  type AppSwarmNetwork,
  type Application,
  type CatalogueEntry,
} from "../../../apps-model";
import { SwarmNetworkCreateModal } from "../networks/SwarmNetworkCreateModal";
import { ComposeTreePreview } from "./ComposeTreePreview";
import { AppLimitsPanel } from "./AppLimitsPanel";
import { tagSuggestions } from "../../../tag-colours";
import { TagEditor } from "../../TagEditor";
import { changeTagColour } from "../../TagColourPicker";
import { describeSecret, generateSecret, secretFits } from "../../../apps-secrets";
import type { ShellContext } from "../../../shell-types";
import type { Cluster, Operation } from "../../../types";
import { formatBytes, formatNetworkRate, formatRate as formatByteRate } from "../../format";


const PLATE_HUES = [
  "indigo",
  "teal",
  "violet",
  "cyan",
  "pink",
  "orange",
  "grape",
  "blue",
  "nexBlue",
] as const;

export function appPlateHue(key: string): string {
  const clean = key.trim().toLowerCase();
  if (!clean) return "nexBlue";
  let hash = 0;
  for (let i = 0; i < clean.length; i++) {
    hash = (hash * 31 + clean.charCodeAt(i)) >>> 0;
  }
  return PLATE_HUES[hash % PLATE_HUES.length];
}

function appMonogram(name: string): string {
  const words = name.trim().split(/[\s\-_./]+/).filter(Boolean);
  if (words.length >= 2) {
    return `${words[0][0]}${words[1][0]}`.toUpperCase();
  }
  return (name.trim().slice(0, 2) || "AP").toUpperCase();
}

export function AppIconPlate({
  src,
  name,
  id,
  size = 44,
  borderless = false,
}: {
  src?: string;
  name: string;
  id?: string;
  size?: number;
  borderless?: boolean;
}) {
  const [broken, setBroken] = useState(false);
  useEffect(() => {
    setBroken(false);
  }, [src]);

  const hue = appPlateHue(id || name);
  const innerSize = borderless ? size : Math.round(size * 0.74);
  const radius = Math.max(8, Math.round(size * 0.27));
  const innerRadius = borderless ? Math.max(6, Math.round(size * 0.22)) : Math.max(6, Math.round(size * 0.2));
  const showLogo = Boolean(src) && !broken;

  const content = showLogo ? (
    <Box
      style={{
        width: innerSize,
        height: innerSize,
        borderRadius: innerRadius,
        backgroundColor: "var(--mantine-color-white)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        padding: Math.max(2, Math.round(size * 0.08)),
        overflow: "hidden",
        flexShrink: 0,
      }}
    >
      <img
        src={src}
        alt=""
        width={Math.round(innerSize * 0.84)}
        height={Math.round(innerSize * 0.84)}
        loading="lazy"
        decoding="async"
        onError={() => setBroken(true)}
        style={{ objectFit: "contain", display: "block" }}
      />
    </Box>
  ) : (
    <Box
      style={{
        width: innerSize,
        height: innerSize,
        borderRadius: innerRadius,
        background:
          hue === "teal" || hue === "orange" || hue === "cyan"
            ? `linear-gradient(135deg, color-mix(in srgb, var(--mantine-color-${hue}-8) 84%, black) 0%, color-mix(in srgb, var(--mantine-color-${hue}-9) 82%, black) 100%)`
            : `linear-gradient(135deg, var(--mantine-color-${hue}-7) 0%, var(--mantine-color-${hue}-9) 100%)`,
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        color: "var(--mantine-color-white)",
        fontSize: size >= 44 ? 13 : 11,
        fontWeight: 800,
        letterSpacing: "0.03em",
        userSelect: "none",
        flexShrink: 0,
      }}
    >
      {appMonogram(name)}
    </Box>
  );

  if (borderless) {
    return (
      <Box aria-hidden="true" style={{ display: "inline-flex", flexShrink: 0 }}>
        {content}
      </Box>
    );
  }

  return (
    <Box
      aria-hidden="true"
      style={{
        width: size,
        height: size,
        borderRadius: radius,
        backgroundColor: `var(--mantine-color-${hue}-light)`,
        border: `1px solid var(--mantine-color-${hue}-outline)`,
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        flexShrink: 0,
        boxShadow: "var(--nex-card-shadow)",
      }}
    >
      {content}
    </Box>
  );
}

export { formatBytes };

export function formatRate(
  bps: number | null | undefined,
  kind: "bytes" | "network" = "bytes"
): string {
  return kind === "network" ? formatNetworkRate(bps) : formatByteRate(bps);
}

export function formatPercent(v: number | null | undefined): string {
  if (v == null || !Number.isFinite(v)) return "-";
  return `${v.toFixed(v < 10 ? 1 : 0)}%`;
}

export function safeAppOpenURL(app: AppStatus): string | undefined {
  const url = app.web?.[0]?.url;
  return url && /^https?:\/\/[^\s]+$/i.test(url) ? url : undefined;
}

const FRIENDLY_LABELS: Record<string, string> = {
  tz: "Time zone",
  timezone: "Time zone",
  time_zone: "Time zone",
  puid: "User ID",
  uid: "User ID",
  user_id: "User ID",
  user_uid: "User ID",
  pgid: "Group ID",
  gid: "Group ID",
  group_id: "Group ID",
  user_gid: "Group ID",
};

const UPPER_ACRONYMS = new Set([
  "id",
  "url",
  "api",
  "http",
  "https",
  "tls",
  "ssl",
  "dns",
  "ip",
  "db",
  "smtp",
  "ldap",
  "oidc",
  "ssh",
  "vpn",
  "cpu",
  "ram",
  "gpu",
]);

export function friendlyFieldLabel(f: Pick<AppField, "variable" | "label">): string {
  const raw = (f.label || f.variable || "").trim();
  const normalized = raw.toLowerCase().replace(/[\s-]+/g, "_");
  if (FRIENDLY_LABELS[normalized]) return FRIENDLY_LABELS[normalized];
  if (raw === f.variable && /^[A-Z0-9_]+$/.test(raw) && raw.includes("_")) {
    return raw
      .toLowerCase()
      .split("_")
      .filter(Boolean)
      .map((w, i) =>
        UPPER_ACRONYMS.has(w) ? w.toUpperCase() : i === 0 ? w[0].toUpperCase() + w.slice(1) : w
      )
      .join(" ");
  }
  return raw;
}

export function humanizeComposeError(raw: string): string {
  let msg = raw.trim();
  if (!msg) return "";
  msg = msg
    .replace(/(not valid YAML:\s*)(?:yaml:\s*)+/i, "$1")
    .replace(/^(?:yaml:\s*)+/i, "")
    .replace(/unmarshal errors:\s+/i, "");
  if (/^[a-z]/.test(msg)) msg = msg[0].toUpperCase() + msg.slice(1);
  return msg;
}

const isTimeZoneField = (f: AppField) =>
  f.kind === "text" && /^(TZ|TIMEZONE|TIME_ZONE)$/i.test(f.variable);
const isIDField = (f: AppField) =>
  f.kind === "text" && /^(P?UID|P?GID|USER_ID|GROUP_ID|USER_UID|USER_GID)$/i.test(f.variable);

function startingAnswer(f: AppField, zone: string): string | undefined {
  if (isTimeZoneField(f) && zone && (!f.default || /^(Etc\/)?(UTC|GMT)$/i.test(f.default))) {
    return zone;
  }
  if (isIDField(f) && !f.default) return "0";
  return f.default;
}

function cleanRedundancy(r?: AppRedundancy): AppRedundancy | undefined {
  if (!r) return undefined;
  const pickDefined = <T extends object>(o?: T) =>
    Object.fromEntries(
      Object.entries(o ?? {}).filter(
        ([, v]) => v !== undefined && v !== "" && v !== 0 && v !== false
      )
    ) as Partial<T>;
  const update = pickDefined(r.update);
  const restart = pickDefined(r.restart);
  const health = r.health
    ?.filter((h) => h.service)
    .map((h) => pickDefined(h) as AppHealthCheck);
  const resources = r.resources
    ?.filter((x) => x.service)
    .map((x) => pickDefined(x) as AppResources)
    .filter((x) => Object.keys(x).length > 1);
  const out: AppRedundancy = {
    ...(r.max_per_host ? { max_per_host: r.max_per_host } : {}),
    ...(Object.keys(update).length ? { update } : {}),
    ...(Object.keys(restart).length ? { restart } : {}),
    ...(health?.length ? { health } : {}),
    ...(resources?.length ? { resources } : {}),
  };
  return Object.keys(out).length ? out : undefined;
}

// Core names an extra mount's folder by its storage variable, which must be the application's own.
export function nextMountVariable(taken: string[]): string {
  let n = 1;
  while (taken.includes(`EXTRA_MOUNT_${n}`)) n++;
  return `EXTRA_MOUNT_${n}`;
}

export function mountsIssue(mounts: AppMount[]): string {
  return mounts.every((m) => m.service && /^\/[^:]/.test(m.path))
    ? ""
    : "Give each extra mount a service and a container path such as /data, or remove it.";
}

export function pinAppToOneHost(s: AppSettings, hosts: AppForm["hosts"]): AppSettings {
  if (!usesHostStorage(s) || s.host_ids?.length === 1) return s;
  const enabled = hosts.filter((h) => h.enabled).map((h) => h.id);
  const host = s.host_ids?.find((id) => enabled.includes(id)) ?? enabled[0];
  return host ? { ...s, host_ids: [host] } : s;
}

// clearSwarmNetworks sends an empty list of Swarm networks, which removes them; otherwise Core keeps them.
export function cleanAppSettings(s: AppSettings, clearSwarmNetworks?: boolean): AppSettings {
  const redundancy = cleanRedundancy(s.redundancy);
  // Extra mappings are kept while publishing is off (Core leaves them unpublished), so turning it
  // back on restores them.
  // A row with both ports blank is unused and dropped; one with a single port cleared is sent so
  // Core says what it lacks rather than the mapping vanishing.
  const ports = s.advanced?.ports?.filter((p) => p.published > 0 || p.target > 0);
  const advanced = {
    mounts: s.advanced?.mounts?.length ? s.advanced.mounts : undefined,
    ports: ports?.length ? ports : undefined,
    env: s.advanced?.env?.length ? s.advanced.env : undefined,
    dns_servers: s.advanced?.dns_servers?.length ? s.advanced.dns_servers : undefined,
    extra_hosts: s.advanced?.extra_hosts?.length ? s.advanced.extra_hosts : undefined,
  };
  return {
    name: s.name.trim(),
    copies: s.copies || 1,
    ...(Object.keys(s.answers ?? {}).length ? { answers: s.answers } : {}),
    ...(s.storage?.length
      ? {
          storage: s.storage.map((st) => ({
            variable: st.variable,
            target: st.target,
            ...(st.target !== "host" && st.path ? { path: st.path } : {}),
          })),
        }
      : {}),
    ...(s.host_ids?.length ? { host_ids: [...s.host_ids].sort() } : {}),
    ...(s.group?.trim() ? { group: s.group.trim() } : {}),
    ...(s.tags?.length ? { tags: s.tags } : {}),
    ...(Object.values(advanced).some(Boolean) ? { advanced } : {}),
    ...(s.overrides?.trim() ? { overrides: s.overrides } : {}),
    ...(s.primary_network ? { primary_network: s.primary_network } : {}),
    ...(s.publish_ports !== undefined ? { publish_ports: s.publish_ports } : {}),
    ...(s.networks?.length
      ? {
          networks: s.networks.map((n) => ({
            network_id: n.network_id,
            service: n.service,
            mode: n.mode,
            ...(n.mode === "static"
              ? {
                  address: n.address?.trim() ?? "",
                  ...(n.no_gateway ? {} : { gateway: n.gateway?.trim() ?? "" }),
                }
              : {}),
            ...(n.no_gateway ? { no_gateway: true } : {}),
          })),
        }
      : {}),
    ...(s.swarm_networks?.length
      ? {
          swarm_networks: s.swarm_networks
            .filter((sn) => sn.network_id)
            .map((sn) => {
              const aliases = (sn.aliases ?? []).map((a) => a.trim().toLowerCase()).filter(Boolean);
              return {
                network_id: sn.network_id,
                ...(sn.service ? { service: sn.service } : {}),
                ...(aliases.length ? { aliases: [...new Set(aliases)] } : {}),
              };
            }),
        }
      : clearSwarmNetworks
        ? { swarm_networks: [] }
        : {}),
    ...(s.hardware?.length ? { hardware: s.hardware } : {}),
    ...(redundancy ? { redundancy } : {}),
    ...(s.ignored_update ? { ignored_update: s.ignored_update } : {}),
    ...(s.ignored_images ? { ignored_images: s.ignored_images } : {}),
  };
}

export function buildInitialSettings(form: AppForm, name: string): AppSettings {
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  return {
    name,
    copies: 1,
    host_ids: [],
    tags: [],
    group: "",
    primary_network: "host",
    answers: Object.fromEntries(
      form.fields
        .filter((f) => f.kind !== "storage")
        .map((f) => [f.variable, startingAnswer(f, zone)])
        .filter((entry): entry is [string, string] => entry[1] !== undefined)
    ),
    storage: form.fields
      .filter((f) => f.kind === "storage")
      .map((f) => ({ variable: f.variable, target: "host" })),
    advanced: { mounts: [], ports: [], env: [] },
  };
}

function parseAliasInput(raw: string): string[] {
  return [...new Set(raw.toLowerCase().split(/[\s,]+/).map((s) => s.trim()).filter(Boolean))];
}

// keptPublishChoice carries the publishing choice the operator made into rebuilt settings.
export function keptPublishChoice(prev: AppSettings, touched: boolean): Partial<AppSettings> {
  return touched && prev.publish_ports !== undefined ? { publish_ports: prev.publish_ports } : {};
}

export function selectPrimaryNetwork(
  settings: AppSettings,
  primaryNetwork: string,
  service: string,
  swarmNetworkIDs: ReadonlySet<string>,
  internalSwarmIDs: ReadonlySet<string>,
  keepPublishPorts: boolean
): Partial<AppSettings> {
  const prevPrimary = settings.primary_network || "host";
  const nextIsSwarm = swarmNetworkIDs.has(primaryNetwork);
  const prevDefaultPublish =
    prevPrimary === "host" ||
    (swarmNetworkIDs.has(prevPrimary) && !internalSwarmIDs.has(prevPrimary));
  const nextDefaultPublish =
    primaryNetwork === "host" || (nextIsSwarm && !internalSwarmIDs.has(primaryNetwork));

  // Preserve existing cluster LAN attachments (including fixed addresses) with no_gateway when
  // moving the default route elsewhere; operators detach cluster LAN attachments explicitly.
  const networks = (settings.networks ?? []).map((n) => ({
    ...n,
    ...(n.network_id === primaryNetwork ? { service } : {}),
    no_gateway: n.network_id !== primaryNetwork,
    ...(n.network_id !== primaryNetwork ? { gateway: undefined } : {}),
  }));
  if (
    primaryNetwork !== "host" &&
    !nextIsSwarm &&
    !networks.some((n) => n.network_id === primaryNetwork)
  ) {
    networks.unshift({
      network_id: primaryNetwork,
      service,
      mode: "dhcp",
      no_gateway: false,
    });
  }

  // Keep additional Swarm attachments; replace the previous primary Swarm attachment when changing
  // (even if the previous Swarm network was deleted and is no longer in swarmNetworkIDs).
  const swarmNetworks = (settings.swarm_networks ?? []).filter(
    (sn) =>
      !(
        prevPrimary !== "host" &&
        sn.network_id === prevPrimary &&
        primaryNetwork !== prevPrimary &&
        (!sn.service || sn.service === service)
      )
  );
  if (
    nextIsSwarm &&
    !swarmNetworks.some(
      (sn) => sn.network_id === primaryNetwork && (!sn.service || sn.service === service)
    )
  ) {
    swarmNetworks.unshift({
      network_id: primaryNetwork,
      service: service || undefined,
    });
  }

  return {
    primary_network: primaryNetwork,
    networks,
    swarm_networks: swarmNetworks,
    // An existing application, or a new one whose switch the operator used, keeps the choice.
    ...(!keepPublishPorts && prevDefaultPublish !== nextDefaultPublish
      ? { publish_ports: nextDefaultPublish }
      : {}),
  };
}

const COMPOSE_EXAMPLES = [
  {
    label: "Web app with one folder",
    compose: `x-nex:
  name: Website
  options:
    WEB_PORT:
      label: Web port
    site:
      label: Website files
services:
  web:
    image: nginx:1.27
    ports:
      - "\${WEB_PORT:-8080}:80"
    volumes:
      - site:/usr/share/nginx/html
volumes:
  site:
`,
  },
  {
    label: "App with database",
    compose: `x-nex:
  name: Website with a database
  options:
    WEB_PORT:
      label: Web port
    DB_PASSWORD:
      type: password
      label: Database password
    site:
      label: Website files
    database:
      label: Database files
services:
  web:
    image: wordpress:6.6
    ports:
      - "\${WEB_PORT:-8080}:80"
    environment:
      WORDPRESS_DB_HOST: db
      WORDPRESS_DB_USER: site
      WORDPRESS_DB_NAME: site
      WORDPRESS_DB_PASSWORD: \${DB_PASSWORD}
    volumes:
      - site:/var/www/html
  db:
    image: mariadb:11.4
    environment:
      MARIADB_DATABASE: site
      MARIADB_USER: site
      MARIADB_PASSWORD: \${DB_PASSWORD}
      MARIADB_RANDOM_ROOT_PASSWORD: "1"
    volumes:
      - database:/var/lib/mysql
volumes:
  site:
  database:
`,
  },
];

const KIB = 1024;

function readUploadedFile(file: File, as: "text" | "base64"): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () =>
      resolve(
        as === "text" ? String(reader.result) : String(reader.result).split(",")[1] ?? ""
      );
    reader.onerror = () => reject(reader.error ?? new Error("Could not read file."));
    if (as === "text") reader.readAsText(file);
    else reader.readAsDataURL(file);
  });
}

// Follow the operation through apiRef so a new api object won't restart the effect.

function useFollowedOperation(api: ShellContext["api"], operationID: string) {
  const [op, setOp] = useState<Operation | null>(null);
  const [error, setError] = useState("");
  const apiRef = useRef(api);
  apiRef.current = api;

  useEffect(() => {
    if (!operationID) {
      setOp(null);
      setError("");
      return;
    }
    let stopped = false;
    let misses = 0;
    const check = () => {
      apiRef.current<Operation[]>("operations").then(
        (list) => {
          if (stopped) return;
          misses = 0;
          const found = (list ?? []).find((o) => o.id === operationID);
          if (found) setOp(found);
          if (found && ["succeeded", "failed", "needs_attention"].includes(found.status)) {
            window.clearInterval(timer);
          }
        },
        (e) => {
          if (!stopped && ++misses >= 10) setError(errorText(e));
        }
      );
    };
    check();
    const timer = window.setInterval(check, 2000);
    return () => {
      stopped = true;
      window.clearInterval(timer);
    };
  }, [operationID]);

  return { op, error };
}

// Installation, editing and reinstallation

export type InstallModalMode =
  | { kind: "install"; clusterID: string; entry: CatalogueEntry; defaultHostID?: string }
  | { kind: "custom"; clusterID: string; defaultHostID?: string }
  | { kind: "edit"; clusterID: string; status: AppStatus }
  | { kind: "reinstall"; clusterID: string; kept: Application };

export function AppInstallModal({
  opened,
  mode,
  ctx,
  availableClusters,
  onClose,
  onNotify,
  onInspectApp,
}: {
  opened: boolean;
  mode: InstallModalMode | null;
  ctx: ShellContext;
  availableClusters: Cluster[];
  onClose: () => void;
  onNotify: ControllerPageProps["onNotify"];
  onInspectApp?: (clusterID: string, appID: string) => void;
}) {
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;
  const appsRef = useRef(ctx.apps);
  appsRef.current = ctx.apps;
  const idPrefix = useId();

  const [clusterID, setClusterID] = useState(mode?.clusterID ?? "");
  const [step, setStep] = useState(0);
  const [form, setForm] = useState<AppForm | null>(null);
  const [loadError, setLoadError] = useState("");
  const [loadingForm, setLoadingForm] = useState(false);

  const [compose, setCompose] = useState("");
  const [describedCompose, setDescribedCompose] = useState("");
  const [logo, setLogo] = useState<{ data: string; type: string; name: string } | null>(null);

  const [settings, setSettings] = useState<AppSettings>({ name: "", copies: 1 });
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});

  const [checkedForm, setCheckedForm] = useState<AppForm | null>(null);
  const [checking, setChecking] = useState(false);
  const [checkError, setCheckError] = useState("");
  const [previewSource, setPreviewSource] = useState<{ hostID: string } | null>(null);

  const [busy, setBusy] = useState(false);
  const [submitError, setSubmitError] = useState("");
  const [proposedID, setProposedID] = useState(() => crypto.randomUUID());
  const [reviewedDigest, setReviewedDigest] = useState("");
  const [sent, setSent] = useState<{ operation: string; appID: string } | null>(null);
  const [createSwarmTarget, setCreateSwarmTarget] = useState<null | "primary" | "additional">(null);
  const [createdSwarmNetworks, setCreatedSwarmNetworks] = useState<
    Array<{ clusterID: string; network: AppSwarmNetwork; beforeGen: number }>
  >([]);
  const [swarmAliasDrafts, setSwarmAliasDrafts] = useState<Record<number, string>>({});
  // Once the operator sets host-port publishing, neither a network change nor rebuilt settings
  // reset it.
  const publishTouched = useRef(false);

  const followed = useFollowedOperation(ctx.api, sent?.operation ?? "");

  const modeKey = mode
    ? mode.kind === "install"
      ? `install:${mode.clusterID}:${mode.entry.catalogue_id}:${mode.entry.app_id}:${mode.entry.digest}`
      : mode.kind === "edit"
        ? `edit:${mode.clusterID}:${mode.status.application.id}:${mode.status.application.revision}`
        : mode.kind === "reinstall"
          ? `reinstall:${mode.clusterID}:${mode.kept.id}`
          : `custom:${mode.clusterID}`
    : "";

  useEffect(() => {
    if (!opened || !mode) return;
    setClusterID(mode.clusterID);
    setStep(0);
    setForm(null);
    setLoadError("");
    setCompose("");
    setDescribedCompose("");
    setLogo(null);
    setFieldErrors({});
    setCheckedForm(null);
    setCheckError("");
    setSubmitError("");
    setBusy(false);
    setSent(null);
    setCreateSwarmTarget(null);
    setCreatedSwarmNetworks([]);
    setSwarmAliasDrafts({});
    publishTouched.current = false;
    setProposedID(crypto.randomUUID());

    setReviewedDigest(mode.kind === "install" ? mode.entry.digest : "");

    if (mode.kind === "edit") {
      setSettings(mode.status.application.settings);
    } else if (mode.kind === "reinstall") {
      setSettings(mode.kept.settings);
    } else if (mode.kind === "install") {
      setSettings({
        name: mode.entry.name,
        copies: 1,
        ...(mode.defaultHostID ? { host_ids: [mode.defaultHostID] } : {}),
      });
    } else {
      setSettings({
        name: "",
        copies: 1,
        ...(mode.defaultHostID ? { host_ids: [mode.defaultHostID] } : {}),
      });
    }
  }, [opened, modeKey]);

  const cluster = ctx.data.clusters.find((c) => c.id === clusterID);
  const master = ctx.data.hosts.find((h) => h.id === cluster?.master_host_id);
  const report = ctx.apps?.reports[clusterID];
  const redactingMaster = !ctx.unavailable && !report?.stale && master?.connection === "fresh" ? master.id : "";
  // Describe follows the current authority, so a preview is redacted only while that master answers.
  const redactingSource = useMemo(() => redactingMaster ? { hostID: redactingMaster } : null, [redactingMaster]);
  const redactingSourceRef = useRef(redactingSource);
  redactingSourceRef.current = redactingSource;
  const previewRedacted = previewSource !== null && previewSource === redactingSource;
  const place = clusterPlace(ctx.data, clusterID);
  const canManage = allows(ctx.access, "app.manage", place);
  const tagOptions = tagSuggestions(
    ctx.data.vms.filter((vm) => vm.cluster_id === clusterID).map((vm) => vm.spec?.tags ?? []),
    (report?.applications ?? []).map((app) => app.application.settings.tags ?? []),
    cluster?.tag_colours,
  );
  const canColourTags =
    !ctx.unavailable && allows(ctx.access, "tag.colour", place) && master?.connection === "fresh";
  // Keep a single monotonic highest-generation fresh report per cluster so out-of-order or stale
  // refreshes cannot disagree between the generation check and network membership check.
  const bestFreshReportRef = useRef<{ clusterID: string; report: typeof report }>({
    clusterID,
    report: undefined,
  });
  if (bestFreshReportRef.current.clusterID !== clusterID) {
    bestFreshReportRef.current = {
      clusterID,
      report: report && !report.stale ? report : undefined,
    };
  } else if (
    report &&
    !report.stale &&
    (!bestFreshReportRef.current.report ||
      report.generation >= bestFreshReportRef.current.report.generation)
  ) {
    bestFreshReportRef.current = { clusterID, report };
  }
  useEffect(() => {
    setCreatedSwarmNetworks([]);
    setSwarmAliasDrafts({});
  }, [clusterID]);

  // Permanently prune provisional inline-created entries once an authoritative report advances
  // past their pre-create generation so a subsequent stale report cannot resurrect deleted networks.
  useEffect(() => {
    if (createdSwarmNetworks.length === 0) return;
    const confirmedGen = bestFreshReportRef.current.report?.generation ?? 0;
    if (confirmedGen <= 0) return;
    setCreatedSwarmNetworks((prev) => {
      const next = prev.filter(
        (entry) => entry.clusterID === clusterID && confirmedGen <= entry.beforeGen,
      );
      return next.length === prev.length ? prev : next;
    });
  }, [clusterID, report, createdSwarmNetworks]);

  const swarmNetworks = useMemo(() => {
    const byID = new Map<string, AppSwarmNetwork>();
    for (const n of form?.swarm_networks ?? []) byID.set(n.id, n);
    // Use the monotonic highest-generation fresh report so a delayed older response cannot hide a
    // confirmed creation or resurrect a confirmed deletion in the picker.
    const authReport = bestFreshReportRef.current.report;
    // Provisional inline-created rows stay visible only until an authoritative report advances
    // past the pre-create generation (at which point the report owns creation and deletion truth).
    const activeProvisionalIDs = new Set<string>();
    for (const entry of createdSwarmNetworks) {
      if (entry.clusterID !== clusterID) continue;
      const confirmedByReport = Boolean(authReport && authReport.generation > entry.beforeGen);
      if (!confirmedByReport) {
        byID.set(entry.network.id, entry.network);
        activeProvisionalIDs.add(entry.network.id);
      }
    }
    if (authReport) {
      const freshIDs = new Set<string>();
      for (const n of authReport.swarm_networks ?? []) {
        freshIDs.add(n.id);
        if (n.state === "removing") byID.delete(n.id);
        else byID.set(n.id, n);
      }
      for (const id of [...byID.keys()]) {
        if (!freshIDs.has(id) && !activeProvisionalIDs.has(id)) byID.delete(id);
      }
    } else {
      for (const n of report?.swarm_networks ?? []) {
        if (n.state === "removing") byID.delete(n.id);
        else byID.set(n.id, n);
      }
    }
    return [...byID.values()];
  }, [clusterID, form?.swarm_networks, report, createdSwarmNetworks]);
  const swarmNetworkIDs = useMemo(
    () => new Set(swarmNetworks.map((n) => n.id)),
    [swarmNetworks]
  );

  const isCustom =
    mode?.kind === "custom" ||
    (mode?.kind === "edit" && mode.status.application.source.kind === "custom") ||
    (mode?.kind === "reinstall" && mode.kept.source.kind === "custom");
  const isChanging = mode?.kind === "edit" || mode?.kind === "reinstall";

  // Initial describe call for catalogue / edit / reinstall modes
  useEffect(() => {
    if (!opened || !mode || mode.kind === "custom" || !clusterID) return;
    let active = true;
    setLoadingForm(true);
    setLoadError("");
    setForm(null);
    setCheckedForm(null);

    const payload =
      mode.kind === "install"
        ? {
            catalogue_id: mode.entry.catalogue_id,
            app_id: mode.entry.app_id,
            ...(reviewedDigest ? { catalogue_digest: reviewedDigest } : {}),
          }
        : mode.kind === "edit"
          ? { application_id: mode.status.application.id }
          : { application_id: mode.kept.id };

    apiRef.current<AppForm>(`${appsBase(clusterID)}/describe`, "POST", payload)
      .then((f) => {
        if (!active) return;
        setForm(f);
        if (mode.kind === "edit") {
          const cur = f.current ?? mode.status.application.settings;
          setSettings(cur);
        } else if (mode.kind === "reinstall") {
          // A kept application recorded without a choice shows the one Core will apply.
          const effective = f.current?.publish_ports;
          if (effective !== undefined) {
            setSettings((prev) => (prev.publish_ports === undefined ? { ...prev, publish_ports: effective } : prev));
          }
          const added = f.fields.filter(
            (field) =>
              field.kind === "storage" &&
              !mode.kept.settings.storage?.some((st) => st.variable === field.variable)
          );
          if (added.length) {
            setSettings((prev) =>
              pinAppToOneHost(
                {
                  ...prev,
                  storage: [
                    ...(prev.storage ?? []),
                    ...added.map((a) => ({ variable: a.variable, target: "host" })),
                  ],
                },
                f.hosts
              )
            );
          }
        } else {
          setSettings((prev) => ({
            ...buildInitialSettings(f, prev.name || f.name || mode.entry.name),
            name: prev.name || f.name || mode.entry.name,
            ...keptPublishChoice(prev, publishTouched.current),
          }));
        }
      })
      .catch((e) => {
        if (active) setLoadError(humanizeComposeError(errorText(e)));
      })
      .finally(() => {
        if (active) setLoadingForm(false);
      });

    return () => {
      active = false;
    };
  }, [opened, modeKey, clusterID, reviewedDigest]);

  // Live Core preflight check on Review step (step 3) and Network/Config step (step 2)
  const settingsSig = useMemo(() => JSON.stringify(settings), [settings]);
  useEffect(() => {
    if (!opened || !mode || !form || !clusterID || sent || step < 2) return;
    let active = true;
    setChecking(true);
    setCheckError("");

    const payloadBase =
      mode.kind === "install"
        ? {
            catalogue_id: mode.entry.catalogue_id,
            app_id: mode.entry.app_id,
            ...(reviewedDigest ? { catalogue_digest: reviewedDigest } : {}),
          }
        : mode.kind === "edit"
          ? { application_id: mode.status.application.id }
          : mode.kind === "reinstall"
            ? { application_id: mode.kept.id }
            : { compose };

    const timer = window.setTimeout(() => {
      const source = redactingSourceRef.current;
      apiRef.current<AppForm>(`${appsBase(clusterID)}/describe`, "POST", {
        ...payloadBase,
        settings: cleanAppSettings(settings, true),
      })
        .then((answer) => {
          if (active) {
            setPreviewSource(source);
            setCheckedForm(answer);
            setCheckError("");
          }
        })
        .catch((e) => {
          if (active) {
            setCheckedForm(null);
            setCheckError(humanizeComposeError(errorText(e)));
          }
        })
        .finally(() => {
          if (active) setChecking(false);
        });
    }, 350);

    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [opened, modeKey, clusterID, form, step, settingsSig, compose, sent, reviewedDigest]);

  const hostName = useCallback((id: string) =>
    form?.hosts.find((h) => h.id === id)?.name ??
    ctx.data.hosts.find((h) => h.id === id)?.hostname ??
    id, [form?.hosts, ctx.data.hosts]);

  if (!mode) return null;

  const editSettings = (patch: Partial<AppSettings>) => {
    if (patch.name !== undefined) {
      setFieldErrors((prev) => {
        if (!("name" in prev)) return prev;
        const next = { ...prev };
        delete next.name;
        return next;
      });
    }
    setSettings((prev) => ({ ...prev, ...patch }));
  };

  const setStorageSettings = (patch: Partial<AppSettings>) => {
    setSettings((prev) => {
      const merged = { ...prev, ...patch };
      return form && (isChanging || (merged.host_ids?.length ?? 0) > 1)
        ? pinAppToOneHost(merged, form.hosts)
        : merged;
    });
  };

  const advanced = settings.advanced ?? {};
  const setAdvanced = (patch: Partial<NonNullable<AppSettings["advanced"]>>) =>
    editSettings({ advanced: { ...advanced, ...patch } });

  const storageFields = form?.fields.filter((f) => f.kind === "storage") ?? [];
  const portFields = form?.fields.filter((f) => f.kind === "port") ?? [];
  const settingFields =
    form?.fields.filter((f) => f.kind === "text" || f.kind === "password" || f.kind === "bool") ??
    [];
  const services = form?.services ?? [];
  const enabledHosts = form?.hosts.filter((h) => h.enabled) ?? [];
  const storageTargets = form?.storage_targets ?? [{ id: "host", name: "This host", kind: "host" }];
  const local = usesHostStorage(settings);

  const targetName = (id: string) =>
    id === "host"
      ? "This host"
      : storageTargets.find((t) => t.id === id)?.name ??
        ctx.data.storage.find((s) => s.id === id)?.name ??
        id;

  const answerOf = (variable: string) => settings.answers?.[variable] ?? "";
  const setAnswer = (variable: string, value: string) => {
    setFieldErrors((prev) => {
      if (!(variable in prev)) return prev;
      const next = { ...prev };
      delete next[variable];
      return next;
    });
    editSettings({ answers: { ...settings.answers, [variable]: value } });
  };

  const summaryForm = checkedForm ?? form;
  const problems = [
    ...(summaryForm?.blockers ?? []),
    ...(step === 3 ? checkedForm?.problems ?? [] : []),
  ].map(humanizeComposeError);

  const notices = [
    ...(mode.kind === "install" && mode.entry.incompatible ? [mode.entry.incompatible] : []),
    ...(form?.warnings ?? []),
  ];

  async function handleChooseCompose(file: File | null) {
    if (!file) return;
    if (file.size > 32 * KIB) {
      setSubmitError("The Compose file must be at most 32 KiB.");
      return;
    }
    try {
      setCompose(await readUploadedFile(file, "text"));
      setSubmitError("");
    } catch (e) {
      setSubmitError(errorText(e));
    }
  }

  async function handleChooseLogo(file: File | null) {
    if (!file) return;
    if (file.size > 32 * KIB || !["image/svg+xml", "image/png"].includes(file.type)) {
      setSubmitError("The logo must be an SVG or PNG file of at most 32 KiB.");
      return;
    }
    try {
      setLogo({
        data: await readUploadedFile(file, "base64"),
        type: file.type,
        name: file.name,
      });
      setSubmitError("");
    } catch (e) {
      setSubmitError(errorText(e));
    }
  }

  function validateStep(currentStep: number): boolean {
    const errors: Record<string, string> = {};
    if (currentStep === 0) {
      if (mode?.kind === "custom" && !compose.trim()) {
        errors.compose = "Paste a Docker Compose file, open one, or choose an example.";
      }
      if (!settings.name.trim() && (mode?.kind !== "custom" || form)) {
        errors.name = "Enter a name for this application.";
      }
    }
    if (currentStep === 2) {
      for (const f of portFields) {
        const val = answerOf(f.variable).trim();
        if (f.required && !val) {
          errors[f.variable] = `Enter a port number for ${friendlyFieldLabel(f)}.`;
        } else if (val && (!/^\d+$/.test(val) || Number(val) < 1 || Number(val) > 65535)) {
          errors[f.variable] = "Enter a port number between 1 and 65535.";
        }
      }
      for (const f of settingFields) {
        if (f.kind === "bool") continue;
        const required = Boolean(f.required && !(f.kind === "password" && isChanging));
        const val = answerOf(f.variable);
        if (required && !val.trim()) {
          errors[f.variable] =
            f.kind === "password"
              ? `Enter a value for ${friendlyFieldLabel(f)}, or click Generate.`
              : `${friendlyFieldLabel(f)} is required.`;
        } else if (f.kind === "password" && f.generate && val && !secretFits(f.generate, val)) {
          errors[f.variable] = `${friendlyFieldLabel(f)} must be ${describeSecret(f.generate)}.`;
        }
      }
    }
    setFieldErrors(errors);
    return Object.keys(errors).length === 0;
  }

  async function handleNext() {
    setSubmitError("");
    if (!validateStep(step)) return;

    if (step === 0 && mode?.kind === "custom" && compose !== describedCompose) {
      setBusy(true);
      try {
        const described = await apiRef.current<AppForm>(
          `${appsBase(clusterID)}/describe`,
          "POST",
          { compose }
        );
        setForm(described);
        setDescribedCompose(compose);
        setSettings((prev) => ({
          ...buildInitialSettings(described, prev.name || described.name || "Custom app"),
          group: prev.group,
          tags: prev.tags,
          host_ids: prev.host_ids,
          ...keptPublishChoice(prev, publishTouched.current),
        }));
      } catch (e) {
        setSubmitError(humanizeComposeError(errorText(e)));
        setBusy(false);
        return;
      } finally {
        setBusy(false);
      }
    }

    if (step < 3) {
      setStep((s) => s + 1);
      return;
    }

    // Final deploy / save / reinstall
    setBusy(true);
    try {
      const cleaned = cleanAppSettings(settings, true);
      const logoFields = logo ? { logo: logo.data, logo_type: logo.type } : {};

      if (mode?.kind === "edit") {
        const operation = await sendApps(
          apiRef.current,
          appBase(clusterID, mode.status.application.id),
          "PATCH",
          {
            expected_revision: mode.status.application.revision,
            settings: cleaned,
            ...logoFields,
          }
        );
        appsRef.current?.soon();
        onNotify(`Configuration change requested for ${cleaned.name}.`, {
          tone: "info",
          operationID: operation || undefined,
        });
        onClose();
        return;
      }

      const appID = mode?.kind === "reinstall" ? mode.kept.id : proposedID;

      const operation =
        mode?.kind === "reinstall"
          ? await sendApps(apiRef.current, `${appBase(clusterID, appID)}/reinstall`, "POST", {
              settings: cleaned,
            })
          : await sendApps(apiRef.current, appsBase(clusterID), "POST", {
              ...(appID ? { app_id: appID } : {}),
              ...(mode?.kind === "install"
                ? {
                    source: {
                      kind: "catalogue",
                      catalogue_id: mode.entry.catalogue_id,
                      app_id: mode.entry.app_id,
                    },
                    settings: cleaned,
                    ...(reviewedDigest ? { catalogue_digest: reviewedDigest } : {}),
                  }
                : {
                    source: { kind: "custom" },
                    compose,
                    settings: cleaned,
                    ...logoFields,
                  }),
            });

      appsRef.current?.soon();
      setSent({ operation, appID });
    } catch (e) {
      setSubmitError(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  const title =
    mode.kind === "install"
      ? `Install ${mode.entry.name}`
      : mode.kind === "custom"
        ? "Deploy custom application"
        : mode.kind === "reinstall"
          ? `Reinstall ${mode.kept.settings.name}`
          : `Edit ${mode.status.application.settings.name}`;

  const modalLogo =
    mode.kind === "install"
      ? entryLogo(mode.entry)
      : logo
        ? logoSrc(logo.data, logo.type)
        : mode.kind === "edit"
          ? logoSrc(mode.status.application.logo, mode.status.application.logo_type)
          : mode.kind === "reinstall"
            ? logoSrc(mode.kept.logo, mode.kept.logo_type)
            : "";

  const newApp = sent
    ? report?.applications.find((a) =>
        sent.appID
          ? a.application.id === sent.appID
          : a.application.settings.name === settings.name.trim()
      )
    : undefined;

  const deployDone = Boolean(
    sent &&
      newApp &&
      !report?.stale &&
      newApp.state === "running" &&
      !(newApp.copies ?? []).some((c) => c.health && c.health !== "healthy")
  );
  const deployFailed =
    followed.op && ["failed", "needs_attention"].includes(followed.op.status)
      ? followed.op.error || "The cluster master could not install the application."
      : newApp && !report?.stale && newApp.state === "failed"
        ? newApp.error || "The application failed to start."
        : "";

  const nextDisabledReason = !canManage
    ? refusal("manage applications")
    : appsReportBlock(report, ctx.unavailable)
      ? appsReportBlock(report, ctx.unavailable)
      : loadingForm || Boolean(loadError)
        ? ""
        : step === 1
          ? mountsIssue(settings.advanced?.mounts ?? [])
        : step === 3 && checking
          ? "Checking settings with the cluster master…"
          : step === 3 && problems.length > 0
            ? "Resolve the issues listed above before continuing."
            : step === 3 && !checkedForm
              ? "Waiting for Core validation…"
              : "";

  const handleModalClose = () => {
    if (busy) return;
    if (sent && !deployDone) {
      onNotify(`Deploying ${settings.name.trim()}.`, {
        tone: "info",
        operationID: sent.operation || undefined,
      });
    }
    if (mode.kind === "install") {
      void appsRef.current?.loadCatalogue(clusterID);
    }
    onClose();
  };

  return (
    <>
    <Modal
      opened={opened}
      onClose={handleModalClose}
      size="xl"
      radius="md"
      centered
      closeOnClickOutside={!busy}
      closeOnEscape={!busy}
      title={
        <Group gap="sm" wrap="nowrap">
          <AppIconPlate
            src={modalLogo}
            name={settings.name || title}
            id={mode.kind === "install" ? mode.entry.app_id : settings.name}
            size={36}
          />
          <Box>
            <Text fw={700} size="sm">
              {title}
            </Text>
            <Text size="xs" c="dimmed">
              {cluster?.name ?? clusterID}
              {mode.kind === "install" && mode.entry.version ? ` · v${mode.entry.version}` : ""}
            </Text>
          </Box>
        </Group>
      }
    >
      <Stack gap="md">
        {sent ? (
          <Stack gap="md">
            <InlineAlert
              tone={deployFailed ? "error" : deployDone ? "ok" : "info"}
              icon={
                deployFailed || deployDone ? undefined : <Loader size={16} color="nexBlue" />
              }
              title={
                deployFailed
                  ? "Deployment failed"
                  : deployDone
                    ? `${settings.name.trim()} is running`
                    : `Deploying ${settings.name.trim()}…`
              }
            >
              <Text size="xs">
                {deployFailed
                  ? deployFailed
                  : deployDone
                    ? "Core started the service and reports it running."
                    : followed.op
                      ? `Core task status: ${followed.op.status}. You can safely close this modal; Core continues the deployment in the background.`
                      : "Waiting for the cluster master to accept and start the deployment…"}
              </Text>
            </InlineAlert>

            {followed.error && (
              <InlineAlert tone="warn">
                {followed.error} The deployment may still be running in Tasks.
              </InlineAlert>
            )}

            <Paper
              p="md"
              radius="md"
              className="nex-subtle-box"
            >
              <Stack gap="xs">
                <Group justify="space-between">
                  <Text size="xs" fw={600}>
                    1. Request accepted by cluster master
                  </Text>
                  <StatusBadge
                    status={!followed.op || followed.op.status === "queued" ? "in_progress" : "succeeded"}
                    label={!followed.op || followed.op.status === "queued" ? "Sending" : "Done"}
                    size="xs"
                  />
                </Group>
                <Group justify="space-between">
                  <Text size="xs" fw={600}>
                    2. Create application record on Core
                  </Text>
                  <StatusBadge
                    status={
                      deployFailed && !newApp
                        ? "failed"
                        : followed.op?.status === "succeeded" || newApp
                          ? "succeeded"
                          : "pending"
                    }
                    label={
                      deployFailed && !newApp
                        ? "Failed"
                        : followed.op?.status === "succeeded" || newApp
                          ? "Created"
                          : "Waiting"
                    }
                    size="xs"
                  />
                </Group>
                <Group justify="space-between">
                  <Text size="xs" fw={600}>
                    3. Pull images &amp; start replicas
                  </Text>
                  <StatusBadge
                    status={
                      newApp?.state === "failed"
                        ? "failed"
                        : deployDone
                          ? "running"
                          : newApp
                            ? "starting"
                            : "pending"
                    }
                    label={
                      newApp && !deployDone
                        ? `${newApp.running} / ${newApp.wanted} running`
                        : deployDone
                          ? "Running"
                          : "Waiting"
                    }
                    size="xs"
                  />
                </Group>
              </Stack>
            </Paper>

            {deployDone && (summaryForm?.first_sign_in || summaryForm?.post_install) && (
              <InlineAlert tone="info" title="After installation">
                <Stack gap={4}>
                  {summaryForm.first_sign_in && <Text size="xs">{summaryForm.first_sign_in}</Text>}
                  {summaryForm.post_install && <Text size="xs">{summaryForm.post_install}</Text>}
                </Stack>
              </InlineAlert>
            )}

            <Group justify="flex-end" gap="sm">
              {newApp && onInspectApp && (
                <Button
                  size="xs"
                  variant="light"
                  color="nexBlue"
                  onClick={() => {
                    onClose();
                    onInspectApp(clusterID, newApp.application.id);
                  }}
                >
                  Inspect {settings.name.trim()}
                </Button>
              )}
              {deployDone &&
                newApp &&
                (() => {
                  const openUrl = safeAppOpenURL(newApp);
                  return openUrl ? (
                    <Button
                      component="a"
                      href={openUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      size="xs"
                      color="nexBlue"
                      rightSection={<IconOpenExternal size={14} />}
                    >
                      Open web UI
                    </Button>
                  ) : null;
                })()}
              <Button size="xs" variant="default" onClick={handleModalClose}>
                Close
              </Button>
            </Group>
          </Stack>
        ) : (
          <>
            <Stepper
              active={step}
              onStepClick={(nextStep) => {
                if (nextStep < step && !busy) setStep(nextStep);
              }}
              size="xs"
              color="nexBlue"
            >
              <Stepper.Step
                label="Package & Host"
                description="Name & placement"
                icon={<IconApplication size={14} />}
              />
              <Stepper.Step
                label="Storage"
                description="Volumes & shares"
                icon={<IconStorage size={14} />}
              />
              <Stepper.Step
                label="Network & Config"
                description="Address & secrets"
                icon={<IconSettings size={14} />}
              />
              <Stepper.Step
                label="Review & Deploy"
                description="Core preflight"
                icon={mode.kind === "edit" ? <IconCheck size={14} /> : <IconDownload size={14} />}
              />
            </Stepper>

            {(loadError || submitError || checkError) && (
              <InlineAlert tone="error">
                {loadError || submitError || checkError}
              </InlineAlert>
            )}

            {notices.map((n, i) => (
              <InlineAlert key={i} tone="warn">
                <Text size="xs">{n}</Text>
              </InlineAlert>
            ))}

            {loadingForm && (
              <Group justify="center" py="xl">
                <Loader size="sm" color="nexBlue" />
                <Text size="xs" c="dimmed">
                  Asking the cluster master what this application needs…
                </Text>
              </Group>
            )}

            {!loadingForm && !loadError && (
              <ScrollArea.Autosize mah="58vh" offsetScrollbars styles={step === 3 ? { content: { display: "block", minWidth: 0 } } : undefined}>
                <Stack gap="md" pr={4}>
                  {/* Package and placement */}
                  {step === 0 && (
                    <Stack gap="md">
                      {!isChanging && availableClusters.length > 1 && (
                        <Select
                          label="Target cluster"
                          description="Applications and their durable state belong to this cluster."
                          data={availableClusters.map((c) => ({ value: c.id, label: c.name }))}
                          value={clusterID}
                          onChange={(val) => {
                            if (val) {
                              setClusterID(val);
                              setDescribedCompose("");
                            }
                          }}
                          disabled={busy}
                        />
                      )}

                      {mode.kind === "custom" && (
                        <Stack gap="xs">
                          <Group justify="space-between" align="center">
                            <Text size="xs" fw={600}>
                              Docker Compose definition
                            </Text>
                            <Group gap={6}>
                              <FileButton
                                accept=".yml,.yaml,text/yaml,application/yaml"
                                onChange={handleChooseCompose}
                              >
                                {(props) => (
                                  <Button
                                    {...props}
                                    size="compact-xs"
                                    variant="light"
                                    leftSection={<IconUpload size={14} />}
                                  >
                                    Load YAML
                                  </Button>
                                )}
                              </FileButton>
                              {!compose.trim() &&
                                COMPOSE_EXAMPLES.map((ex) => (
                                  <Button
                                    key={ex.label}
                                    size="compact-xs"
                                    variant="subtle"
                                    onClick={() => setCompose(ex.compose)}
                                  >
                                    {ex.label}
                                  </Button>
                                ))}
                            </Group>
                          </Group>
                          <Textarea
                            aria-label="Docker Compose definition"
                            value={compose}
                            onChange={(e) => setCompose(e.currentTarget.value)}
                            minRows={8}
                            maxRows={14}
                            autosize
                            styles={{ input: { fontFamily: "var(--mantine-font-family-monospace)" } }}
                            placeholder={`services:\n  web:\n    image: nginx:1.27\n    ports:\n      - "8080:80"`}
                            error={fieldErrors.compose}
                            spellCheck={false}
                          />
                        </Stack>
                      )}

                      {isCustom && (
                        <Group gap="sm" align="center">
                          <FileButton accept="image/svg+xml,image/png" onChange={handleChooseLogo}>
                            {(props) => (
                              <Button
                                {...props}
                                size="xs"
                                variant="default"
                                leftSection={<IconUpload size={14} />}
                              >
                                {logo ? `Logo: ${logo.name}` : "Upload custom logo (SVG/PNG ≤ 32 KiB)"}
                              </Button>
                            )}
                          </FileButton>
                          {logo && (
                            <Button
                              size="xs"
                              variant="subtle"
                              color="red"
                              onClick={() => setLogo(null)}
                            >
                              Remove logo
                            </Button>
                          )}
                        </Group>
                      )}

                      <TextInput
                        label="Application name"
                        required
                        maxLength={63}
                        value={settings.name}
                        onChange={(e) => editSettings({ name: e.currentTarget.value })}
                        error={fieldErrors.name}
                        description={
                          settings.name.trim()
                            ? `Internal overlay DNS name: ${appDNSName(settings.name)}`
                            : "Shown across the cluster and used as its overlay DNS name."
                        }
                      />

                      {form?.blockers && form.blockers.length > 0 && (
                        <InlineAlert
                          tone="error"
                          title="Cluster blockers"
                        >
                          <Stack gap={2}>
                            {form.blockers.map((b, i) => (
                              <Text key={i} size="xs">
                                {humanizeComposeError(b)}
                              </Text>
                            ))}
                          </Stack>
                        </InlineAlert>
                      )}

                      {form && (
                        <Paper
                          p="sm"
                          radius="md"
                          className="nex-subtle-box"
                        >
                          <Stack gap="xs">
                            <Group gap={6}>
                              <IconHosts size={15} />
                              <Text size="xs" fw={700}>
                                Host placement &amp; readiness
                              </Text>
                            </Group>
                            <Radio.Group
                              value={settings.host_ids?.length ? "pinned" : "any"}
                              onChange={(val) => {
                                if (val === "any") {
                                  editSettings({ host_ids: [] });
                                } else {
                                  editSettings({
                                    host_ids: enabledHosts.slice(0, 1).map((h) => h.id),
                                  });
                                }
                              }}
                            >
                              <Group gap="md">
                                <Radio
                                  value="any"
                                  size="xs"
                                  label="Any Host"
                                  disabled={isChanging && local}
                                />
                                <Radio
                                  value="pinned"
                                  size="xs"
                                  label={local ? "Pin to one host" : "Restrict to selected hosts"}
                                  disabled={enabledHosts.length === 0}
                                />
                              </Group>
                            </Radio.Group>

                            {Boolean(settings.host_ids?.length) && (
                              <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="xs" mt={4}>
                                {form.hosts.map((h) => {
                                  const checked = settings.host_ids?.includes(h.id) ?? false;
                                  const hostRecord = ctx.data.hosts.find((x) => x.id === h.id);
                                  const offline = Boolean(
                                    hostRecord &&
                                      (hostRecord.revoked ||
                                        (hostRecord.connection &&
                                          hostRecord.connection !== "fresh"))
                                  );
                                  const hostLabel = !h.enabled
                                    ? `${h.name} (apps disabled)`
                                    : offline
                                      ? `${h.name} (Offline)`
                                      : h.name;
                                  return local ? (
                                    <Radio
                                      key={h.id}
                                      size="xs"
                                      disabled={!h.enabled}
                                      checked={settings.host_ids?.[0] === h.id}
                                      onChange={() => editSettings({ host_ids: [h.id] })}
                                      label={hostLabel}
                                    />
                                  ) : (
                                    <Checkbox
                                      key={h.id}
                                      size="xs"
                                      disabled={!h.enabled}
                                      checked={checked}
                                      onChange={(e) => {
                                        const isOn = e.currentTarget.checked;
                                        editSettings({
                                          host_ids: isOn
                                            ? [...(settings.host_ids ?? []), h.id].sort()
                                            : (settings.host_ids ?? []).filter((x) => x !== h.id),
                                        });
                                      }}
                                      label={hostLabel}
                                    />
                                  );
                                })}
                              </SimpleGrid>
                            )}

                            {enabledHosts.length === 0 && (
                              <Text size="xs" c="orange">
                                No host in this cluster has applications enabled yet. Enable at
                                least one host under Updates &amp; Runtime.
                              </Text>
                            )}
                          </Stack>
                        </Paper>
                      )}

                      <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
                        <TextInput
                          label="Group (optional)"
                          placeholder="e.g. Media, Monitoring"
                          maxLength={63}
                          value={settings.group ?? ""}
                          onChange={(e) => editSettings({ group: e.currentTarget.value })}
                        />
                        <Input.Wrapper
                          label="Tags (optional)"
                          labelProps={{ htmlFor: `${idPrefix}-tags` }}
                        >
                          <TagEditor
                            inputId={`${idPrefix}-tags`}
                            size="sm"
                            chipsPosition="bottom"
                            value={settings.tags ?? []}
                            onChange={(tags) => editSettings({ tags })}
                            suggestions={tagOptions}
                            clusterColours={cluster?.tag_colours}
                            onColour={
                              canColourTags
                                ? (tag, hex) => void changeTagColour(ctx.api, onNotify, clusterID, tag, hex)
                                : undefined
                            }
                          />
                        </Input.Wrapper>
                      </SimpleGrid>
                    </Stack>
                  )}

                  {/* Storage and volumes */}
                  {step === 1 && (
                    <Stack gap="md">
                      {storageFields.length === 0 ? (
                        <InlineAlert tone="info">
                          This package declares no persistent storage folders. You can optionally
                          add extra mounts below.
                        </InlineAlert>
                      ) : (
                        storageFields.map((f) => {
                          const st = settings.storage?.find((s) => s.variable === f.variable) ?? {
                            variable: f.variable,
                            target: "host",
                          };
                          const updateFolder = (patch: { target?: string; path?: string }) => {
                            const rest = (settings.storage ?? []).filter(
                              (s) => s.variable !== f.variable
                            );
                            setStorageSettings({
                              storage: [...rest, { ...st, ...patch }],
                            });
                          };
                          return (
                            <Card key={f.variable} className="nex-card" padding="sm" radius="md">
                              <Stack gap="xs">
                                <Group justify="space-between" wrap="wrap">
                                  <Text size="xs" fw={700}>
                                    {friendlyFieldLabel(f)}
                                  </Text>
                                  {f.path && <Code fz="xs">{f.path}</Code>}
                                </Group>
                                {f.help && (
                                  <Text size="xs" c="dimmed">
                                    {f.help}
                                  </Text>
                                )}
                                <SimpleGrid cols={{ base: 1, sm: st.target !== "host" ? 2 : 1 }} spacing="xs">
                                  <Select
                                    label="Storage target"
                                    size="xs"
                                    value={st.target}
                                    data={storageTargets.map((t) => ({
                                      value: t.id,
                                      label:
                                        t.id === "host"
                                          ? "This host (local host disk)"
                                          : `${t.name} (${t.kind.toUpperCase()})`,
                                    }))}
                                    onChange={(val) =>
                                      val && updateFolder({ target: val, path: undefined })
                                    }
                                  />
                                  {st.target !== "host" && (
                                    <TextInput
                                      label="Existing share folder (optional)"
                                      size="xs"
                                      placeholder="Leave blank for Nex-managed folder"
                                      value={st.path ?? ""}
                                      onChange={(e) =>
                                        updateFolder({ path: e.currentTarget.value || undefined })
                                      }
                                    />
                                  )}
                                </SimpleGrid>
                              </Stack>
                            </Card>
                          );
                        })
                      )}

                      {local && (
                        <InlineAlert tone="warn">
                          <Text size="xs">
                            <strong>{settings.name.trim() || "This app"}</strong> runs on one host
                            at a time. You can move it later and its data is copied, but if that
                            host fails it won&apos;t restart elsewhere. Use a cluster NFS/SMB share
                            for automatic failover or copies on several hosts.
                          </Text>
                        </InlineAlert>
                      )}

                      {mode.kind !== "reinstall" && (
                        <Stack gap="xs">
                          <Group justify="space-between">
                            <Text size="xs" fw={700}>
                              Extra volume mounts
                            </Text>
                            <Button
                              size="compact-xs"
                              variant="light"
                              leftSection={<IconPlus size={12} />}
                              onClick={() =>
                                setStorageSettings({
                                  advanced: {
                                    ...advanced,
                                    mounts: [
                                      ...(advanced.mounts ?? []),
                                      {
                                        service: services.length === 1 ? services[0] : "",
                                        path: "",
                                        storage: {
                                          variable: nextMountVariable([
                                            ...(form?.fields ?? []).map((f) => f.variable),
                                            ...(settings.storage ?? []).map((st) => st.variable),
                                            ...(advanced.mounts ?? []).map((item) => item.storage.variable),
                                          ]),
                                          target: "host",
                                        },
                                      },
                                    ],
                                  },
                                })
                              }
                            >
                              Add mount
                            </Button>
                          </Group>
                          {(advanced.mounts ?? []).map((m, idx) => {
                            const patchMount = (patch: Partial<AppMount>) =>
                              setStorageSettings({
                                advanced: {
                                  ...advanced,
                                  mounts: (advanced.mounts ?? []).map((item, i) =>
                                    i === idx ? { ...item, ...patch } : item
                                  ),
                                },
                              });
                            return (
                              <Paper
                                key={idx}
                                p="xs"
                                radius="md"
                                className="nex-subtle-box"
                              >
                                <SimpleGrid cols={{ base: 1, sm: services.length > 1 ? 3 : 2 }} spacing="xs">
                                  {services.length > 1 && (
                                    <Select
                                      label="Service"
                                      size="xs"
                                      value={m.service}
                                      data={services}
                                      onChange={(val) => patchMount({ service: val ?? "" })}
                                    />
                                  )}
                                  <TextInput
                                    label="Container path"
                                    size="xs"
                                    placeholder="/data"
                                    value={m.path}
                                    onChange={(e) => patchMount({ path: e.currentTarget.value })}
                                  />
                                  <Select
                                    label="Storage target"
                                    size="xs"
                                    value={m.storage.target}
                                    data={storageTargets.map((t) => ({
                                      value: t.id,
                                      label: t.id === "host" ? "This host" : t.name,
                                    }))}
                                    onChange={(val) =>
                                      val &&
                                      patchMount({
                                        storage: { ...m.storage, target: val, path: undefined },
                                      })
                                    }
                                  />
                                </SimpleGrid>
                                <Group justify="space-between" mt="xs">
                                  <Checkbox
                                    size="xs"
                                    label="Read-only"
                                    checked={Boolean(m.read_only)}
                                    onChange={(e) =>
                                      patchMount({ read_only: e.currentTarget.checked || undefined })
                                    }
                                  />
                                  <Button
                                    size="compact-xs"
                                    variant="subtle"
                                    color="red"
                                    leftSection={<IconDelete size={14} />}
                                    onClick={() =>
                                      setStorageSettings({
                                        advanced: {
                                          ...advanced,
                                          mounts: (advanced.mounts ?? []).filter((_, i) => i !== idx),
                                        },
                                      })
                                    }
                                  >
                                    Remove
                                  </Button>
                                </Group>
                              </Paper>
                            );
                          })}
                        </Stack>
                      )}
                    </Stack>
                  )}

                  {/* Network, copies, settings and secrets */}
                  {step === 2 && (
                    <Stack gap="md">
                      {/* Network attachment */}
                      <Paper
                        p="sm"
                        radius="md"
                        className="nex-subtle-box"
                      >
                        <Stack gap="xs">
                          <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                            <Group gap={6}>
                              <IconNetworks size={15} />
                              <Text size="xs" fw={700}>
                                Network attachment
                              </Text>
                            </Group>
                            {canManage && (
                              <Button
                                size="compact-xs"
                                variant="light"
                                color="nexBlue"
                                leftSection={<IconPlus size={12} />}
                                onClick={() => setCreateSwarmTarget("primary")}
                              >
                                New app network
                              </Button>
                            )}
                          </Group>
                          {form ? (
                            (() => {
                              const primarySvc = form.primary_service ?? services[0] ?? "";
                              const selectedPrimary = settings.primary_network ?? "host";
                              const selectedSwarmPrimary = swarmNetworks.find(
                                (n) => n.id === selectedPrimary
                              );
                              const clusterNetItems = networkChoices(
                                form,
                                settings.primary_network
                              ).map((n) => ({
                                value: n.id,
                                label: n.name,
                              }));
                              const swarmNetItems = [
                                { value: "host", label: networkName(form, "host") },
                                ...swarmNetworks.map((n) => ({
                                  value: n.id,
                                  label: n.internal ? `${n.name} (isolated)` : n.name,
                                })),
                              ];
                              const primarySelectData =
                                clusterNetItems.length > 0 && swarmNetworks.length > 0
                                  ? [
                                      { group: "App networks", items: swarmNetItems },
                                      { group: "Cluster networks (own IP)", items: clusterNetItems },
                                    ]
                                  : [...swarmNetItems, ...clusterNetItems];

                              const primarySwarmAttIdx = (settings.swarm_networks ?? []).findIndex(
                                (sn) =>
                                  sn.network_id === selectedPrimary &&
                                  (!sn.service || sn.service === primarySvc)
                              );
                              const primarySwarmAtt =
                                primarySwarmAttIdx >= 0
                                  ? (settings.swarm_networks ?? [])[primarySwarmAttIdx]
                                  : undefined;

                              const additionalSwarmRows = (settings.swarm_networks ?? [])
                                .map((att, idx) => ({ att, idx }))
                                .filter(({ idx }) => idx !== primarySwarmAttIdx);

                              const patchSwarmAttachment = (
                                idx: number,
                                patch: Partial<AppSwarmAttachment>
                              ) =>
                                editSettings({
                                  swarm_networks: (settings.swarm_networks ?? []).map((x, i) =>
                                    i === idx ? { ...x, ...patch } : x
                                  ),
                                });

                              return (
                                <>
                                  <Select
                                    label="Primary network"
                                    size="xs"
                                    value={selectedPrimary}
                                    data={primarySelectData}
                                    onChange={(val) => {
                                      if (val) {
                                        setSwarmAliasDrafts({});
                                        const internalIDs = new Set(
                                          swarmNetworks.filter((n) => n.internal).map((n) => n.id)
                                        );
                                        editSettings(
                                          selectPrimaryNetwork(
                                            settings,
                                            val,
                                            primarySvc,
                                            swarmNetworkIDs,
                                            internalIDs,
                                            isChanging || publishTouched.current
                                          )
                                        );
                                      }
                                    }}
                                  />

                                  <Switch
                                    size="xs"
                                    label="Publish ports on host addresses"
                                    description={
                                      settings.publish_ports === false
                                        ? "Ports stay on the application network only and are not published on cluster host IPs."
                                        : "Publishes container ports on every host IP; a port the package publishes in host mode answers only on the host running it."
                                    }
                                    checked={settings.publish_ports !== false}
                                    onChange={(e) => {
                                      publishTouched.current = true;
                                      editSettings({ publish_ports: e.currentTarget.checked });
                                    }}
                                  />

                                  {selectedSwarmPrimary && (
                                    <Stack gap={6}>
                                      <Text size="11px" c="dimmed">
                                        {swarmNetworkSummary(selectedSwarmPrimary)} · Replaces the
                                        default <Code fz="11px">nex-apps</Code> overlay so this
                                        container stays isolated to its chosen app networks.
                                      </Text>
                                      {primarySwarmAtt && (
                                        <TextInput
                                          size="xs"
                                          label="Extra DNS aliases on primary app network (optional)"
                                          placeholder="e.g. proxy, api"
                                          description={`Always reachable as ${appDNSName(settings.name || "app")} on ${selectedSwarmPrimary.name}.`}
                                          value={
                                            swarmAliasDrafts[primarySwarmAttIdx] ??
                                            (primarySwarmAtt.aliases ?? []).join(", ")
                                          }
                                          onChange={(e) => {
                                            const raw = e.currentTarget.value;
                                            setSwarmAliasDrafts((prev) => ({
                                              ...prev,
                                              [primarySwarmAttIdx]: raw,
                                            }));
                                            patchSwarmAttachment(primarySwarmAttIdx, {
                                              aliases: parseAliasInput(raw),
                                            });
                                          }}
                                          onBlur={() =>
                                            setSwarmAliasDrafts((prev) => {
                                              const next = { ...prev };
                                              delete next[primarySwarmAttIdx];
                                              return next;
                                            })
                                          }
                                        />
                                      )}
                                    </Stack>
                                  )}

                                  {(settings.networks ?? [])
                                    .filter((n) => n.network_id === settings.primary_network)
                                    .map((n) => (
                                      <SimpleGrid
                                        key={n.network_id}
                                        cols={{ base: 1, sm: n.mode === "static" ? 3 : 1 }}
                                        spacing="xs"
                                      >
                                        <Select
                                          label="Addressing"
                                          size="xs"
                                          value={n.mode}
                                          data={[
                                            { value: "dhcp", label: "Automatic (DHCP)" },
                                            { value: "static", label: "Static IP" },
                                          ]}
                                          onChange={(val) => {
                                            if (!val) return;
                                            editSettings({
                                              networks: settings.networks?.map((x) =>
                                                x === n
                                                  ? {
                                                      ...x,
                                                      mode: val as AppNetwork["mode"],
                                                      address: undefined,
                                                      gateway: undefined,
                                                    }
                                                  : x
                                              ),
                                            });
                                          }}
                                        />
                                        {n.mode === "static" && (
                                          <>
                                            <TextInput
                                              label="Address (CIDR)"
                                              size="xs"
                                              placeholder="192.0.2.10/24"
                                              value={n.address ?? ""}
                                              onChange={(e) => {
                                                const address = e.currentTarget.value;
                                                editSettings({
                                                  networks: settings.networks?.map((x) =>
                                                    x === n ? { ...x, address } : x
                                                  ),
                                                });
                                              }}
                                            />
                                            <TextInput
                                              label="Default gateway"
                                              size="xs"
                                              placeholder="192.0.2.1"
                                              value={n.gateway ?? ""}
                                              onChange={(e) => {
                                                const gateway = e.currentTarget.value;
                                                editSettings({
                                                  networks: settings.networks?.map((x) =>
                                                    x === n ? { ...x, gateway } : x
                                                  ),
                                                });
                                              }}
                                            />
                                          </>
                                        )}
                                      </SimpleGrid>
                                    ))}

                                  <Stack gap={6} mt={4}>
                                    <Group justify="space-between" align="center" wrap="wrap">
                                      <Text size="xs" fw={600}>
                                        Additional app networks
                                      </Text>
                                      <Group gap={6}>
                                        {swarmNetworks.length > 0 && (() => {
                                          const attachedPairs = new Set(
                                            (settings.swarm_networks ?? []).map(
                                              (sn) => `${sn.network_id}:${sn.service || primarySvc}`
                                            )
                                          );
                                          const availableServices = services.length > 0 ? services : [primarySvc];
                                          let nextPair: { network_id: string; service?: string } | null = null;
                                          for (const n of swarmNetworks) {
                                            if (selectedSwarmPrimary?.internal && !n.internal) continue;
                                            for (const svc of availableServices) {
                                              if (!attachedPairs.has(`${n.id}:${svc}`)) {
                                                nextPair = {
                                                  network_id: n.id,
                                                  service: svc || undefined,
                                                };
                                                break;
                                              }
                                            }
                                            if (nextPair) break;
                                          }
                                          return (
                                            <Button
                                              size="compact-xs"
                                              variant="subtle"
                                              disabled={(settings.swarm_networks ?? []).length >= 8 || !nextPair}
                                              leftSection={<IconPlus size={12} />}
                                              onClick={() => {
                                                if (!nextPair) return;
                                                editSettings({
                                                  swarm_networks: [
                                                    ...(settings.swarm_networks ?? []),
                                                    nextPair,
                                                  ],
                                                });
                                              }}
                                            >
                                              Attach network
                                            </Button>
                                          );
                                        })()}
                                        {canManage && (
                                          <Button
                                            size="compact-xs"
                                            variant="subtle"
                                            color="nexBlue"
                                            disabled={(settings.swarm_networks ?? []).length >= 8}
                                            leftSection={<IconPlus size={12} />}
                                            onClick={() => setCreateSwarmTarget("additional")}
                                          >
                                            Create &amp; attach
                                          </Button>
                                        )}
                                      </Group>
                                    </Group>

                                    {additionalSwarmRows.length === 0 ? (
                                      <Text size="11px" c="dimmed">
                                        {swarmNetworks.length === 0
                                          ? "No additional app networks in this cluster yet. Create one to isolate or group containers on their own encrypted overlay."
                                          : "Attach extra encrypted app networks to connect this container across multiple isolated tiers."}
                                      </Text>
                                    ) : (
                                      additionalSwarmRows.map(({ att, idx }) => (
                                        <Group
                                          key={`swarm-att-${idx}`}
                                          gap="xs"
                                          align="flex-end"
                                          wrap="wrap"
                                        >
                                          <Select
                                            size="xs"
                                            aria-label={`Additional app network ${idx + 1}`}
                                            style={{ flex: "1 1 160px" }}
                                            placeholder="App network"
                                            value={att.network_id}
                                            data={swarmNetworks.map((n) => ({
                                              value: n.id,
                                              label: n.internal
                                                ? `${n.name} (isolated)`
                                                : n.name,
                                            }))}
                                            onChange={(val) =>
                                              val &&
                                              patchSwarmAttachment(idx, { network_id: val })
                                            }
                                          />
                                          {services.length > 1 && (
                                            <Select
                                              size="xs"
                                              aria-label={`App network ${idx + 1} service`}
                                              w={{ base: "100%", xs: 130 }}
                                              maw="100%"
                                              placeholder="Service"
                                              value={att.service || primarySvc}
                                              data={services}
                                              onChange={(val) =>
                                                patchSwarmAttachment(idx, {
                                                  service: val || undefined,
                                                })
                                              }
                                            />
                                          )}
                                          <TextInput
                                            size="xs"
                                            aria-label={`App network ${idx + 1} DNS aliases`}
                                            style={{ flex: "1 1 130px" }}
                                            placeholder="DNS aliases (optional)"
                                            value={
                                              swarmAliasDrafts[idx] ??
                                              (att.aliases ?? []).join(", ")
                                            }
                                            onChange={(e) => {
                                              const raw = e.currentTarget.value;
                                              setSwarmAliasDrafts((prev) => ({
                                                ...prev,
                                                [idx]: raw,
                                              }));
                                              patchSwarmAttachment(idx, {
                                                aliases: parseAliasInput(raw),
                                              });
                                            }}
                                            onBlur={() =>
                                              setSwarmAliasDrafts((prev) => {
                                                const next = { ...prev };
                                                delete next[idx];
                                                return next;
                                              })
                                            }
                                          />
                                          <ActionIcon
                                            variant="subtle"
                                            color="red"
                                            size="input-xs"
                                            aria-label="Detach app network"
                                            onClick={() => {
                                              setSwarmAliasDrafts({});
                                              editSettings({
                                                swarm_networks: (
                                                  settings.swarm_networks ?? []
                                                ).filter((_, i) => i !== idx),
                                              });
                                            }}
                                          >
                                            <IconDelete size={14} aria-hidden="true" />
                                          </ActionIcon>
                                        </Group>
                                      ))
                                    )}
                                  </Stack>
                                </>
                              );
                            })()
                          ) : (
                            <Text size="xs" c="dimmed">
                              Using the default app network.
                            </Text>
                          )}

                          {portFields.length > 0 && (
                            <SimpleGrid cols={{ base: 1, sm: portFields.length > 1 ? 2 : 1 }} spacing="xs" mt={4}>
                              {portFields.map((f) => (
                                <TextInput
                                  key={f.variable}
                                  size="xs"
                                  label={friendlyFieldLabel(f)}
                                  required={f.required}
                                  description={
                                    f.help ||
                                    (f.path ? `Container port ${f.path}` : undefined)
                                  }
                                  inputWrapperOrder={["label", "input", "description", "error"]}
                                  value={answerOf(f.variable)}
                                  onChange={(e) => setAnswer(f.variable, e.currentTarget.value)}
                                  error={fieldErrors[f.variable]}
                                />
                              ))}
                            </SimpleGrid>
                          )}

                          {settings.publish_ports !== false && (
                            <Stack gap="xs" mt={4}>
                              <Group justify="space-between">
                                <Text size="xs" fw={600}>
                                  Extra port mappings
                                </Text>
                                <Button
                                  size="compact-xs"
                                  variant="light"
                                  leftSection={<IconPlus size={12} />}
                                  onClick={() =>
                                    setAdvanced({
                                      ports: [
                                        ...(advanced.ports ?? []),
                                        {
                                          service: form?.primary_service ?? services[0] ?? "",
                                          published: 8080,
                                          target: 80,
                                          protocol: "tcp",
                                        },
                                      ],
                                    })
                                  }
                                >
                                  Add port
                                </Button>
                              </Group>
                              {(advanced.ports ?? []).map((p, idx) => {
                                const patchPort = (patch: Partial<AppPort>) =>
                                  setAdvanced({
                                    ports: (advanced.ports ?? []).map((item, i) =>
                                      i === idx ? { ...item, ...patch } : item
                                    ),
                                  });
                                return (
                                  <Group key={idx} gap="xs" align="flex-end" wrap="wrap">
                                    {services.length > 1 && (
                                      <Select
                                        size="xs"
                                        label={idx === 0 ? "Service" : undefined}
                                        aria-label={`Extra port ${idx + 1} service`}
                                        w={{ base: "100%", xs: 130 }}
                                        maw="100%"
                                        placeholder="Service"
                                        value={p.service}
                                        data={services}
                                        onChange={(val) => patchPort({ service: val ?? "" })}
                                      />
                                    )}
                                    <NumberInput
                                      size="xs"
                                      label={idx === 0 ? "Host port" : undefined}
                                      aria-label={`Extra port ${idx + 1} host port`}
                                      w={105}
                                      min={1}
                                      max={65535}
                                      value={p.published}
                                      onChange={(val) =>
                                        patchPort({ published: Math.max(0, Number(val) || 0) })
                                      }
                                    />
                                    <NumberInput
                                      size="xs"
                                      label={idx === 0 ? "Container port" : undefined}
                                      aria-label={`Extra port ${idx + 1} container port`}
                                      w={115}
                                      min={1}
                                      max={65535}
                                      value={p.target}
                                      onChange={(val) =>
                                        patchPort({ target: Math.max(0, Number(val) || 0) })
                                      }
                                    />
                                    <Select
                                      size="xs"
                                      label={idx === 0 ? "Protocol" : undefined}
                                      aria-label={`Extra port ${idx + 1} protocol`}
                                      w={85}
                                      value={p.protocol || "tcp"}
                                      data={[
                                        { value: "tcp", label: "TCP" },
                                        { value: "udp", label: "UDP" },
                                      ]}
                                      onChange={(val) => patchPort({ protocol: val || "tcp" })}
                                    />
                                    <ActionIcon
                                      variant="subtle"
                                      color="red"
                                      size="input-xs"
                                      aria-label={`Remove extra port ${idx + 1}`}
                                      onClick={() =>
                                        setAdvanced({
                                          ports: (advanced.ports ?? []).filter((_, i) => i !== idx),
                                        })
                                      }
                                    >
                                      <IconDelete size={14} aria-hidden="true" />
                                    </ActionIcon>
                                  </Group>
                                );
                              })}
                            </Stack>
                          )}

                          {(checkedForm?.port_conflicts?.length ?? 0) > 0 && (
                            <InlineAlert tone="warn">
                              <Stack gap={2}>
                                {(checkedForm?.port_conflicts ?? []).map((c, idx) => (
                                  <Text key={idx} size="xs">
                                    Port {c.published}/{c.protocol || "tcp"} is already published by{" "}
                                    {c.app_name || c.app_id}.
                                  </Text>
                                ))}
                              </Stack>
                            </InlineAlert>
                          )}
                        </Stack>
                      </Paper>

                      {/* Replicas / Copies */}
                      {form?.scalable && (
                        <Paper
                          p="sm"
                          radius="md"
                          className="nex-subtle-box"
                        >
                          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
                            <NumberInput
                              label="Replicas"
                              size="xs"
                              min={1}
                              max={32}
                              value={settings.copies}
                              onChange={(val) =>
                                editSettings({ copies: Math.max(1, Number(val) || 1) })
                              }
                            />
                            <NumberInput
                              label="Max copies per host (optional)"
                              size="xs"
                              min={0}
                              max={32}
                              placeholder="Core default"
                              value={settings.redundancy?.max_per_host || ""}
                              onChange={(val) =>
                                editSettings({
                                  redundancy: {
                                    ...settings.redundancy,
                                    max_per_host: Number(val) || undefined,
                                  },
                                })
                              }
                            />
                          </SimpleGrid>
                        </Paper>
                      )}

                      {form && (
                        <AppLimitsPanel
                          redundancy={settings.redundancy ?? {}}
                          services={services}
                          scalable={Boolean(form.scalable)}
                          defaultOpen={Boolean(
                            cleanRedundancy({ ...settings.redundancy, max_per_host: 0 })
                          )}
                          onChange={(redundancy) => editSettings({ redundancy })}
                        />
                      )}

                      {/* Package settings & secrets */}
                      {settingFields.length > 0 && (
                        <Stack gap="sm">
                          <Text size="xs" fw={700}>
                            Application settings &amp; secrets
                          </Text>
                          {settingFields.map((f) => {
                            const label = friendlyFieldLabel(f);
                            if (f.kind === "bool") {
                              return (
                                <Switch
                                  key={f.variable}
                                  size="sm"
                                  label={label}
                                  description={f.help}
                                  checked={answerOf(f.variable) === "true"}
                                  onChange={(e) =>
                                    setAnswer(f.variable, String(e.currentTarget.checked))
                                  }
                                />
                              );
                            }
                            const isRequired = Boolean(
                              f.required && !(f.kind === "password" && isChanging)
                            );
                            if (f.kind === "password") {
                              const hint = [
                                f.help,
                                f.generate ? `Format: ${describeSecret(f.generate)}.` : "",
                              ]
                                .filter(Boolean)
                                .join(" ");
                              const pwId = `${idPrefix}-pw-${f.variable}`;
                              const pwErr = fieldErrors[f.variable];
                              return (
                                <Input.Wrapper
                                  key={f.variable}
                                  size="xs"
                                  label={label}
                                  labelProps={{ htmlFor: pwId }}
                                  required={isRequired}
                                  description={hint || undefined}
                                  error={pwErr}
                                >
                                  <Group
                                    gap="xs"
                                    wrap="nowrap"
                                    mt={hint ? "calc(var(--mantine-spacing-xs) / 2)" : undefined}
                                    mb={pwErr ? "calc(var(--mantine-spacing-xs) / 2)" : undefined}
                                  >
                                    <PasswordInput
                                      id={pwId}
                                      style={{ flex: 1 }}
                                      size="xs"
                                      required={isRequired}
                                      placeholder={
                                        isChanging
                                          ? "Leave blank to keep existing secret"
                                          : "Enter secret or generate"
                                      }
                                      autoComplete="new-password"
                                      value={answerOf(f.variable)}
                                      onChange={(e) =>
                                        setAnswer(f.variable, e.currentTarget.value)
                                      }
                                      error={Boolean(pwErr)}
                                    />
                                    <Tooltip label="Generate secret matching Core format" withArrow>
                                      <Button
                                        size="xs"
                                        variant="light"
                                        color="nexBlue"
                                        leftSection={<IconKey size={14} />}
                                        onClick={() =>
                                          setAnswer(f.variable, generateSecret(f.generate))
                                        }
                                      >
                                        Generate
                                      </Button>
                                    </Tooltip>
                                  </Group>
                                </Input.Wrapper>
                              );
                            }
                            return (
                              <TextInput
                                key={f.variable}
                                size="xs"
                                label={label}
                                required={isRequired}
                                description={f.help}
                                value={answerOf(f.variable)}
                                onChange={(e) => setAnswer(f.variable, e.currentTarget.value)}
                                error={fieldErrors[f.variable]}
                              />
                            );
                          })}
                        </Stack>
                      )}

                      {/* Extra environment variables */}
                      <Stack gap="xs">
                        <Group justify="space-between">
                          <Text size="xs" fw={700}>
                            Extra environment variables
                          </Text>
                          <Button
                            size="compact-xs"
                            variant="light"
                            leftSection={<IconPlus size={12} />}
                            onClick={() =>
                              setAdvanced({
                                env: [
                                  ...(advanced.env ?? []),
                                  {
                                    service: services.length === 1 ? services[0] : "",
                                    name: "",
                                    value: "",
                                  },
                                ],
                              })
                            }
                          >
                            Add variable
                          </Button>
                        </Group>
                        {(advanced.env ?? []).map((v, idx) => {
                          const patchEnv = (patch: Partial<AppEnv>) =>
                            setAdvanced({
                              env: (advanced.env ?? []).map((item, i) =>
                                i === idx ? { ...item, ...patch } : item
                              ),
                            });
                          return (
                            <Group key={idx} gap="xs" align="flex-end" wrap="wrap">
                              {services.length > 1 && (
                                <Select
                                  size="xs"
                                  aria-label={`Environment variable ${idx + 1} service`}
                                  w={{ base: "100%", xs: 130 }}
                                  maw="100%"
                                  placeholder="Service"
                                  value={v.service}
                                  data={services}
                                  onChange={(val) => patchEnv({ service: val ?? "" })}
                                />
                              )}
                              <TextInput
                                size="xs"
                                aria-label={`Environment variable ${idx + 1} name`}
                                style={{ flex: "1 1 140px" }}
                                placeholder="VARIABLE_NAME"
                                value={v.name}
                                onChange={(e) => patchEnv({ name: e.currentTarget.value })}
                              />
                              <TextInput
                                size="xs"
                                aria-label={`Environment variable ${idx + 1} value`}
                                style={{ flex: "1 1 140px" }}
                                placeholder="Value"
                                value={v.value}
                                onChange={(e) => patchEnv({ value: e.currentTarget.value })}
                              />
                              <ActionIcon
                                variant="subtle"
                                color="red"
                                size="input-xs"
                                aria-label="Remove variable"
                                onClick={() =>
                                  setAdvanced({
                                    env: (advanced.env ?? []).filter((_, i) => i !== idx),
                                  })
                                }
                              >
                                <IconDelete size={14} aria-hidden="true" />
                              </ActionIcon>
                            </Group>
                          );
                        })}
                      </Stack>

                      {/* Runtime DNS / Extra Hosts */}
                      <Stack gap="xs">
                        <Group justify="space-between">
                          <Text size="xs" fw={700}>
                            Custom DNS &amp; extra hosts
                          </Text>
                          <Group gap={6}>
                            <Button
                              size="compact-xs"
                              variant="subtle"
                              leftSection={<IconPlus size={12} />}
                              onClick={() =>
                                setAdvanced({
                                  dns_servers: [
                                    ...(advanced.dns_servers ?? []),
                                    { service: services.length === 1 ? services[0] : "", address: "" },
                                  ],
                                })
                              }
                            >
                              Add DNS
                            </Button>
                            <Button
                              size="compact-xs"
                              variant="subtle"
                              leftSection={<IconPlus size={12} />}
                              onClick={() =>
                                setAdvanced({
                                  extra_hosts: [
                                    ...(advanced.extra_hosts ?? []),
                                    {
                                      service: services.length === 1 ? services[0] : "",
                                      name: "",
                                      address: "",
                                    },
                                  ],
                                })
                              }
                            >
                              Add host entry
                            </Button>
                          </Group>
                        </Group>
                        {(advanced.dns_servers ?? []).map((d: AppDNSServer, idx) => (
                          <Group key={`dns-${idx}`} gap="xs" wrap="wrap">
                            <TextInput
                              size="xs"
                              aria-label={`DNS server ${idx + 1} IP address`}
                              style={{ flex: "1 1 180px" }}
                              placeholder="DNS server IP (e.g. 192.0.2.53)"
                              value={d.address}
                              onChange={(e) =>
                                setAdvanced({
                                  dns_servers: (advanced.dns_servers ?? []).map((x, i) =>
                                    i === idx ? { ...x, address: e.currentTarget.value } : x
                                  ),
                                })
                              }
                            />
                            <ActionIcon
                              variant="subtle"
                              color="red"
                              size="input-xs"
                              aria-label="Remove DNS server"
                              onClick={() =>
                                setAdvanced({
                                  dns_servers: (advanced.dns_servers ?? []).filter(
                                    (_, i) => i !== idx
                                  ),
                                })
                              }
                            >
                              <IconDelete size={14} aria-hidden="true" />
                            </ActionIcon>
                          </Group>
                        ))}
                        {(advanced.extra_hosts ?? []).map((h: AppExtraHost, idx) => (
                          <Group key={`eh-${idx}`} gap="xs" wrap="wrap">
                            <TextInput
                              size="xs"
                              aria-label={`Extra host ${idx + 1} hostname`}
                              style={{ flex: "1 1 140px" }}
                              placeholder="Hostname (e.g. nas.example.com)"
                              value={h.name}
                              onChange={(e) =>
                                setAdvanced({
                                  extra_hosts: (advanced.extra_hosts ?? []).map((x, i) =>
                                    i === idx ? { ...x, name: e.currentTarget.value } : x
                                  ),
                                })
                              }
                            />
                            <TextInput
                              size="xs"
                              aria-label={`Extra host ${idx + 1} IP address`}
                              style={{ flex: "1 1 140px" }}
                              placeholder="IP address (e.g. 192.0.2.10)"
                              value={h.address}
                              onChange={(e) =>
                                setAdvanced({
                                  extra_hosts: (advanced.extra_hosts ?? []).map((x, i) =>
                                    i === idx ? { ...x, address: e.currentTarget.value } : x
                                  ),
                                })
                              }
                            />
                            <ActionIcon
                              variant="subtle"
                              color="red"
                              size="input-xs"
                              aria-label="Remove extra host"
                              onClick={() =>
                                setAdvanced({
                                  extra_hosts: (advanced.extra_hosts ?? []).filter(
                                    (_, i) => i !== idx
                                  ),
                                })
                              }
                            >
                              <IconDelete size={14} aria-hidden="true" />
                            </ActionIcon>
                          </Group>
                        ))}
                      </Stack>
                    </Stack>
                  )}

                  {/* Review and deployment */}
                  {step === 3 && (
                    <Stack gap="md">
                      <Group justify="space-between" align="center">
                        <Text size="sm" fw={700}>
                          Deployment preflight summary
                        </Text>
                        {checking ? (
                          <Badge variant="light" color="nexBlue" leftSection={<Loader size={10} />}>
                            Validating with Core…
                          </Badge>
                        ) : problems.length > 0 ? (
                          <StatusBadge
                            status="failed"
                            label={`${problems.length} issue${problems.length === 1 ? "" : "s"}`}
                            size="xs"
                          />
                        ) : checkedForm ? (
                          <StatusBadge status="ready" label="Core preflight ready" size="xs" />
                        ) : (
                          <StatusBadge status="pending" label="Pending check" size="xs" />
                        )}
                      </Group>

                      {problems.length > 0 && (
                        <InlineAlert
                          tone="error"
                          title="Core reported problems"
                        >
                          <Stack gap={2}>
                            {problems.map((p, i) => (
                              <Text key={i} size="xs">
                                {p}
                              </Text>
                            ))}
                          </Stack>
                        </InlineAlert>
                      )}

                      <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
                        <Card className="nex-card" padding="sm" radius="md">
                          <Text size="xs" fw={700} mb={6}>
                            Placement
                          </Text>
                          <Stack gap={4}>
                            <Group justify="space-between" gap="xs" wrap="nowrap" align="flex-start">
                              <Text size="xs" c="dimmed" style={{ flexShrink: 0 }}>
                                Name
                              </Text>
                              <Text size="xs" fw={600} ta="right" style={{ minWidth: 0, wordBreak: "break-word" }}>
                                {settings.name.trim() || "-"}
                              </Text>
                            </Group>
                            <Group justify="space-between" gap="xs" wrap="nowrap" align="flex-start">
                              <Text size="xs" c="dimmed" style={{ flexShrink: 0 }}>
                                Internal DNS
                              </Text>
                              <Code fz="xs" style={{ wordBreak: "break-all" }}>{appDNSName(settings.name)}</Code>
                            </Group>
                            <Group justify="space-between" gap="xs" wrap="nowrap" align="flex-start">
                              <Text size="xs" c="dimmed" style={{ flexShrink: 0 }}>
                                Cluster
                              </Text>
                              <Text size="xs" ta="right" style={{ minWidth: 0, wordBreak: "break-word" }}>{cluster?.name ?? clusterID}</Text>
                            </Group>
                            <Group justify="space-between" gap="xs" wrap="nowrap" align="flex-start">
                              <Text size="xs" c="dimmed" style={{ flexShrink: 0 }}>
                                Hosts
                              </Text>
                              <Text size="xs" ta="right" style={{ minWidth: 0, wordBreak: "break-word" }}>
                                {settings.host_ids?.length
                                  ? settings.host_ids.map(hostName).join(", ")
                                  : "Any Host"}
                              </Text>
                            </Group>
                            <Group justify="space-between" gap="xs" wrap="nowrap" align="flex-start">
                              <Text size="xs" c="dimmed" style={{ flexShrink: 0 }}>
                                Replicas
                              </Text>
                              <Text size="xs" ta="right">{settings.copies}</Text>
                            </Group>
                            {checkedForm?.failover && (
                              <Group justify="space-between" gap="xs" wrap="nowrap" align="flex-start">
                                <Text size="xs" c="dimmed" style={{ flexShrink: 0 }}>
                                  Failover
                                </Text>
                                <Text size="xs" ta="right" style={{ minWidth: 0, wordBreak: "break-word" }}>{checkedForm.failover}</Text>
                              </Group>
                            )}
                          </Stack>
                        </Card>

                        <Card className="nex-card" padding="sm" radius="md">
                          <Text size="xs" fw={700} mb={6}>
                            Storage &amp; Network
                          </Text>
                          <Stack gap={4}>
                            {(settings.storage ?? []).map((st) => (
                              <Group key={st.variable} justify="space-between" gap="xs" wrap="nowrap" align="flex-start">
                                <Text size="xs" c="dimmed" truncate>
                                  {st.variable}
                                </Text>
                                <Text size="xs" ta="right" truncate>
                                  {targetName(st.target)}
                                  {st.path ? ` (${st.path})` : ""}
                                </Text>
                              </Group>
                            ))}
                            {settings.primary_network && (
                              <Group justify="space-between" gap="xs" wrap="nowrap" align="flex-start">
                                <Text size="xs" c="dimmed" style={{ flexShrink: 0 }}>
                                  Primary network
                                </Text>
                                <Text size="xs" ta="right" style={{ minWidth: 0, wordBreak: "break-word" }}>
                                  {networkName(form, settings.primary_network, swarmNetworks)}
                                </Text>
                              </Group>
                            )}
                            <Group justify="space-between" gap="xs" wrap="nowrap" align="flex-start">
                              <Text size="xs" c="dimmed" style={{ flexShrink: 0 }}>
                                Host port publishing
                              </Text>
                              <Text size="xs" ta="right">
                                {settings.publish_ports === false ? "Off" : "On"}
                              </Text>
                            </Group>
                            {(settings.networks ?? []).map((n, i) => (
                              <Group key={i} justify="space-between" gap="xs" wrap="nowrap" align="flex-start">
                                <Text size="xs" c="dimmed" style={{ flexShrink: 0 }}>
                                  {networkName(form, n.network_id, swarmNetworks)}
                                </Text>
                                <Text size="xs" ta="right" style={{ minWidth: 0, wordBreak: "break-word" }}>{attachmentText(n)}</Text>
                              </Group>
                            ))}
                            {(settings.swarm_networks ?? []).map((sn, i) => {
                              const primaryService =
                                form?.primary_service ||
                                checkedForm?.primary_service ||
                                services[0] ||
                                "";
                              const isPrimary =
                                sn.network_id === settings.primary_network &&
                                (!sn.service || sn.service === primaryService);
                              return (
                                <Group key={`swarm-${i}`} justify="space-between" gap="xs" wrap="nowrap" align="flex-start">
                                  <Text size="xs" c="dimmed" style={{ flexShrink: 0 }}>
                                    {networkName(form, sn.network_id, swarmNetworks)}
                                  </Text>
                                  <Text size="xs" ta="right" style={{ minWidth: 0, wordBreak: "break-word" }}>
                                    {[
                                      isPrimary
                                        ? "Primary app network"
                                        : "Additional app network",
                                      sn.service ? `service ${sn.service}` : "",
                                      sn.aliases?.length ? `aliases: ${sn.aliases.join(", ")}` : "",
                                    ]
                                      .filter(Boolean)
                                      .join(" · ")}
                                  </Text>
                                </Group>
                              );
                            })}
                            {(checkedForm?.addresses ?? []).map((a) => (
                              <Group key={a.url} justify="space-between" gap="xs" wrap="nowrap" align="flex-start">
                                <Text size="xs" c="dimmed" style={{ flexShrink: 0 }}>
                                  Web endpoint
                                </Text>
                                <Code fz="xs" style={{ wordBreak: "break-all" }}>{a.url}</Code>
                              </Group>
                            ))}
                          </Stack>
                        </Card>
                      </SimpleGrid>

                      {settingFields.length > 0 && (
                        <Card className="nex-card" padding="sm" radius="md">
                          <Text size="xs" fw={700} mb={6}>
                            Configuration
                          </Text>
                          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="xs">
                            {settingFields.map((f) => (
                              <Group key={f.variable} justify="space-between" gap="xs" wrap="nowrap">
                                <Text size="xs" c="dimmed" truncate>
                                  {friendlyFieldLabel(f)}
                                </Text>
                                <Text size="xs" fw={500} ta="right" truncate>
                                  {f.kind === "password"
                                    ? answerOf(f.variable)
                                      ? "Set (masked)"
                                      : isChanging
                                        ? "Unchanged"
                                        : "-"
                                    : f.kind === "bool"
                                      ? answerOf(f.variable) === "true"
                                        ? "On"
                                        : "Off"
                                      : answerOf(f.variable) || "-"}
                                </Text>
                              </Group>
                            ))}
                          </SimpleGrid>
                        </Card>
                      )}

                      <Textarea
                        label="Optional Compose overrides (YAML)"
                        description="Applied over the package definition on every update."
                        minRows={3}
                        maxRows={8}
                        autosize
                        styles={{ input: { fontFamily: "var(--mantine-font-family-monospace)" } }}
                        value={settings.overrides ?? ""}
                        onChange={(e) => editSettings({ overrides: e.currentTarget.value })}
                        spellCheck={false}
                      />

                      {checkedForm?.rendered && (previewRedacted ? (
                        <ComposeTreePreview yaml={checkedForm.rendered} hostName={hostName} />
                      ) : (
                        <Textarea
                          label="Rendered Compose preview (from Core)"
                          readOnly
                          minRows={4}
                          maxRows={10}
                          autosize
                          styles={{ input: { fontFamily: "var(--mantine-font-family-monospace)" } }}
                          value={checkedForm.rendered}
                        />
                      ))}
                    </Stack>
                  )}
                </Stack>
              </ScrollArea.Autosize>
            )}

            <Divider />

            <Group justify="space-between" align="center" wrap="wrap" gap="xs">
              <Text size="xs" c="dimmed">
                {nextDisabledReason}
              </Text>
              <Group gap="xs">
                <Button size="xs" variant="default" disabled={busy} onClick={handleModalClose}>
                  Cancel
                </Button>
                {step > 0 && (
                  <Button
                    size="xs"
                    variant="light"
                    disabled={busy}
                    leftSection={<IconArrowLeft size={13} />}
                    onClick={() => setStep((s) => Math.max(0, s - 1))}
                  >
                    Back
                  </Button>
                )}
                <Button
                  size="xs"
                  color="nexBlue"
                  loading={busy}
                  disabled={busy || loadingForm || Boolean(loadError) || Boolean(nextDisabledReason)}
                  rightSection={
                    step < 3 ? (
                      <IconArrowRight size={13} />
                    ) : mode.kind === "edit" ? (
                      <IconCheck size={13} />
                    ) : (
                      <IconDownload size={14} />
                    )
                  }
                  onClick={() => void handleNext()}
                >
                  {step < 3
                    ? "Next"
                    : mode.kind === "edit"
                      ? "Save changes"
                      : mode.kind === "reinstall"
                        ? "Reinstall"
                        : "Deploy application"}
                </Button>
              </Group>
            </Group>
          </>
        )}
      </Stack>
    </Modal>

    <SwarmNetworkCreateModal
      opened={createSwarmTarget !== null}
      clusterID={clusterID}
      ctx={ctx}
      onClose={() => setCreateSwarmTarget(null)}
      onCreated={(created, _cid, preCreateGen) => {
        const bestFresh = bestFreshReportRef.current.report;
        const advanced = Boolean(bestFresh && bestFresh.generation > preCreateGen);
        const presentInReport = Boolean(
          bestFresh?.swarm_networks?.some(
            (n) => n.id === created.id && n.state !== "removing",
          ),
        );
        if (advanced && !presentInReport) {
          onNotify(
            `App network ${created.name} is no longer available on the cluster master.`,
            { tone: "warning" },
          );
          return;
        }
        if (!advanced) {
          setCreatedSwarmNetworks((prev) => [
            ...prev.filter((entry) => entry.clusterID === clusterID && entry.network.id !== created.id),
            { clusterID, network: created, beforeGen: preCreateGen },
          ]);
        }
        const primarySvc = form?.primary_service ?? services[0] ?? "";
        const nextIDs = new Set([...swarmNetworkIDs, created.id]);
        if (createSwarmTarget === "primary") {
          setSwarmAliasDrafts({});
          const nextInternalIDs = new Set(
            swarmNetworks.filter((n) => n.internal).map((n) => n.id)
          );
          if (created.internal) nextInternalIDs.add(created.id);
          editSettings(
            selectPrimaryNetwork(
              settings,
              created.id,
              primarySvc,
              nextIDs,
              nextInternalIDs,
              isChanging || publishTouched.current
            )
          );
        } else if (createSwarmTarget === "additional") {
          editSettings({
            swarm_networks: [
              ...(settings.swarm_networks ?? []),
              { network_id: created.id, service: primarySvc || undefined },
            ],
          });
        }
        onNotify(
          `App network ${created.name} saved.`,
          { tone: "success" },
        );
      }}
    />
    </>
  );
}

// Updates prompt for fields added since the installed version.

function computeUpdateAdditions(
  current: AppForm,
  next: AppForm,
  answers = current.current?.answers ?? {}
) {
  const known = new Map(current.fields.map((f) => [f.variable, f]));
  const added = (kind: AppField["kind"]) =>
    next.fields.filter((f) => f.kind === kind && !known.has(f.variable));
  const settings = next.fields.flatMap((f) => {
    const answer = Object.hasOwn(answers, f.variable) ? answers[f.variable] : undefined;
    if (f.kind === "port") {
      const port = answer ?? (f.required ? "" : f.default ?? "");
      return /^\+?[0-9]+$/.test(port) && Number(port) >= 1 && Number(port) <= 65535
        ? []
        : [{ ...f, required: true }];
    }
    if (f.kind === "storage" || !f.required || answer) return [];
    const previous = known.get(f.variable);
    if (f.kind === "password" && previous?.kind === "password" && answer === "") {
      return previous.required ? [] : [{ ...f, required: false }];
    }
    return [f];
  });
  return { ports: added("port"), folders: added("storage"), settings };
}

export function AppUpdateModal({
  opened,
  clusterID,
  app,
  entry,
  ctx,
  onClose,
  onNotify,
}: {
  opened: boolean;
  clusterID: string;
  app: AppStatus | null;
  entry?: CatalogueEntry;
  ctx: ShellContext;
  onClose: () => void;
  onNotify: ControllerPageProps["onNotify"];
}) {
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;
  const appsRef = useRef(ctx.apps);
  appsRef.current = ctx.apps;
  const updateIdPrefix = useId();

  const [forms, setForms] = useState<{ current: AppForm; next: AppForm } | null>(null);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [places, setPlaces] = useState<Record<string, string>>({});
  const [answers, setAnswers] = useState<Record<string, string>>({});

  const appID = app?.application.id ?? "";
  const revision = app?.application.revision ?? 0;
  const digest = app?.update_digest ?? "";
  const images = Boolean(app?.update_images);
  const sourceCatalogueID = app?.application.source.catalogue_id ?? "";
  const sourceAppID = app?.application.source.app_id ?? "";
  const report = ctx.apps?.reports[clusterID];
  const canManage = allows(ctx.access, "app.manage", clusterPlace(ctx.data, clusterID));
  const updateBlock = appsReportBlock(report, ctx.unavailable || !report) || (canManage ? "" : refusal("manage this application"));

  useEffect(() => {
    if (!opened || !app || !clusterID || updateBlock) {
      setLoading(false);
      return;
    }
    let active = true;
    setLoading(true);
    setError("");
    setForms(null);
    setPlaces({});
    setAnswers({});

    const describe = (body: object) =>
      apiRef.current<AppForm>(`${appsBase(clusterID)}/describe`, "POST", body);

    const nextPromise = images
      ? Promise.resolve(null)
      : sourceCatalogueID && sourceAppID
        ? describe({ catalogue_id: sourceCatalogueID, app_id: sourceAppID })
        : Promise.reject(new Error("This application was not installed from a catalogue."));

    Promise.all([describe({ application_id: appID }), nextPromise])
      .then(([current, candidate]) => {
        if (active) setForms({ current, next: candidate ?? current });
      })
      .catch((e) => {
        if (active) setError(errorText(e));
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [opened, clusterID, appID, revision, digest, images, sourceCatalogueID, sourceAppID, updateBlock]);

  if (!app) return null;

  const { settings, source } = app.application;
  const currentSettings = forms?.current.current ?? settings;
  const additions =
    forms && !images
      ? computeUpdateAdditions(forms.current, forms.next, currentSettings.answers)
      : null;

  const defaultPlace = (variable: string) =>
    places[variable] ??
    ((settings.copies > 1 && forms?.next.storage_targets.find((t) => t.id !== "host")?.id) ||
      "host");

  const fromVersion =
    source.version && source.version.toLowerCase() !== "latest"
      ? `v${source.version}`
      : "Installed version";
  const toVersion = images
    ? "Newer image"
    : app.update_version && app.update_version.toLowerCase() !== "latest"
      ? `v${app.update_version}`
      : "Newer package";

  const canApply = Boolean(forms || (images && error));

  async function applyUpdate() {
    if (!app || !ctx.apps || busy || updateBlock || !canApply) return;
    setBusy(true);
    setError("");
    try {
      if (forms && additions && (additions.folders.length > 0 || additions.settings.length > 0)) {
        const next: AppSettings = { ...currentSettings };
        if (additions.settings.length > 0) {
          for (const f of additions.settings) {
            const val = (answers[f.variable] ?? "").trim();
            if (f.required && !val) {
              setError(`${friendlyFieldLabel(f)} is required for this update.`);
              return;
            }
          }
          next.answers = { ...currentSettings.answers, ...answers };
        }
        if (additions.folders.length > 0) {
          next.storage = [
            ...(currentSettings.storage ?? []),
            ...additions.folders.map((f) => ({
              variable: f.variable,
              target: defaultPlace(f.variable),
            })),
          ];
        }
        const operation = await sendApps(apiRef.current, appBase(clusterID, app.application.id), "PATCH", {
          expected_revision: revision,
          catalogue_digest: digest,
          settings: additions.folders.length ? pinAppToOneHost(next, forms.next.hosts) : next,
        });
        appsRef.current?.soon();
        onNotify(`Update requested for ${settings.name}.`, {
          tone: "info",
          operationID: operation || undefined,
        });
      } else {
        await updateApp(
          apiRef.current,
          ctx.apps,
          clusterID,
          {
            ...app,
            application: { ...app.application, revision },
            update_digest: digest,
            update_images: images,
          },
          (text, operationID) => onNotify(text, { tone: "info", operationID })
        );
      }
      onClose();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  async function ignoreUpdate() {
    if (!app || !forms || busy || updateBlock) return;
    setBusy(true);
    setError("");
    try {
      const operation = await sendApps(apiRef.current, appBase(clusterID, app.application.id), "PATCH", {
        expected_revision: revision,
        settings: {
          ...currentSettings,
          [images ? "ignored_images" : "ignored_update"]: digest,
        },
      });
      appsRef.current?.soon();
      onNotify(
        `${settings.name} will skip this ${images ? "image" : "version"} until a newer one is published.`,
        { tone: "info", operationID: operation || undefined }
      );
      onClose();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      opened={opened}
      onClose={busy ? () => {} : onClose}
      centered
      size="lg"
      radius="md"
      title={
        <Group gap="xs" wrap="nowrap">
          <IconAppUpdate size={28} aria-hidden="true" />
          <Box>
            <Text size="sm" fw={700}>
              Update {settings.name}
            </Text>
            <Text size="xs" c="dimmed">
              {fromVersion} → {toVersion}
            </Text>
          </Box>
        </Group>
      }
    >
      <Stack gap="md">
        {updateBlock && <InlineAlert tone="warn">{updateBlock}</InlineAlert>}
        {entry?.release_notes_url && /^https?:\/\/[^\s]+$/i.test(entry.release_notes_url) && (
          <Group justify="space-between">
            <Text size="xs" c="dimmed">
              Package release notes
            </Text>
            <Button
              component="a"
              href={entry.release_notes_url}
              target="_blank"
              rel="noopener noreferrer"
              size="compact-xs"
              variant="subtle"
              rightSection={<IconOpenExternal size={14} />}
            >
              Open release notes
            </Button>
          </Group>
        )}

        {error && (
          <InlineAlert tone="error">
            {error}
          </InlineAlert>
        )}

        {loading && (
          <Group justify="center" py="md">
            <Loader size="sm" color="nexBlue" />
            <Text size="xs" c="dimmed">
              {images
                ? "Reading installed settings…"
                : "Comparing the new package with the installed version…"}
            </Text>
          </Group>
        )}

        {additions && (additions.ports.length > 0 || additions.folders.length > 0) && (
          <Paper
            p="sm"
            radius="md"
            className="nex-subtle-box"
          >
            <Stack gap="xs">
              <Text size="xs" fw={700}>
                New package additions
              </Text>
              {additions.ports.map((p) => (
                <Group key={p.variable} justify="space-between">
                  <Text size="xs">New port · {friendlyFieldLabel(p)}</Text>
                  <Code fz="xs">{p.default || "Default"}</Code>
                </Group>
              ))}
              {additions.folders.map((f) => (
                <Select
                  key={f.variable}
                  size="xs"
                  label={`New folder: ${friendlyFieldLabel(f)}${f.path ? ` (${f.path})` : ""}`}
                  value={defaultPlace(f.variable)}
                  data={(forms?.next.storage_targets ?? []).map((t) => ({
                    value: t.id,
                    label: t.name,
                  }))}
                  onChange={(val) => val && setPlaces((p) => ({ ...p, [f.variable]: val }))}
                />
              ))}
            </Stack>
          </Paper>
        )}

        {additions && additions.settings.length > 0 && (
          <Stack gap="xs">
            <Text size="xs" fw={700}>
              Settings required by this update
            </Text>
            {additions.settings.map((f) =>
              f.kind === "password" ? (() => {
                const pwId = `${updateIdPrefix}-pw-${f.variable}`;
                return (
                  <Input.Wrapper
                    key={f.variable}
                    size="xs"
                    label={friendlyFieldLabel(f)}
                    labelProps={{ htmlFor: pwId }}
                    required={f.required}
                    description={
                      f.generate ? `Format: ${describeSecret(f.generate)}.` : f.help
                    }
                  >
                    <Group
                      gap="xs"
                      wrap="nowrap"
                      mt={f.generate || f.help ? "calc(var(--mantine-spacing-xs) / 2)" : undefined}
                    >
                      <PasswordInput
                        id={pwId}
                        style={{ flex: 1 }}
                        size="xs"
                        required={f.required}
                        autoComplete="new-password"
                        value={answers[f.variable] ?? ""}
                        onChange={(e) =>
                          setAnswers((prev) => ({ ...prev, [f.variable]: e.currentTarget.value }))
                        }
                      />
                      <Button
                        size="xs"
                        variant="light"
                        color="nexBlue"
                        onClick={() =>
                          setAnswers((prev) => ({
                            ...prev,
                            [f.variable]: generateSecret(f.generate),
                          }))
                        }
                      >
                        Generate
                      </Button>
                    </Group>
                  </Input.Wrapper>
                );
              })() : (
                <TextInput
                  key={f.variable}
                  size="xs"
                  label={friendlyFieldLabel(f)}
                  required={f.required}
                  description={f.help}
                  value={answers[f.variable] ?? ""}
                  onChange={(e) =>
                    setAnswers((prev) => ({ ...prev, [f.variable]: e.currentTarget.value }))
                  }
                />
              )
            )}
          </Stack>
        )}

        <Text size="xs" c="dimmed">
          {images
            ? "The service restarts on the newest image its registry publishes under the same tags. Persistent folders and settings are preserved."
            : "The service restarts on the new package version. Existing persistent folders and settings are preserved."}
        </Text>

        <Group justify="space-between" gap="xs">
          <Button
            size="xs"
            variant="subtle"
            color="gray"
            disabled={busy || !!updateBlock || !forms}
            leftSection={<IconWaiting size={14} />}
            onClick={() => void ignoreUpdate()}
          >
            {images ? "Ignore this image" : "Ignore this version"}
          </Button>
          <Group gap="xs">
            <Button size="xs" variant="default" disabled={busy} onClick={onClose}>
              Cancel
            </Button>
            <Button
              size="xs"
              color="nexBlue"
              loading={busy}
              disabled={busy || !!updateBlock || !canApply}
              leftSection={<IconRefresh size={14} />}
              onClick={() => void applyUpdate()}
            >
              Apply update
            </Button>
          </Group>
        </Group>
      </Stack>
    </Modal>
  );
}
