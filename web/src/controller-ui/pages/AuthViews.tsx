// SPDX-License-Identifier: AGPL-3.0-only
// Authentication, connecting, account/session, and shell management views for Nex Controller.
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { formatDate as formatDateBase } from "../format";
import {
  Accordion,
  ActionIcon,
  Anchor,
  Badge,
  Box,
  Button,
  Card,
  Code,
  Collapse,
  CopyButton,
  Divider,
  Group,
  Loader,
  Modal,
  Paper,
  PasswordInput,
  Radio,
  Select,
  SimpleGrid,
  Stack,
  Stepper,
  Table,
  Text,
  Textarea,
  TextInput,
  Title,
  Tooltip,
} from "@mantine/core";
import {
  IconAccount,
  IconAddHost,
  IconArrowRight,
  IconChevronDown,
  IconChevronUp,
  IconCluster,
  IconCopy,
  IconHosts,
  IconInformation,
  IconKey,
  IconNewCluster,
  IconNoPermission,
  IconProtected,
  IconSignOut,
  IconSuccess,
} from "../../icons";
import { allows, canDeleteSite, clusterPlace, sessionAccess, type Access } from "../../access";
import { peerOriginOf, type Candidate } from "../../cluster-types";
import { heldRequestID, sentence } from "../../labels";
import type { API, Data, Host, Permission, Session, Site } from "../../types";
import { ConfirmModal, InlineAlert, NexBrandMark, type RouteId } from "..";
import { HexPulseBackground } from "../HexPulseBackground";
import { JoinChecksTable } from "./hosts/JoinChecksTable";

export type ManagementDialogKind =
  | "site"
  | "enroll"
  | "reenroll"
  | "revoke"
  | "remove"
  | "move"
  | "remove-cluster"
  | "delete-site";

type HostProbe = {
  address: string;
  fingerprint: string;
  subject: string;
  not_after: string;
};

type HostAdded = {
  host_id: string;
  cluster_id: string;
};

type HostRetry = {
  message: string;
  hostError: string;
};

type EnrollmentToken = {
  token: string;
  expires_at: string;
};

type EnrollError = Error & {
  status?: number;
  host_id?: string;
  site_name?: string;
  hostname?: string;
  retryable?: boolean;
  host_error?: string;
};

const formatDate = (iso: string | null | undefined) => formatDateBase(iso, "Never");

function countLabel(n: number, noun: string): string {
  return `${n} ${noun}${n === 1 ? "" : "s"}`;
}

function formatScope(scope: Session["access"][number]["scope"]): string {
  if (scope.global) return "Global";
  if (scope.cluster_id) return `Cluster ${scope.cluster_id}`;
  if (scope.site_id) return `Site ${scope.site_id}`;
  return "Scoped";
}

export function ConnectingView({
  message = "Connecting to Nex Controller…",
}: {
  message?: string;
}) {
  return (
    <Box
      component="main"
      style={{
        minHeight: "100vh",
        width: "100%",
        backgroundColor: "var(--nex-canvas)",
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        padding: "24px 16px",
      }}
    >
      <Stack align="center" gap="md" w="100%" maw={400}>
        <Group gap="sm" align="center">
          <NexBrandMark size={36} inverted />
          <Title order={1} fw={700} fz="lg">
            Nex Controller
          </Title>
        </Group>

        <Card className="nex-card" w="100%" p="lg">
          <Group gap="sm" align="center" justify="center" wrap="nowrap">
            <Loader size="sm" />
            <Text size="sm" role="status">
              {message}
            </Text>
          </Group>
        </Card>
      </Stack>
    </Box>
  );
}

export function LoginView({
  demo,
  busy,
  error,
  onSignIn,
}: {
  demo: boolean;
  busy: boolean;
  error: string;
  onSignIn: (username: string, password: string) => Promise<void>;
}) {
  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    const username = String(values.get("username") ?? "");
    const password = String(values.get("password") ?? "");
    void onSignIn(username, password);
  };

  return (
    <Box
      component="main"
      style={{
        minHeight: "100vh",
        width: "100%",
        backgroundColor: "var(--nex-canvas)",
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        padding: "28px 16px",
        position: "relative",
        overflow: "hidden",
      }}
    >
      <HexPulseBackground />
      <Stack align="center" gap="lg" w="100%" maw={420} style={{ position: "relative" }}>
        <Stack align="center" gap={6}>
          <NexBrandMark size={64} inverted />
          <Title order={1} fz="xl" ta="center" mt={4}>
            {demo ? "Explore the Nex demo" : "Connect to Nex Controller"}
          </Title>
          <Text size="sm" c="dimmed" ta="center">
            {demo
              ? "Browse fictional sites, clusters and hosts. This demo is read-only."
              : "Sign in to manage your sites, clusters and hosts."}
          </Text>
        </Stack>

        <Card className="nex-card" w="100%" p="xl">
          <Stack gap="md">
            {demo && (
              <Paper
                component="aside"
                aria-label="Demo login credentials"
                p="sm"
                radius="md"
                className="nex-subtle-box"
              >
                <Stack gap={6}>
                  <Group gap="xs" align="center">
                    <IconInformation size={15} aria-hidden="true" />
                    <Text size="xs" fw={600}>
                      Sign in with these demo credentials
                    </Text>
                  </Group>
                  <Group gap="lg" wrap="wrap">
                    <Group gap={6}>
                      <Text size="xs" c="dimmed">
                        Username
                      </Text>
                      <Code fz="xs">demo</Code>
                    </Group>
                    <Group gap={6}>
                      <Text size="xs" c="dimmed">
                        Password
                      </Text>
                      <Code fz="xs">demo</Code>
                    </Group>
                  </Group>
                </Stack>
              </Paper>
            )}

            {error && (
              <InlineAlert tone="error">{error}</InlineAlert>
            )}

            <form onSubmit={handleSubmit}>
              <Stack gap="md">
                <TextInput
                  label="Username"
                  name="username"
                  autoComplete="username"
                  required
                  autoFocus
                  disabled={busy}
                />

                <PasswordInput
                  label="Password"
                  aria-label="Password"
                  name="password"
                  autoComplete="current-password"
                  required
                  disabled={busy}
                />

                <Button type="submit" fullWidth loading={busy} mt={4}>
                  {busy ? "Signing in…" : "Sign in"}
                </Button>
              </Stack>
            </form>

            <Text size="xs" c="dimmed" ta="center">
              {demo
                ? "No registration needed. Use demo for both fields above."
                : "Use the account provided by your Controller administrator."}
            </Text>
          </Stack>
        </Card>

        <Group component="footer" gap="sm" justify="center">
          <Anchor
            href="https://github.com/nexvirtualization/nex"
            target="_blank"
            rel="noopener noreferrer"
            size="xs"
            c="dimmed"
          >
            Source code
          </Anchor>
          <Text size="xs" c="dimmed">
            Nex Controller · AGPL-3.0-only
          </Text>
        </Group>
      </Stack>
    </Box>
  );
}

export function AccountSessionModal({
  opened,
  onClose,
  session,
  permissions,
  busy,
  onSignOut,
  onNavigateSettings,
}: {
  opened: boolean;
  onClose: () => void;
  session: Session;
  permissions: Permission[];
  busy: boolean;
  onSignOut: () => void;
  onNavigateSettings: (section: string) => void;
}) {
  const permissionLabels = useMemo(
    () => new Map(permissions.map((perm) => [perm.id, perm.label])),
    [permissions],
  );

  const uniquePermissions = useMemo(() => {
    const ids = new Set<string>();
    for (const entry of session.access) {
      for (const perm of entry.permissions) ids.add(perm);
    }
    return Array.from(ids);
  }, [session.access]);

  return (
    <Modal
      opened={opened}
      onClose={busy ? () => {} : onClose}
      title="Account & session"
      centered
      radius="md"
      closeOnClickOutside={!busy}
      closeOnEscape={!busy}
      withCloseButton={!busy}
    >
      <Stack gap="md">
        <Paper p="md" radius="md" className="nex-subtle-box">
          <Group justify="space-between" align="center" wrap="nowrap">
            <Group gap="sm" align="center" wrap="nowrap">
              <IconAccount size={38} aria-hidden="true" />
              <Stack gap={2}>
                <Text fw={600} size="sm">
                  {session.username}
                </Text>
                <Text size="xs" c="dimmed">
                  {session.credential === "token"
                    ? "Authenticated with API token"
                    : "Authenticated with browser session"}
                </Text>
              </Stack>
            </Group>
            <Badge variant="light" color="gray" tt="uppercase">
              {session.credential}
            </Badge>
          </Group>
        </Paper>

        <Stack gap="xs">
          <Group justify="space-between" align="center">
            <Group gap={6} align="center">
              {session.full_access ? (
                <IconProtected size={16} aria-hidden="true" />
              ) : (
                <IconNoPermission size={16} aria-hidden="true" />
              )}
              <Text size="sm" fw={600}>
                Access level
              </Text>
            </Group>
            {session.full_access ? (
              <Badge color="nexBlue" variant="light">
                Full access
              </Badge>
            ) : (
              <Badge color="gray" variant="light">
                {countLabel(session.access.length, "grant")} ·{" "}
                {countLabel(uniquePermissions.length, "permission")}
              </Badge>
            )}
          </Group>

          {session.full_access ? (
            <Text size="xs" c="dimmed">
              This account can manage all sites, clusters, hosts, workloads, and
              Controller settings.
            </Text>
          ) : session.access.length === 0 ? (
            <Text size="xs" c="dimmed">
              This account has no active permission grants on this Controller.
            </Text>
          ) : (
            <Stack gap={6}>
              {session.access.slice(0, 6).map((entry, idx) => (
                <Paper
                  key={`${formatScope(entry.scope)}-${idx}`}
                  p="xs"
                  radius="sm"
                  className="nex-subtle-box"
                >
                  <Group justify="space-between" align="flex-start" gap="xs">
                    <Text size="xs" fw={600}>
                      {formatScope(entry.scope)}
                    </Text>
                    <Text size="xs" c="dimmed">
                      {countLabel(entry.permissions.length, "permission")}
                    </Text>
                  </Group>
                  {entry.permissions.length > 0 && (
                    <Text size="xs" c="dimmed" mt={4}>
                      {entry.permissions
                        .slice(0, 5)
                        .map((id) => permissionLabels.get(id) ?? id)
                        .join(", ")}
                      {entry.permissions.length > 5
                        ? ` +${entry.permissions.length - 5} more`
                        : ""}
                    </Text>
                  )}
                </Paper>
              ))}
              {session.access.length > 6 && (
                <Text size="xs" c="dimmed">
                  +{session.access.length - 6} additional grants
                </Text>
              )}
            </Stack>
          )}
        </Stack>

        <Divider />

        <Group justify="space-between" gap="sm" wrap="wrap">
          {allows(sessionAccess(session), "api.tokens") ? (
            <Button
              type="button"
              variant="light"
              leftSection={<IconKey size={15} aria-hidden="true" />}
              disabled={busy}
              onClick={() => {
                onClose();
                onNavigateSettings("tokens");
              }}
            >
              API tokens
            </Button>
          ) : (
            <Box />
          )}
          <Button
            type="button"
            color="red"
            variant="light"
            leftSection={<IconSignOut size={15} aria-hidden="true" />}
            loading={busy}
            onClick={onSignOut}
          >
            Sign out
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}

function EnrollmentInstructions({ host }: { host?: Host }) {
  const origin =
    typeof location !== "undefined" ? location.origin : "https://controller.example";
  const enrollCmd = `nex-core-agent enroll --controller ${origin} \\\n  --ca-file /etc/nex/controller-ca.pem \\\n  --token-file /root/enrollment-token \\\n  --state-dir /var/lib/nex/agent${host ? ` \\\n  --replace-host ${host.id}` : ""}`;

  return (
    <Stack gap="xs">
      <Group justify="space-between" align="center">
        <Group gap={6}>
          <IconHosts size={15} aria-hidden="true" />
          <Text size="sm" fw={600}>
            On the selected host
          </Text>
        </Group>
        <CopyButton value={enrollCmd} timeout={1800}>
          {({ copied, copy }) => (
            <Tooltip label={copied ? "Copied" : "Copy command"} withArrow>
              <Button
                type="button"
                size="compact-xs"
                variant="subtle"
                color={copied ? "teal" : "gray"}
                leftSection={
                  copied ? <IconSuccess size={14} aria-hidden="true" /> : <IconCopy size={14} aria-hidden="true" />
                }
                onClick={copy}
              >
                {copied ? "Copied" : "Copy"}
              </Button>
            </Tooltip>
          )}
        </CopyButton>
      </Group>

      <Text size="xs" c="dimmed">
        Install the Nex Core agent and securely copy the controller CA
        certificate to <Code fz="xs">/etc/nex/controller-ca.pem</Code>. Save the
        token in a root-readable file at{" "}
        <Code fz="xs">/root/enrollment-token</Code>, then run:
      </Text>

      <Code block fz="xs" style={{ overflowX: "auto" }}>
        {enrollCmd}
      </Code>

      <Text size="xs" c="dimmed">
        Start the agent service to report inventory. Remove the token file after
        successful enrollment.
      </Text>

      <Text size="xs" c="dimmed">
        Do not paste tokens into shell command arguments or disable TLS
        verification. To rotate this host’s certificate, run{" "}
        <Code fz="xs">
          nex-core-agent rotate --state-dir /var/lib/nex/agent
        </Code>{" "}
        on the host.
      </Text>
    </Stack>
  );
}

// The host part of a probed "host:port" (or "[v6]:port") address, as a peer address default.
function addressHost(address: string) {
  return /^\[(.+)\]:\d+$/.exec(address)?.[1] ?? /^([^:]+):\d+$/.exec(address)?.[1] ?? "";
}

// After a host enrolls as its own cluster, waits for its first report, shows Nex Core's join
// checks (refreshed until the join is sent) and submits the join. The joining host carries out
// the join itself.
function JoinAfterEnroll({
  api,
  busy,
  onAction,
  clusterID,
  clusterName,
  hostID,
  probedAddress,
  accepted,
  onAccepted,
  onClose,
  onOpenCluster,
}: {
  api: API;
  busy: boolean;
  onAction: (run: () => Promise<void>) => Promise<void>;
  clusterID: string;
  clusterName: string;
  hostID: string;
  probedAddress: string;
  accepted: boolean;
  onAccepted: () => void;
  onClose: () => void;
  onOpenCluster: () => void;
}) {
  const apiRef = useRef(api);
  apiRef.current = api;
  const held = useRef({ id: "", signature: "" });
  const [candidate, setCandidate] = useState<Candidate | null>(null);
  const [lookError, setLookError] = useState("");
  const [peerAddress, setPeerAddress] = useState<string | null>(null);

  useEffect(() => {
    if (accepted) return;
    let stopped = false;
    let timer = 0;
    const look = async () => {
      try {
        const res = await apiRef.current<{ candidates?: Candidate[] }>(
          `clusters/${encodeURIComponent(clusterID)}/join-candidates`,
        );
        if (stopped) return;
        setLookError("");
        setCandidate(res.candidates?.find((c) => c.host_id === hostID) ?? null);
      } catch (err) {
        if (!stopped) setLookError(err instanceof Error ? err.message : String(err));
      }
      if (!stopped) timer = window.setTimeout(look, 3000);
    };
    void look();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [accepted, clusterID, hostID]);

  // Until the operator edits it, the address follows what the host reports.
  const address = peerAddress ?? (candidate?.peer_address || addressHost(probedAddress));
  const peer = peerOriginOf(address, candidate?.peer_port ?? 0);
  const reported = candidate?.connection === "fresh";
  const hostName = candidate?.name || "The host";

  const join = (event: FormEvent) => {
    event.preventDefault();
    if (!candidate?.eligible || peer.error) return;
    void onAction(async () => {
      const request_id = heldRequestID(held.current, `${clusterID}\n${hostID}\n${peer.origin}`);
      try {
        await apiRef.current(`clusters/${encodeURIComponent(clusterID)}/members`, "POST", {
          request_id,
          host_id: hostID,
          peer_origin: peer.origin,
        });
      } catch (err) {
        throw new Error(
          `${err instanceof Error ? err.message : String(err)} Submitting again is safe; it never starts a second join.`,
        );
      }
      held.current = { id: "", signature: "" };
      onAccepted();
    });
  };

  if (accepted) {
    return (
      <Stack gap="md">
        <InlineAlert tone="ok" role="status" title="Join started">
          {hostName} is joining {clusterName}. It does the join itself; follow
          its progress on the cluster's Members tab.
        </InlineAlert>
        <Group justify="flex-end" gap="sm">
          <Button type="button" variant="default" onClick={onClose}>
            Close
          </Button>
          <Button
            type="button"
            rightSection={<IconArrowRight size={15} aria-hidden="true" />}
            onClick={onOpenCluster}
          >
            Open {clusterName}
          </Button>
        </Group>
      </Stack>
    );
  }

  if (!candidate || !reported) {
    return (
      <Stack gap="sm">
        <Group gap="sm" wrap="nowrap">
          <Loader size="sm" color="nexBlue" />
          <Text size="sm">Host added. Waiting for its first report…</Text>
        </Group>
        <Text size="xs" c="dimmed">
          This usually takes under a minute. If you close this window, the host
          stays in its own cluster; join it later from {clusterName}'s Cluster
          settings → Members.
        </Text>
        {lookError && (
          <InlineAlert tone="warn">
            {sentence(lookError)} Still trying.
          </InlineAlert>
        )}
        <Group justify="flex-end">
          <Button type="button" variant="default" onClick={onClose}>
            Close
          </Button>
        </Group>
      </Stack>
    );
  }

  return (
    <form onSubmit={join}>
      <Stack gap="sm">
        <Text size="sm">
          {hostName} reported in. Nex Core checked it against {clusterName}:
        </Text>
        {(candidate.rows || []).length > 0 && <JoinChecksTable rows={candidate.rows!} />}
        {candidate.eligible ? (
          <TextInput
            label="Address the cluster master uses to reach it"
            description="Enter the IP address or hostname only. Change it if the cluster uses a separate network."
            value={address}
            onChange={(event) => setPeerAddress(event.currentTarget.value)}
            error={address.trim() && peer.error ? peer.error : undefined}
            disabled={busy}
            required
          />
        ) : (
          <InlineAlert tone="warn">
            Nex Core refuses this join for now. These checks refresh every few
            seconds; fix the problem above, or close this window and join the
            host later from {clusterName}'s Cluster settings → Members.
          </InlineAlert>
        )}
        <Group justify="flex-end" gap="sm">
          <Button type="button" variant="default" onClick={onClose} disabled={busy}>
            {candidate.eligible ? "Not now" : "Close"}
          </Button>
          {candidate.eligible && (
            <Button type="submit" loading={busy} disabled={Boolean(peer.error)}>
              Join {clusterName}
            </Button>
          )}
        </Group>
      </Stack>
    </form>
  );
}

export function ManagementModals({
  form,
  targetID,
  data,
  access,
  api,
  busy,
  loading,
  unavailable,
  actionError,
  onAction,
  onClose,
  onReload,
  onNotice,
  onNavigate,
}: {
  form: ManagementDialogKind | null;
  targetID: string;
  data: Data;
  access: Access;
  api: API;
  busy: boolean;
  loading: boolean;
  unavailable: boolean;
  actionError: string;
  onAction: (run: () => Promise<void>) => Promise<void>;
  onClose: () => void;
  onReload: () => Promise<void>;
  onNotice: (text: string, opID?: string) => void;
  onNavigate: (route: RouteId, params?: Record<string, string>) => void;
}) {
  const [siteName, setSiteName] = useState("");
  const [moveSiteID, setMoveSiteID] = useState("");
  const [selectedEnrollSiteID, setSelectedEnrollSiteID] = useState("");
  const [hostAddr, setHostAddr] = useState("");
  const [hostPassword, setHostPassword] = useState("");
  const [hostControllerURL, setHostControllerURL] = useState(() =>
    typeof location !== "undefined" ? location.origin : "",
  );
  const [hostProbe, setHostProbe] = useState<HostProbe | null>(null);
  const [hostAdded, setHostAdded] = useState<HostAdded | null>(null);
  const [hostRetry, setHostRetry] = useState<HostRetry | null>(null);
  const [retryDetailsOpen, setRetryDetailsOpen] = useState(false);
  const [token, setToken] = useState<EnrollmentToken | null>(null);
  const [placement, setPlacement] = useState<"" | "new" | "join">("");
  const [joinTarget, setJoinTarget] = useState<{ id: string; name: string } | null>(null);
  const [placementChosen, setPlacementChosen] = useState(false);
  const [joinAccepted, setJoinAccepted] = useState(false);
  const hostAddressRef = useRef<HTMLInputElement>(null);

  // Move focus to the first field when Next replaces the cluster choice.
  useEffect(() => {
    if (placementChosen) hostAddressRef.current?.focus();
  }, [placementChosen]);

  const resetLocalState = () => {
    setSiteName("");
    setMoveSiteID("");
    setSelectedEnrollSiteID("");
    setHostAddr("");
    setHostPassword("");
    setHostControllerURL(
      typeof location !== "undefined" ? location.origin : "",
    );
    setHostProbe(null);
    setHostAdded(null);
    setHostRetry(null);
    setRetryDetailsOpen(false);
    setToken(null);
    setPlacement("");
    setJoinTarget(null);
    setPlacementChosen(false);
    setJoinAccepted(false);
  };

  useEffect(() => {
    resetLocalState();
  }, [form, targetID]);

  const handleClose = () => {
    if (busy) return;
    resetLocalState();
    onClose();
  };

  const target =
    form === "reenroll" || form === "revoke" || form === "remove"
      ? data.hosts.find((h) => h.id === targetID)
      : undefined;
  const moveTarget =
    form === "move"
      ? data.clusters.find((c) => c.id === targetID)
      : undefined;
  const removeCluster =
    form === "remove-cluster"
      ? data.clusters.find((c) => c.id === targetID)
      : undefined;
  const removeSite =
    form === "delete-site"
      ? data.sites.find((s) => s.id === targetID)
      : undefined;

  const enrollable = (s: { id: string }) =>
    allows(access, "host.enroll", { site_id: s.id });
  const enrollableSites = useMemo(
    () => data.sites.filter(enrollable),
    [data.sites, access],
  );

  const effectiveEnrollSiteID =
    targetID ||
    selectedEnrollSiteID ||
    (enrollableSites.length === 1 ? enrollableSites[0].id : "");

  const enrollSite = target
    ? data.sites.find(
        (s) =>
          s.id ===
          data.clusters.find((c) => c.id === target.cluster_id)?.site_id,
      )
    : form === "enroll"
      ? data.sites.find(
          (s) => s.id === effectiveEnrollSiteID && enrollable(s),
        )
      : undefined;

  const targetHostSharesCluster = Boolean(
    target &&
      data.hosts.some(
        (h) => h.id !== target.id && h.cluster_id === target.cluster_id,
      ),
  );

  const removeGone =
    (form === "remove-cluster" && !removeCluster) ||
    (form === "delete-site" && !removeSite);
  const hostTargetGone =
    (form === "reenroll" || form === "revoke" || form === "remove") && !target;
  const moveTargetGone = form === "move" && !moveTarget;
  const enrollTargetSiteGone =
    form === "enroll" &&
    Boolean(targetID) &&
    !hostAdded &&
    !data.sites.some((s) => s.id === targetID);

  // Gracefully close with notice if the target disappears during background polling.
  useEffect(() => {
    if (!form || busy) return;
    if (removeGone) {
      resetLocalState();
      onClose();
      onNotice(
        `The ${form === "remove-cluster" ? "cluster" : "site"} is already gone from this Controller. Nothing was removed.`,
      );
      return;
    }
    if (hostTargetGone && !hostAdded) {
      resetLocalState();
      onClose();
      onNotice("The selected host is already gone from this Controller.");
      return;
    }
    if (moveTargetGone) {
      resetLocalState();
      onClose();
      onNotice("The selected cluster is already gone from this Controller.");
      return;
    }
    if (enrollTargetSiteGone) {
      resetLocalState();
      onClose();
      onNotice("The selected site is already gone from this Controller.");
    }
  }, [
    form,
    busy,
    removeGone,
    hostTargetGone,
    moveTargetGone,
    enrollTargetSiteGone,
    hostAdded,
    onClose,
    onNotice,
  ]);

  if (!form) return null;

  // Permission and precondition checks matching Controller RBAC rules.
  if (form === "site") {
    if (!allows(access, "site.manage", {})) return null;
    const submitSite = (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      const trimmed = siteName.trim();
      if (!trimmed) return;
      void onAction(async () => {
        const result = await api<Site>("sites", "POST", { name: trimmed });
        await onReload();
        resetLocalState();
        onClose();
        onNavigate("settings", { section: "sites" });
        onNotice(`Site ${result.name} created.`);
      });
    };

    return (
      <Modal
        opened
        onClose={handleClose}
        title="Create a site"
        centered
        radius="md"
        closeOnClickOutside={!busy}
        closeOnEscape={!busy}
        withCloseButton={!busy}
      >
        <form onSubmit={submitSite}>
          <Stack gap="md">
            {actionError && (
              <InlineAlert tone="error">{actionError}</InlineAlert>
            )}
            <TextInput
              label="Site name"
              name="name"
              value={siteName}
              onChange={(event) => setSiteName(event.currentTarget.value)}
              placeholder="e.g. Sydney"
              maxLength={100}
              required
              disabled={busy}
              data-autofocus
            />
            <Text size="xs" c="dimmed">
              A site groups clusters by location or purpose.
            </Text>
            <Group justify="flex-end" gap="sm" mt={4}>
              <Button
                type="button"
                variant="default"
                onClick={handleClose}
                disabled={busy}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                loading={busy}
                disabled={!siteName.trim()}
              >
                {busy ? "Creating…" : "Create site"}
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    );
  }

  const removedClusters = removeCluster
    ? [removeCluster]
    : removeSite
      ? data.clusters.filter((c) => c.site_id === removeSite.id)
      : [];
  const removedHosts = data.hosts.filter((h) =>
    removedClusters.some((c) => c.id === h.cluster_id),
  );
  const removedMasters = removedClusters.flatMap(
    (c) => data.hosts.find((h) => h.id === c.master_host_id)?.hostname ?? [],
  );
  const removedMembers = removedClusters.some(
    (c) => removedHosts.filter((h) => h.cluster_id === c.id).length > 1,
  );
  const masterNames = removedMasters.length
    ? `${removedMasters.length === 1 ? "Master" : "Masters"}: ${removedMasters.join(", ")}. `
    : "";
  const bringBack = `${masterNames}To bring ${removeCluster ? "it" : "a cluster"} back, add ${removeCluster ? "the" : "its"} master again with Add host${removedMembers ? ", then add each other member again with Add host" : ""}.`;

  if (form === "delete-site") {
    if (!removeSite || !canDeleteSite(access, removeSite.id))
      return null;

    return (
      <ConfirmModal
        opened
        onClose={handleClose}
        title={`Delete site ${removeSite.name} from this Controller?`}
        targetName={removeSite.name}
        targetNoun="site"
        confirmLabel={busy ? "Deleting…" : "Delete site"}
        busy={busy}
        disabled={loading || unavailable}
        error={actionError}
        onConfirm={() =>
          onAction(async () => {
            if (loading || unavailable) return;
            await api(`sites/${encodeURIComponent(removeSite.id)}`, "DELETE");
            resetLocalState();
            onClose();
            onNavigate("overview");
            await onReload();
            onNotice(
              `Site ${removeSite.name} deleted from this Controller.`,
            );
          })
        }
      >
        <Stack gap="xs">
          {(loading || unavailable) && (
            <InlineAlert tone="warn" role="alert">
              Inventory is unavailable or out of date. Wait for a successful
              refresh before removing this site.
            </InlineAlert>
          )}
          <Text size="sm" c="dimmed">
            {removedClusters.length === 0
              ? "This Controller forgets the site and its enrollment tokens."
              : `This Controller forgets the site, its enrollment tokens, its ${countLabel(removedClusters.length, "cluster")} and ${countLabel(removedHosts.length, "host")}, and their tasks and host certificates, so a forgotten host can no longer report here. Nothing on the hosts changes: their VMs keep running, and each cluster's members and settings stay on its master.`}
          </Text>
          {removedClusters.length > 0 && (
            <Text size="sm" c="dimmed">
              {bringBack}
            </Text>
          )}
        </Stack>
      </ConfirmModal>
    );
  }

  if (form === "remove-cluster") {
    if (
      !removeCluster ||
      !allows(access, "cluster.delete", clusterPlace(data, removeCluster.id))
    )
      return null;

    return (
      <ConfirmModal
        opened
        onClose={handleClose}
        title={`Remove ${removeCluster.name} from this Controller?`}
        targetName={removeCluster.name}
        targetNoun="cluster"
        confirmLabel={busy ? "Removing…" : "Remove cluster"}
        busy={busy}
        disabled={loading || unavailable}
        error={actionError}
        onConfirm={() =>
          onAction(async () => {
            if (loading || unavailable) return;
            await api(
              `clusters/${encodeURIComponent(removeCluster.id)}`,
              "DELETE",
            );
            resetLocalState();
            onClose();
            onNavigate("overview");
            await onReload();
            onNotice(
              `Cluster ${removeCluster.name} removed from this Controller.`,
            );
          })
        }
      >
        <Stack gap="xs">
          {(loading || unavailable) && (
            <InlineAlert tone="warn" role="alert">
              Inventory is unavailable or out of date. Wait for a successful
              refresh before removing this cluster.
            </InlineAlert>
          )}
          <Text size="sm" c="dimmed">
            This Controller forgets the cluster, its{" "}
            {removedHosts.length === 1
              ? "host"
              : `${removedHosts.length} hosts`}
            , its tasks and its host certificates, so a forgotten host can no
            longer report here. Nothing on the hosts changes: their VMs keep
            running, and the cluster&apos;s members and settings stay on its
            master.
          </Text>
          <Text size="sm" c="dimmed">
            {bringBack}
          </Text>
        </Stack>
      </ConfirmModal>
    );
  }

  if (form === "move") {
    if (
      !moveTarget ||
      !allows(access, "cluster.configure", clusterPlace(data, moveTarget.id))
    )
      return null;

    const destinationSites = data.sites
      .filter(
        (s) =>
          s.id !== moveTarget.site_id &&
          allows(access, "cluster.configure", { site_id: s.id }),
      )
      .map((s) => ({ value: s.id, label: s.name }));

    const submitMove = (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (!moveSiteID) return;
      void onAction(async () => {
        await api(`clusters/${encodeURIComponent(moveTarget.id)}/site`, "POST", {
          site_id: moveSiteID,
        });
        resetLocalState();
        onClose();
        await onReload();
        onNotice(`Cluster ${moveTarget.name} moved with all its hosts.`);
      });
    };

    return (
      <Modal
        opened
        onClose={handleClose}
        title={`Move ${moveTarget.name} to another site`}
        centered
        radius="md"
        closeOnClickOutside={!busy}
        closeOnEscape={!busy}
        withCloseButton={!busy}
      >
        <form onSubmit={submitMove}>
          <Stack gap="md">
            {actionError && (
              <InlineAlert tone="error">{actionError}</InlineAlert>
            )}
            <Select
              label="Destination site"
              placeholder="Choose a site"
              data={destinationSites}
              value={moveSiteID || null}
              onChange={(value) => setMoveSiteID(value ?? "")}
              required
              disabled={busy || destinationSites.length === 0}
              nothingFoundMessage="No other sites available"
            />
            <Text size="xs" c="dimmed">
              The cluster and all its hosts move together. Nothing on the hosts
              changes.
            </Text>
            <Group justify="flex-end" gap="sm" mt={4}>
              <Button
                type="button"
                variant="default"
                onClick={handleClose}
                disabled={busy}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                loading={busy}
                disabled={!moveSiteID}
              >
                {busy ? "Moving…" : "Move cluster"}
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    );
  }

  if (form === "revoke") {
    if (
      !target ||
      target.revoked ||
      !allows(access, "host.remove", clusterPlace(data, target.cluster_id))
    )
      return null;

    return (
      <ConfirmModal
        opened
        onClose={handleClose}
        title={`Revoke access for ${target.hostname}?`}
        description="This blocks the agent from reporting to this controller. Running VMs and local recovery remain available. Re-enrollment will require a new token for this host."
        targetName={target.hostname}
        targetNoun="host"
        confirmLabel={busy ? "Revoking…" : "Confirm revoke access"}
        busy={busy}
        error={actionError}
        onConfirm={() =>
          onAction(async () => {
            await api(`hosts/${encodeURIComponent(target.id)}/revoke`, "POST", {});
            resetLocalState();
            onClose();
            await onReload();
            onNotice(
              "Host access revoked. Running workloads have not been stopped.",
            );
          })
        }
      />
    );
  }

  if (form === "remove") {
    if (
      !target ||
      !target.revoked ||
      targetHostSharesCluster ||
      !allows(access, "host.remove", clusterPlace(data, target.cluster_id))
    )
      return null;

    return (
      <ConfirmModal
        opened
        onClose={handleClose}
        title={`Remove ${target.hostname}?`}
        description="This Controller forgets the host and its cluster. Nothing on the host changes: its VMs keep running and its cluster settings stay on it, so adding it again, in this site or another, brings them back. A host that shares a cluster must be ejected from the cluster first."
        targetName={target.hostname}
        targetNoun="host"
        confirmLabel={busy ? "Removing…" : "Remove host"}
        busy={busy}
        error={actionError}
        onConfirm={() =>
          onAction(async () => {
            await api(`hosts/${encodeURIComponent(target.id)}`, "DELETE");
            resetLocalState();
            onClose();
            onNavigate("overview");
            await onReload();
            onNotice(
              "Host removed. Add it again from any site to bring it back.",
            );
          })
        }
      />
    );
  }

  // "enroll" or "reenroll"
  if (form === "reenroll") {
    if (
      !target ||
      (!target.revoked && !hostAdded) ||
      !allows(access, "host.enroll", clusterPlace(data, target.cluster_id))
    )
      return null;
  } else {
    const canEnroll = targetID
      ? Boolean(enrollSite) && allows(access, "host.enroll", { site_id: targetID })
      : enrollableSites.length > 0;
    if (!canEnroll && !hostAdded) return null;
  }

  // A new host either starts its own cluster or joins one already in the site. Re-enrolling
  // keeps the host's cluster, so it skips the question.
  const siteClusters = enrollSite
    ? data.clusters.filter((c) => c.site_id === enrollSite.id)
    : [];
  // The new host lands in a cluster that does not exist yet, so joining needs membership rights
  // across the whole site; the join itself is checked for both clusters.
  const canJoin =
    Boolean(enrollSite) &&
    allows(access, "cluster.membership", { site_id: enrollSite?.id });
  const askSite = !target && !targetID;
  const offerChoice =
    !target && !hostProbe && !hostAdded && (askSite || siteClusters.length > 0);
  const choosing = offerChoice && !placementChosen;
  const joinCluster = placement === "join" ? joinTarget : null;
  const steps = [
    ...(offerChoice || placementChosen ? ["Cluster"] : []),
    "Connect",
    "Confirm certificate",
    ...(joinCluster ? ["Join"] : []),
  ];
  const joined = Boolean(hostAdded && hostAdded.cluster_id === joinCluster?.id);
  const activeStep = choosing
    ? 0
    : hostAdded
      ? joinCluster && !joined && !joinAccepted
        ? steps.indexOf("Join")
        : steps.length
      : steps.indexOf(hostProbe ? "Confirm certificate" : "Connect");
  const modalTitle = target
    ? `Re-enroll ${target.hostname}`
    : `Add host to ${enrollSite?.name ?? "a site"}`;

  const submitProbe = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!enrollSite) return;
    void onAction(async () => {
      setHostRetry(null);
      setRetryDetailsOpen(false);
      setHostProbe(
        await api<HostProbe>("hosts/probe", "POST", {
          address: hostAddr.trim(),
        }),
      );
    });
  };

  const confirmAddHost = () => {
    if (!hostProbe || !enrollSite) return;
    void onAction(async () => {
      setHostRetry(null);
      setRetryDetailsOpen(false);
      const added = await api<HostAdded>(
        `sites/${encodeURIComponent(enrollSite.id)}/hosts`,
        "POST",
        {
          address: hostProbe.address,
          fingerprint: hostProbe.fingerprint,
          root_password: hostPassword,
          controller_url: hostControllerURL,
          ...(target ? { host_id: target.id } : {}),
        },
      ).catch((e: EnrollError) => {
        const capitalized = e.message.charAt(0).toUpperCase() + e.message.slice(1);
        if (e.status === 409 && e.retryable) {
          setHostRetry({
            message: sentence(capitalized),
            hostError: e.host_error || "",
          });
          return null;
        }
        if (
          e.status === 409 &&
          e.host_id &&
          e.site_name &&
          e.site_name !== enrollSite.name
        ) {
          throw new Error(
            `${sentence(capitalized)} Host ${e.hostname || e.host_id} is already in site ${e.site_name}. To bring it here, open its cluster's settings in that site and use Move to site.`,
          );
        }
        if (e.status === 409 && e.host_id) {
          throw new Error(
            `${sentence(capitalized)} Host ${e.host_id} still trusts a Controller at this address. Use Re-enroll host on that host, or check the Controller address.`,
          );
        }
        throw e;
      });
      if (!added) return;
      setHostPassword("");
      setHostAdded(added);
      await onReload();
    });
  };

  const generateToken = () => {
    if (!enrollSite) return;
    void onAction(async () => {
      setToken(
        await api<EnrollmentToken>("enrollment-tokens", "POST", {
          site_id: enrollSite.id,
          ...(target ? { host_id: target.id } : {}),
        }),
      );
    });
  };

  const enrolledClusterName = hostAdded
    ? data.clusters.find((c) => c.id === hostAdded.cluster_id)?.name ||
      hostAdded.cluster_id
    : "";

  return (
    <Modal
      opened
      onClose={handleClose}
      title={
        <Group gap="xs" align="center">
          <IconAddHost size={18} aria-hidden="true" />
          <Text fw={600} size="md">
            {modalTitle}
          </Text>
        </Group>
      }
      size="lg"
      centered
      radius="md"
      closeOnClickOutside={!busy}
      closeOnEscape={!busy}
      withCloseButton={!busy}
    >
      <Stack gap="md">
        <Stepper active={activeStep} size="sm" allowNextStepsSelect={false}>
          {steps.map((label) => (
            <Stepper.Step key={label} label={label} />
          ))}
        </Stepper>

        {actionError && (
          <InlineAlert tone="error">{actionError}</InlineAlert>
        )}

        {choosing ? (
          <Stack gap="md">
            {askSite && (
              <Select
                label="Site"
                placeholder="Choose a site"
                data={enrollableSites.map((s) => ({ value: s.id, label: s.name }))}
                value={effectiveEnrollSiteID || null}
                onChange={(value) => {
                  setSelectedEnrollSiteID(value ?? "");
                  setPlacement("");
                  setJoinTarget(null);
                }}
                required
                disabled={enrollableSites.length === 0}
              />
            )}
            {enrollSite && siteClusters.length === 0 && (
              <Text size="sm" c="dimmed">
                This is the first host in {enrollSite.name}. It starts the
                site's first cluster, named after the host.
              </Text>
            )}
            {siteClusters.length > 0 && (
              <>
                <Radio.Group
                  label="Where should this host go?"
                  value={placement}
                  onChange={(value) => setPlacement(value as "new" | "join")}
                  classNames={{ label: "nex-placement-question" }}
                >
                  <SimpleGrid cols={{ base: 1, xs: 2 }} spacing="sm" mt="xs">
                    <Radio.Card value="new" radius="md" className="nex-placement-card">
                      <IconNewCluster size={24} aria-hidden="true" />
                      <Text fw={650}>Start a new cluster</Text>
                      <Text size="xs" c="dimmed">
                        The host runs on its own, as the master of a new cluster named after it. You can join it to another cluster later.
                      </Text>
                    </Radio.Card>
                    <Radio.Card value="join" radius="md" className="nex-placement-card" disabled={!canJoin}>
                      <IconCluster size={24} aria-hidden="true" />
                      <Text fw={650}>Join an existing cluster</Text>
                      <Text size="xs" c="dimmed">
                        {canJoin
                          ? "The host shares VMs, networks and storage with the other hosts in the cluster."
                          : "You need permission to change cluster members across this site."}
                      </Text>
                    </Radio.Card>
                  </SimpleGrid>
                </Radio.Group>
                {placement === "join" && (
                  <Radio.Group
                    label="Cluster to join"
                    value={joinTarget?.id ?? ""}
                    onChange={(id) =>
                      setJoinTarget({ id, name: siteClusters.find((c) => c.id === id)?.name ?? id })
                    }
                  >
                    <Stack gap={6} mt={6}>
                      {siteClusters.map((c) => {
                        const hosts = data.hosts.filter((h) => h.cluster_id === c.id && !h.revoked);
                        return (
                          <Radio.Card key={c.id} value={c.id} radius="md" p="sm" className="nex-placement-option">
                            <Group wrap="nowrap" gap="sm">
                              <Radio.Indicator />
                              <div>
                                <Text fw={600} size="sm">{c.name}</Text>
                                <Text size="xs" c="dimmed">
                                  {countLabel(hosts.length, "host")}
                                  {hosts.length > 0 && ` · ${hosts.map((h) => h.hostname).join(", ")}`}
                                </Text>
                              </div>
                            </Group>
                          </Radio.Card>
                        );
                      })}
                    </Stack>
                  </Radio.Group>
                )}
                <Text size="xs" c="dimmed">
                  A host that already belongs to a cluster keeps it.
                  Enrollment does not make local storage shared or enable high
                  availability.
                </Text>
              </>
            )}
            <Group justify="flex-end" gap="sm">
              <Button type="button" variant="default" onClick={handleClose}>
                Cancel
              </Button>
              <Button
                type="button"
                disabled={
                  !enrollSite ||
                  (siteClusters.length > 0 &&
                    !(placement === "new" || (placement === "join" && joinCluster)))
                }
                onClick={() => setPlacementChosen(true)}
              >
                Next
              </Button>
            </Group>
          </Stack>
        ) : hostAdded ? (
          joinCluster && !joined ? (
            <JoinAfterEnroll
              api={api}
              clusterID={joinCluster.id}
              clusterName={joinCluster.name}
              hostID={hostAdded.host_id}
              probedAddress={hostProbe?.address ?? ""}
              busy={busy}
              onAction={onAction}
              accepted={joinAccepted}
              onAccepted={() => setJoinAccepted(true)}
              onClose={handleClose}
              onOpenCluster={() => {
                handleClose();
                onNavigate("hosts", { cluster: joinCluster.id });
              }}
            />
          ) : (
            <Stack gap="md">
              <InlineAlert tone="ok" role="status" title="Host added">
                The host is in cluster {enrolledClusterName} and appears in the
                host list after its first report. Every cluster is listed in the
                cluster picker at the top of the page.
              </InlineAlert>
              <Group justify="flex-end" gap="sm">
                <Button type="button" variant="default" onClick={handleClose}>
                  Close
                </Button>
                <Button
                  type="button"
                  rightSection={<IconArrowRight size={15} aria-hidden="true" />}
                  onClick={() => {
                    handleClose();
                    onNavigate("hosts", { cluster: hostAdded.cluster_id });
                  }}
                >
                  Open {enrolledClusterName}
                </Button>
              </Group>
            </Stack>
          )
        ) : hostProbe ? (
          <Stack gap="md">
            <Paper
              radius="md"
              className="nex-subtle-box"
              style={{ overflow: "hidden" }}
            >
              <Table className="nex-table" variant="vertical">
                <Table.Tbody>
                  <Table.Tr>
                    <Table.Th w={170}>Address</Table.Th>
                    <Table.Td>
                      <Code fz="xs">{hostProbe.address}</Code>
                    </Table.Td>
                  </Table.Tr>
                  <Table.Tr>
                    <Table.Th>Certificate fingerprint</Table.Th>
                    <Table.Td>
                      <Code fz="xs" style={{ wordBreak: "break-all" }}>
                        {hostProbe.fingerprint}
                      </Code>
                    </Table.Td>
                  </Table.Tr>
                  <Table.Tr>
                    <Table.Th>Subject</Table.Th>
                    <Table.Td>{hostProbe.subject}</Table.Td>
                  </Table.Tr>
                  <Table.Tr>
                    <Table.Th>Expires</Table.Th>
                    <Table.Td>{formatDate(hostProbe.not_after)}</Table.Td>
                  </Table.Tr>
                  {!target && (
                    <Table.Tr>
                      <Table.Th>Cluster</Table.Th>
                      <Table.Td fw={600}>
                        {joinCluster ? `Join ${joinCluster.name}` : "New cluster, named after the host"}
                      </Table.Td>
                    </Table.Tr>
                  )}
                </Table.Tbody>
              </Table>
            </Paper>

            <Text size="xs" c="dimmed">
              Confirm this is the intended host before continuing.
            </Text>

            {hostRetry && (
              <InlineAlert tone="warn" role="status">
                <Stack gap="xs">
                  <Text size="sm">{hostRetry.message}</Text>
                  {hostRetry.hostError && (
                    <Box>
                      <Button
                        type="button"
                        variant="subtle"
                        color="orange"
                        size="compact-xs"
                        rightSection={
                          retryDetailsOpen ? (
                            <IconChevronUp size={13} aria-hidden="true" />
                          ) : (
                            <IconChevronDown size={13} aria-hidden="true" />
                          )
                        }
                        onClick={() => setRetryDetailsOpen((open) => !open)}
                      >
                        What the host reported
                      </Button>
                      <Collapse in={retryDetailsOpen}>
                        <Code block fz="xs" mt="xs">
                          {hostRetry.hostError}
                        </Code>
                      </Collapse>
                    </Box>
                  )}
                </Stack>
              </InlineAlert>
            )}

            <Group justify="flex-end" gap="sm">
              <Button
                type="button"
                variant="default"
                disabled={busy}
                onClick={() => {
                  setHostProbe(null);
                  setHostPassword("");
                  setHostRetry(null);
                  setRetryDetailsOpen(false);
                }}
              >
                Cancel
              </Button>
              <Button
                type="button"
                loading={busy}
                onClick={confirmAddHost}
              >
                {busy ? "Adding…" : "Confirm and add host"}
              </Button>
            </Group>
          </Stack>
        ) : (
          <form onSubmit={submitProbe}>
            <Stack gap="sm">
              <Text size="sm" c="dimmed">
                Enroll only the intended host into{" "}
                <Text span fw={600} c="var(--nex-text)">
                  {enrollSite?.name}
                </Text>
                {joinCluster ? `, then join it to ${joinCluster.name}` : ""}. Confirm
                the certificate fingerprint the host presents before adding it.
                {!target && siteClusters.length === 0 &&
                  " As the site's first host, it starts the site's first cluster."}
              </Text>
              <TextInput
                label="Host address"
                placeholder="10.0.0.5"
                value={hostAddr}
                onChange={(event) => setHostAddr(event.currentTarget.value)}
                required
                disabled={busy}
                ref={hostAddressRef}
                data-autofocus
              />
              <PasswordInput
                label="Root password"
                value={hostPassword}
                onChange={(event) => setHostPassword(event.currentTarget.value)}
                required
                disabled={busy}
              />
              <TextInput
                label="Controller address"
                description="The host must be able to reach this address."
                value={hostControllerURL}
                onChange={(event) =>
                  setHostControllerURL(event.currentTarget.value)
                }
                required
                disabled={busy}
              />
              <Group justify="flex-end" gap="sm" mt={4}>
                <Button
                  type="button"
                  variant="default"
                  onClick={placementChosen ? () => setPlacementChosen(false) : handleClose}
                  disabled={busy}
                >
                  {placementChosen ? "Back" : "Cancel"}
                </Button>
                <Button
                  type="submit"
                  loading={busy}
                  disabled={!enrollSite || !hostAddr.trim() || !hostPassword}
                >
                  {busy ? "Connecting…" : "Connect"}
                </Button>
              </Group>
            </Stack>
          </form>
        )}

        {!choosing && !hostAdded && !joinCluster && (
          <>
        <Divider />

        <Accordion variant="contained" radius="md">
          <Accordion.Item value="manual">
            <Accordion.Control>
              <Text size="sm" fw={500}>
                Manual enrollment
              </Text>
            </Accordion.Control>
            <Accordion.Panel>
              {!token ? (
                <Stack gap="xs" align="flex-start">
                  <Text size="xs" c="dimmed">
                    Generate a single-use enrollment token to enroll this host
                    directly from its shell.
                  </Text>
                  <Tooltip
                    label="Choose a site first"
                    disabled={Boolean(enrollSite)}
                  >
                    <Button
                      type="button"
                      variant="light"
                      leftSection={<IconKey size={15} aria-hidden="true" />}
                      loading={busy}
                      disabled={!enrollSite}
                      onClick={generateToken}
                    >
                      Generate enrollment token
                    </Button>
                  </Tooltip>
                </Stack>
              ) : (
                <Stack gap="sm">
                  <Group justify="space-between" align="center">
                    <Text size="xs" fw={600}>
                      Single-use enrollment token
                    </Text>
                    <CopyButton value={token.token} timeout={1800}>
                      {({ copied, copy }) => (
                        <Tooltip
                          label={copied ? "Copied" : "Copy token"}
                          withArrow
                        >
                          <ActionIcon
                            type="button"
                            variant="subtle"
                            color={copied ? "teal" : "gray"}
                            size="sm"
                            aria-label={
                              copied
                                ? "Copied enrollment token"
                                : "Copy enrollment token"
                            }
                            onClick={copy}
                          >
                            {copied ? (
                              <IconSuccess size={14} aria-hidden="true" />
                            ) : (
                              <IconCopy size={14} aria-hidden="true" />
                            )}
                          </ActionIcon>
                        </Tooltip>
                      )}
                    </CopyButton>
                  </Group>

                  <Textarea
                    readOnly
                    value={token.token}
                    aria-label="Single-use enrollment token"
                    autosize
                    minRows={2}
                    styles={{
                      input: {
                        fontFamily: "var(--mantine-font-family-monospace)",
                        fontSize: "12px",
                      },
                    }}
                    onFocus={(event) => event.currentTarget.select()}
                  />

                  <Text size="xs" c="dimmed">
                    Expires {formatDate(token.expires_at)}. Store securely; this
                    token is shown only here and is removed when you close this
                    panel.
                  </Text>

                  <Divider />

                  <EnrollmentInstructions host={target} />

                  <Text size="xs" c="dimmed">
                    The host will appear here after enrollment. Keep this page
                    open to see its first report.
                  </Text>
                </Stack>
              )}
            </Accordion.Panel>
          </Accordion.Item>
        </Accordion>
          </>
        )}
      </Stack>
    </Modal>
  );
}
