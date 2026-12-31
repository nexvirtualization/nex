// SPDX-License-Identifier: AGPL-3.0-only
// Apps share cluster folders but have separate answers, secrets and placement.
// After Core preflight, installs run in order. Retries reuse each app's proposed ID and reviewed digest.
import { useEffect, useId, useMemo, useRef, useState } from "react";
import {
  ActionIcon,
  Badge,
  Box,
  Button,
  Card,
  Checkbox,
  Divider,
  Group,
  Input,
  Modal,
  Paper,
  PasswordInput,
  Progress,
  Select,
  SimpleGrid,
  Stack,
  Stepper,
  Text,
  TextInput,
  Tooltip,
} from "@mantine/core";
import {
  IconArrowLeft,
  IconArrowRight,
  IconCatalogue,
  IconCheck,
  IconDownload,
  IconFolder,
  IconHosts,
  IconKey,
  IconPlus,
  IconRefresh,
} from "../../../icons";
import { EmptyOrStaleState, InlineAlert, StatusBadge, type ControllerPageProps } from "../..";
import { allows, clusterPlace, refusal } from "../../../access";
import {
  appsReportBlock,
  appsBase,
  entryLogo,
  errorText,
  type AppField,
  type AppForm,
  type AppSettings,
  type CatalogueEntry,
  type CatalogueSet,
} from "../../../apps-model";
import { heldRequestID } from "../../../labels";
import { describeSecret, generateSecret, secretFits } from "../../../apps-secrets";
import type { ShellContext } from "../../../shell-types";
import type { Cluster } from "../../../types";
import {
  AppIconPlate,
  buildInitialSettings,
  cleanAppSettings,
  friendlyFieldLabel,
  humanizeComposeError,
  pinAppToOneHost,
} from "./AppInstallModal";

export type SetFolderPlace = { target: string; path: string };

type AppInstallRunState =
  | { state: "pending" }
  | { state: "installing" }
  | { state: "sent"; operationID: string }
  | { state: "failed"; error: string };

// Applies the set's shared folders in place of each member app's matching storage variables.
export function setSettings(
  set: CatalogueSet,
  appID: string,
  settings: AppSettings,
  places: Record<string, SetFolderPlace>,
  hostPlacement = ""
): AppSettings {
  const storage = settings.storage?.map((st) => {
    const folder = set.folders?.find((f) => f.apps[appID] === st.variable);
    return folder && places[folder.id] ? { variable: st.variable, ...places[folder.id] } : st;
  });
  return {
    ...settings,
    ...(storage ? { storage } : {}),
    host_ids: hostPlacement ? [hostPlacement] : [],
  };
}

// One app's install request payload: keeps proposed app_id and reviewed digest stable across retries.
export function setInstallBody(
  entry: CatalogueEntry,
  settings: AppSettings,
  appID: string,
  digest = ""
) {
  return {
    ...(appID ? { app_id: appID } : {}),
    source: {
      kind: "catalogue" as const,
      catalogue_id: entry.catalogue_id,
      app_id: entry.app_id,
    },
    settings: cleanAppSettings(settings),
    ...(digest ? { catalogue_digest: digest } : {}),
  };
}

export function AppSetInstallModal({
  opened,
  set,
  cluster,
  ctx,
  onClose,
  onNotify,
  onInstallSingle,
  onSuccess,
}: {
  opened: boolean;
  set: CatalogueSet | null;
  cluster: Cluster | null;
  ctx: ShellContext;
  onClose: () => void;
  onNotify: ControllerPageProps["onNotify"];
  onInstallSingle?: (clusterID: string, entry: CatalogueEntry) => void;
  onSuccess?: () => void;
}) {
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;
  const appsRef = useRef(ctx.apps);
  appsRef.current = ctx.apps;

  const clusterID = cluster?.id ?? "";
  const report = clusterID ? ctx.apps?.reports[clusterID] : undefined;
  const catalogue = clusterID ? ctx.apps?.catalogues[clusterID] : undefined;
  const place = clusterPlace(ctx.data, clusterID);
  const canManage = cluster ? allows(ctx.access, "app.manage", place) : false;
  const reportBlock = appsReportBlock(report, ctx.unavailable);
  const stale = Boolean(reportBlock);

  const entries = useMemo(() => {
    if (!set || !catalogue) return [];
    return set.app_ids
      .map((id) =>
        catalogue.entries.find(
          (e) => e.catalogue_id === set.catalogue_id && e.app_id === id
        )
      )
      .filter((e): e is CatalogueEntry => Boolean(e));
  }, [set, catalogue]);

  const isAlreadyInstalled = (e: CatalogueEntry) =>
    Boolean(
      report?.applications.some(
        (a) =>
          a.application.source.kind === "catalogue" &&
          a.application.source.catalogue_id === e.catalogue_id &&
          a.application.source.app_id === e.app_id
      )
    );

  const idPrefix = useId();
  const [step, setStep] = useState(0);
  const [chosen, setChosen] = useState<string[]>([]);
  const [proposed, setProposed] = useState<Record<string, string>>({});
  const [reviewed, setReviewed] = useState<Record<string, string>>({});
  const [forms, setForms] = useState<Record<string, AppForm>>({});
  const [appSettings, setAppSettings] = useState<Record<string, AppSettings>>({});
  const [places, setPlaces] = useState<Record<string, SetFolderPlace>>({});
  const [hostPlacement, setHostPlacement] = useState<string>("");
  const [loadingForms, setLoadingForms] = useState(false);
  const [loadError, setLoadError] = useState("");

  // Review preflight state
  const [checking, setChecking] = useState(false);
  const [problems, setProblems] = useState<Record<string, string[]> | null>(null);
  const [warnings, setWarnings] = useState<Record<string, string[]>>({});

  // Sequential install run tracking
  const [busy, setBusy] = useState(false);
  const [submitError, setSubmitError] = useState("");
  const [runStates, setRunStates] = useState<Record<string, AppInstallRunState>>({});

  // Reset only on open so SSE refreshes preserve edits.
  const wasOpenedRef = useRef(false);
  const openedSetIDRef = useRef("");
  const heldByAppRef = useRef<Record<string, { id: string; signature: string }>>({});
  const entriesRef = useRef(entries);
  entriesRef.current = entries;
  const setRef = useRef(set);
  setRef.current = set;
  const reportRef = useRef(report);
  reportRef.current = report;

  const setKey = set ? `${set.catalogue_id}/${set.id}` : "";

  useEffect(() => {
    if (!opened) {
      wasOpenedRef.current = false;
      openedSetIDRef.current = "";
      return;
    }
    if (wasOpenedRef.current && openedSetIDRef.current === setKey) return;
    wasOpenedRef.current = true;
    openedSetIDRef.current = setKey;
    heldByAppRef.current = {};

    const currentSet = setRef.current;
    const currentEntries = entriesRef.current;
    const currentReport = reportRef.current;
    if (!currentSet || !clusterID) return;

    const installedSet = new Set(
      (currentReport?.applications ?? [])
        .filter(
          (a) =>
            a.application.source.kind === "catalogue" &&
            a.application.source.catalogue_id === currentSet.catalogue_id
        )
        .map((a) => a.application.source.app_id)
    );

    const initialChosen = currentEntries
      .filter((e) => !installedSet.has(e.app_id))
      .map((e) => e.app_id);

    const initialProposed = Object.fromEntries(
      currentEntries.map((e) => [e.app_id, crypto.randomUUID()])
    );
    const initialReviewed = Object.fromEntries(currentEntries.map((e) => [e.app_id, e.digest]));

    setStep(0);
    setChosen(initialChosen);
    setProposed(initialProposed);
    setReviewed(initialReviewed);
    setForms({});
    setAppSettings({});
    setPlaces({});
    setHostPlacement("");
    setLoadError("");
    setProblems(null);
    setWarnings({});
    setBusy(false);
    setSubmitError("");
    setRunStates({});

    if (currentEntries.length === 0) return;

    let cancelled = false;
    setLoadingForms(true);

    Promise.all(
      currentEntries.map((e) =>
        apiRef
          .current<AppForm>(`${appsBase(clusterID)}/describe`, "POST", {
            catalogue_id: e.catalogue_id,
            app_id: e.app_id,
            ...(initialReviewed[e.app_id] ? { catalogue_digest: initialReviewed[e.app_id] } : {}),
          })
          .then((f) => [e.app_id, f] as const)
      )
    )
      .then((list) => {
        if (cancelled) return;
        const found = Object.fromEntries(list);
        setForms(found);
        setAppSettings(
          Object.fromEntries(
            list.map(([id, f]) => {
              const entry = currentEntries.find((e) => e.app_id === id)!;
              const s = buildInitialSettings(f, entry.name);
              for (const field of f.fields) {
                if (field.kind === "password" && field.required && !field.default) {
                  s.answers = {
                    ...s.answers,
                    [field.variable]: generateSecret(field.generate),
                  };
                }
              }
              return [id, s];
            })
          )
        );
        const firstShare = list[0]?.[1].storage_targets.find((t) => t.id !== "host");
        if (firstShare && currentSet.folders?.length) {
          setPlaces(
            Object.fromEntries(
              currentSet.folders.map((f) => [
                f.id,
                { target: firstShare.id, path: f.id },
              ])
            )
          );
        }
      })
      .catch((e) => {
        if (!cancelled) setLoadError(humanizeComposeError(errorText(e)));
      })
      .finally(() => {
        if (!cancelled) setLoadingForms(false);
      });

    return () => {
      cancelled = true;
    };
  }, [opened, clusterID, setKey]);

  const loaded = entries.length > 0 && Object.keys(forms).length === entries.length;
  const firstForm = Object.values(forms)[0];
  const shares = useMemo(
    () => firstForm?.storage_targets.filter((t) => t.id !== "host") ?? [],
    [firstForm]
  );
  const enabledHosts = useMemo(
    () => firstForm?.hosts.filter((h) => h.enabled) ?? [],
    [firstForm]
  );
  const folders = useMemo(
    () => (set?.folders ?? []).filter((f) => chosen.some((id) => Boolean(f.apps[id]))),
    [set, chosen]
  );
  const picked = useMemo(
    () => entries.filter((e) => chosen.includes(e.app_id)),
    [entries, chosen]
  );

  const requiredFieldsFor = (e: CatalogueEntry): AppField[] =>
    forms[e.app_id]?.fields.filter(
      (f) => f.required && !f.default && (f.kind === "text" || f.kind === "password")
    ) ?? [];

  const finalSettingsFor = (appID: string): AppSettings => {
    if (!set || !appSettings[appID]) return { name: "", copies: 1 };
    const merged = setSettings(set, appID, appSettings[appID], places, hostPlacement);
    const f = forms[appID];
    return f && hostPlacement ? pinAppToOneHost(merged, f.hosts) : merged;
  };

  // The cluster master checks the set on entry to Review.
  const checkKey = useMemo(
    () =>
      step === 1
        ? JSON.stringify({
            chosen,
            places,
            hostPlacement,
            answers: Object.fromEntries(
              chosen.map((id) => [id, appSettings[id]?.answers ?? {}])
            ),
          })
        : "",
    [step, chosen, places, hostPlacement, appSettings]
  );

  useEffect(() => {
    if (!opened || step !== 1 || !set || !clusterID || !loaded || picked.length === 0) return;
    let cancelled = false;
    setChecking(true);
    setProblems(null);
    setWarnings({});

    Promise.all(
      picked.map((e) => {
        const s = finalSettingsFor(e.app_id);
        return apiRef
          .current<AppForm>(`${appsBase(clusterID)}/describe`, "POST", {
            catalogue_id: e.catalogue_id,
            app_id: e.app_id,
            ...(reviewed[e.app_id] ? { catalogue_digest: reviewed[e.app_id] } : {}),
            settings: cleanAppSettings(s),
          })
          .then(
            (res) => ({
              id: e.app_id,
              issues: [...(res.blockers ?? []), ...(res.problems ?? [])].map(
                humanizeComposeError
              ),
              warns: res.warnings ?? [],
            }),
            (err) => ({
              id: e.app_id,
              issues: [humanizeComposeError(errorText(err))],
              warns: [] as string[],
            })
          );
      })
    )
      .then((results) => {
        if (cancelled) return;
        setProblems(Object.fromEntries(results.map((r) => [r.id, r.issues])));
        setWarnings(Object.fromEntries(results.map((r) => [r.id, r.warns])));
      })
      .finally(() => {
        if (!cancelled) setChecking(false);
      });

    return () => {
      cancelled = true;
    };
    // Intentionally excludes api/ctx/reload and unstable closures; checkKey captures all inputs.
  }, [opened, step, clusterID, loaded, checkKey]);

  const setAnswer = (appID: string, variable: string, value: string) => {
    setAppSettings((prev) => ({
      ...prev,
      [appID]: {
        ...(prev[appID] ?? { name: "", copies: 1 }),
        answers: { ...(prev[appID]?.answers ?? {}), [variable]: value },
      },
    }));
  };

  const secretValidationErrors = useMemo(() => {
    const out: Record<string, string> = {};
    for (const e of picked) {
      for (const f of requiredFieldsFor(e)) {
        const val = appSettings[e.app_id]?.answers?.[f.variable] ?? "";
        if (f.kind === "password" && f.generate && val && !secretFits(f.generate, val)) {
          out[`${e.app_id}:${f.variable}`] = `Must be ${describeSecret(f.generate)}.`;
        }
      }
    }
    return out;
  }, [picked, forms, appSettings]);

  const step0Ready =
    loaded &&
    !loadingForms &&
    canManage &&
    !stale &&
    picked.length > 0 &&
    picked.every((e) =>
      requiredFieldsFor(e).every((f) => Boolean(appSettings[e.app_id]?.answers?.[f.variable]?.trim()))
    ) &&
    Object.keys(secretValidationErrors).length === 0 &&
    folders.every((f) => Boolean(places[f.id]?.target && places[f.id]?.path.trim()));

  const remainingToInstall = picked.filter((e) => runStates[e.app_id]?.state !== "sent");
  const hasBlockers = Boolean(
    problems && remainingToInstall.some((e) => (problems[e.app_id]?.length ?? 0) > 0)
  );
  const canSubmit =
    canManage &&
    !stale &&
    !busy &&
    !checking &&
    Boolean(problems) &&
    !hasBlockers &&
    remainingToInstall.length > 0;

  async function handleInstall() {
    if (!set || !cluster || remainingToInstall.length === 0) return;
    setBusy(true);
    setSubmitError("");

    // Retries skip apps already submitted.
    setRunStates((prev) => {
      const next = { ...prev };
      for (const e of remainingToInstall) {
        next[e.app_id] = { state: "pending" };
      }
      return next;
    });

    const sentNow: { entry: CatalogueEntry; operationID: string }[] = [];
    const failedNow: { entry: CatalogueEntry; error: string }[] = [];

    for (const e of remainingToInstall) {
      setRunStates((prev) => ({ ...prev, [e.app_id]: { state: "installing" } }));
      try {
        const body = setInstallBody(e, finalSettingsFor(e.app_id), proposed[e.app_id] ?? "", reviewed[e.app_id] ?? "");
        const slot = (heldByAppRef.current[e.app_id] ??= { id: "", signature: "" });
        const requestID = heldRequestID(slot, JSON.stringify(body));
        const res = await apiRef.current<{ operation?: { id?: string }; id?: string }>(
          appsBase(cluster.id),
          "POST",
          { ...body, request_id: requestID }
        );
        delete heldByAppRef.current[e.app_id];
        const opID = res?.operation?.id ?? res?.id ?? "";
        sentNow.push({ entry: e, operationID: opID });
        setRunStates((prev) => ({
          ...prev,
          [e.app_id]: { state: "sent", operationID: opID },
        }));
      } catch (err) {
        const status = (err as Error & { status?: number })?.status;
        if (status && status < 500 && status !== 408) {
          delete heldByAppRef.current[e.app_id];
        }
        const msg = humanizeComposeError(errorText(err));
        failedNow.push({ entry: e, error: msg });
        setRunStates((prev) => ({
          ...prev,
          [e.app_id]: { state: "failed", error: msg },
        }));
      }
    }

    appsRef.current?.soon();

    if (sentNow.length > 0) {
      const names = sentNow.map((x) => x.entry.name);
      onNotify(
        `Install requested for ${names.join(", ")}.`,
        {
          tone: "info",
          operationID: sentNow.length === 1 ? sentNow[0].operationID || undefined : undefined,
        }
      );
    }

    setBusy(false);

    if (failedNow.length === 0) {
      onSuccess?.();
      onClose();
    } else {
      // Deselect already-sent apps from further edits if user steps back, while keeping status visible
      setSubmitError(
        sentNow.length > 0
          ? `${sentNow.length} ${sentNow.length === 1 ? "app was" : "apps were"} sent; ${failedNow.length} could not be installed. Review the errors below to retry safely.`
          : "None of the selected apps could be installed. Review the errors below before retrying."
      );
    }
  }

  const totalRunTracked = Object.keys(runStates).length;
  const completedRunCount = Object.values(runStates).filter(
    (s) => s.state === "sent" || s.state === "failed"
  ).length;
  const sentRunCount = Object.values(runStates).filter((s) => s.state === "sent").length;
  const failedRunCount = Object.values(runStates).filter((s) => s.state === "failed").length;

  return (
    <Modal
      opened={opened && Boolean(set && cluster)}
      onClose={busy ? () => {} : onClose}
      centered
      size="lg"
      radius="md"
      closeOnClickOutside={!busy}
      closeOnEscape={!busy}
      title={
        set ? (
          <Group gap="xs" wrap="nowrap">
            <IconCatalogue size={18} />
            <Box>
              <Text fw={700} size="sm">
                Install {set.name}
              </Text>
              <Text size="11px" c="dimmed">
                {cluster?.name} · {entries.length} {entries.length === 1 ? "app" : "apps"} in bundle
              </Text>
            </Box>
          </Group>
        ) : (
          "Install app set"
        )
      }
    >
      {set && cluster && (
        <Stack gap="md">
          {!canManage && (
            <InlineAlert tone="warn">
              <Text size="xs">{refusal("install applications")}</Text>
            </InlineAlert>
          )}

          {stale && (
            <EmptyOrStaleState
              variant="stale"
              compact
              title={reportBlock}
              description="Installing is paused until the cluster's applications are known."
            />
          )}

          {loadError && (
            <InlineAlert tone="error">
              <Text size="xs">{loadError}</Text>
            </InlineAlert>
          )}

          {submitError && (
            <InlineAlert tone="error">
              <Text size="xs">{submitError}</Text>
            </InlineAlert>
          )}

          <Stepper
            active={step}
            onStepClick={(next) => {
              if (!busy && next === 0) {
                setStep(0);
                setProblems(null);
              }
            }}
            size="xs"
            color="nexBlue"
          >
            <Stepper.Step label="Apps & folders" description="Choose apps & shared paths" />
            <Stepper.Step label="Review & install" description="Preflight & sequential deploy" />
          </Stepper>

          {loadingForms && !loaded && !loadError ? (
            <EmptyOrStaleState
              variant="loading"
              compact
              title="Asking the cluster master what these apps need…"
              description="Reading package defaults, required fields, and cluster shares."
            />
          ) : step === 0 ? (
            <Stack gap="md">
              {set.summary && (
                <Text size="xs" c="dimmed">
                  {set.summary}
                </Text>
              )}

              {/* Member apps selection & required per-app answers */}
              <Stack gap="xs">
                <Group justify="space-between" align="center">
                  <Text size="xs" fw={700} c="dimmed">
                    Bundle applications ({chosen.length} / {entries.length} selected)
                  </Text>
                  {entries.length > 1 && (
                    <Group gap={6}>
                      <Button
                        size="compact-xs"
                        variant="subtle"
                        disabled={busy}
                        onClick={() => setChosen(entries.map((e) => e.app_id))}
                      >
                        Select all
                      </Button>
                      <Button
                        size="compact-xs"
                        variant="subtle"
                        color="gray"
                        disabled={busy}
                        onClick={() =>
                          setChosen(
                            entries.filter((e) => !isAlreadyInstalled(e)).map((e) => e.app_id)
                          )
                        }
                      >
                        Skip installed
                      </Button>
                    </Group>
                  )}
                </Group>

                {entries.map((e) => {
                  const isPicked = chosen.includes(e.app_id);
                  const alreadyIn = isAlreadyInstalled(e);
                  const needed = requiredFieldsFor(e);
                  const alreadySent = runStates[e.app_id]?.state === "sent";

                  return (
                    <Paper
                      key={e.app_id}
                      p="sm"
                      radius="md"
                      className="nex-subtle-box"
                    >
                      <Group align="flex-start" justify="space-between" wrap="nowrap" gap="sm">
                        <Group align="flex-start" wrap="nowrap" gap="sm" style={{ flex: 1, minWidth: 0 }}>
                          <Checkbox
                            mt={7}
                            color="nexBlue"
                            checked={isPicked}
                            disabled={busy || alreadySent}
                            aria-label={`Select ${e.name}`}
                            onChange={(ev) => {
                              const checked = ev.currentTarget.checked;
                              setChosen((prev) =>
                                checked
                                  ? [...new Set([...prev, e.app_id])]
                                  : prev.filter((id) => id !== e.app_id)
                              );
                            }}
                          />
                          <AppIconPlate
                            src={entryLogo(e)}
                            name={e.name}
                            id={e.app_id}
                            size={34}
                          />
                          <Box style={{ flex: 1, minWidth: 0 }}>
                            <Group gap={6} wrap="wrap">
                              <Text size="sm" fw={700}>
                                {e.name}
                              </Text>
                              {e.version && e.version.toLowerCase() !== "latest" && (
                                <Badge size="xs" variant="light" color="gray" ff="monospace">
                                  v{e.version}
                                </Badge>
                              )}
                              {alreadyIn && (
                                <Badge
                                  size="xs"
                                  variant="light"
                                  color="teal"
                                  leftSection={<IconCheck size={10} />}
                                >
                                  Installed already
                                </Badge>
                              )}
                              {alreadySent && (
                                <Badge size="xs" variant="light" color="nexBlue">
                                  Install requested
                                </Badge>
                              )}
                            </Group>
                            <Text
                              size="xs"
                              mt={2}
                              lineClamp={2}
                              c="dimmed"
                            >
                              {e.summary}
                            </Text>
                            {e.incompatible && (
                              <Text size="11px" c="orange" mt={3}>
                                {e.incompatible}
                              </Text>
                            )}
                          </Box>
                        </Group>
                      </Group>

                      {/* Required answers / passwords for this member app */}
                      {isPicked && needed.length > 0 && (
                        <Stack gap="xs" mt="sm" pl={32}>
                          <Divider style={{ borderColor: "var(--nex-border-subtle)" }} />
                          {needed.map((f) => {
                            const val = appSettings[e.app_id]?.answers?.[f.variable] ?? "";
                            const errMsg = secretValidationErrors[`${e.app_id}:${f.variable}`];
                            const label = friendlyFieldLabel(f);
                            const pwId = `${idPrefix}-${e.app_id}-${f.variable}`;
                            return f.kind === "password" ? (
                              <Input.Wrapper
                                key={f.variable}
                                size="xs"
                                label={label}
                                labelProps={{ htmlFor: pwId }}
                                required
                                description={
                                  f.help ||
                                  (f.generate
                                    ? `Auto-generated (${describeSecret(f.generate)}).`
                                    : "Auto-generated secure password.")
                                }
                                error={errMsg}
                              >
                                <Group
                                  gap="xs"
                                  wrap="nowrap"
                                  mt="calc(var(--mantine-spacing-xs) / 2)"
                                  mb={errMsg ? "calc(var(--mantine-spacing-xs) / 2)" : undefined}
                                >
                                  <PasswordInput
                                    id={pwId}
                                    size="xs"
                                    style={{ flex: 1 }}
                                    required
                                    autoComplete="new-password"
                                    value={val}
                                    error={Boolean(errMsg)}
                                    disabled={busy || alreadySent}
                                    onChange={(ev) =>
                                      setAnswer(e.app_id, f.variable, ev.currentTarget.value)
                                    }
                                  />
                                  <Tooltip label="Generate new secret" withArrow>
                                    <ActionIcon
                                      size="input-xs"
                                      variant="subtle"
                                      disabled={busy || alreadySent}
                                      aria-label={`Regenerate ${label}`}
                                      onClick={() =>
                                        setAnswer(e.app_id, f.variable, generateSecret(f.generate))
                                      }
                                    >
                                      <IconKey size={20} aria-hidden="true" />
                                    </ActionIcon>
                                  </Tooltip>
                                </Group>
                              </Input.Wrapper>
                            ) : (
                              <TextInput
                                key={f.variable}
                                size="xs"
                                required
                                label={label}
                                description={f.help}
                                autoComplete="off"
                                value={val}
                                disabled={busy || alreadySent}
                                onChange={(ev) =>
                                  setAnswer(e.app_id, f.variable, ev.currentTarget.value)
                                }
                              />
                            );
                          })}
                        </Stack>
                      )}
                    </Paper>
                  );
                })}
              </Stack>

              {/* Shared folders across chosen apps */}
              {folders.length > 0 && (
                <Card className="nex-card" padding="sm" radius="md">
                  <Stack gap="sm">
                    <Group gap={6}>
                      <IconFolder size={15} />
                      <Text size="xs" fw={700} c="dimmed">
                        Shared folders ({folders.length})
                      </Text>
                    </Group>

                    {shares.length === 0 ? (
                      <InlineAlert tone="warn">
                        <Text size="xs">
                          A shared folder needs a share registered on this cluster; this cluster has
                          none. Each app can still be installed on its own from the catalogue.
                        </Text>
                      </InlineAlert>
                    ) : (
                      <>
                        {folders.map((f) => {
                          const usedBy = entries
                            .filter((e) => chosen.includes(e.app_id) && Boolean(f.apps[e.app_id]))
                            .map((e) => e.name);
                          return (
                            <Paper
                              key={f.id}
                              p="xs"
                              radius="sm"
                              className="nex-subtle-box"
                            >
                              <Text size="xs" fw={700}>
                                {f.label}
                              </Text>
                              <Text size="11px" mb="xs" c="dimmed">
                                Used by {usedBy.join(" and ")}
                              </Text>
                              <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="xs">
                                <Select
                                  size="xs"
                                  label="Cluster share"
                                  required
                                  disabled={busy}
                                  value={places[f.id]?.target ?? ""}
                                  data={shares.map((t) => ({
                                    value: t.id,
                                    label: `${t.name} · ${t.kind}`,
                                  }))}
                                  onChange={(val) =>
                                    val &&
                                    setPlaces((prev) => ({
                                      ...prev,
                                      [f.id]: { path: prev[f.id]?.path ?? f.id, target: val },
                                    }))
                                  }
                                />
                                <TextInput
                                  size="xs"
                                  label="Folder on share"
                                  required
                                  disabled={busy}
                                  styles={{ input: { fontFamily: "var(--mantine-font-family-monospace)" } }}
                                  value={places[f.id]?.path ?? ""}
                                  onChange={(ev) => {
                                    const path = ev.currentTarget.value;
                                    setPlaces((prev) => ({
                                      ...prev,
                                      [f.id]: {
                                        target: prev[f.id]?.target ?? shares[0]?.id ?? "",
                                        path,
                                      },
                                    }));
                                  }}
                                />
                              </SimpleGrid>
                            </Paper>
                          );
                        })}
                        <Text size="11px" c="dimmed">
                          Nex creates a folder that does not exist yet. Every other folder of these
                          apps is kept on the host each one runs on; change that later with Edit.
                        </Text>
                      </>
                    )}
                  </Stack>
                </Card>
              )}

              {/* Optional Host placement selector */}
              {enabledHosts.length > 0 && (
                <Card className="nex-card" padding="sm" radius="md">
                  <Group gap={6} mb="xs">
                    <IconHosts size={15} />
                    <Text size="xs" fw={700} c="dimmed">
                      Host placement
                    </Text>
                  </Group>
                  <Select
                    size="xs"
                    label="Preferred host"
                    description="Leave on automatic to let Core place each app according to its storage and cluster availability."
                    disabled={busy}
                    value={hostPlacement}
                    data={[
                      { value: "", label: "Automatic (Core chooses)" },
                      ...enabledHosts.map((h) => ({ value: h.id, label: h.name })),
                    ]}
                    onChange={(v) => setHostPlacement(v ?? "")}
                  />
                </Card>
              )}
            </Stack>
          ) : (
            <Stack gap="md">
              <Text size="xs" c="dimmed">
                Each app is installed with its defaults and runs one copy. Its settings can be
                changed afterwards with Edit.
              </Text>

              {totalRunTracked > 0 && (
                <Card className="nex-card" padding="sm" radius="md">
                  <Group justify="space-between" mb={6}>
                    <Text size="xs" fw={700}>
                      {busy
                        ? `Installing bundle (${completedRunCount} / ${totalRunTracked})…`
                        : failedRunCount > 0
                          ? `Completed with issues (${sentRunCount} sent, ${failedRunCount} failed)`
                          : `Sent ${sentRunCount} install ${sentRunCount === 1 ? "request" : "requests"}`}
                    </Text>
                    <Text size="xs" ff="monospace" c="dimmed">
                      {Math.round((completedRunCount / Math.max(1, totalRunTracked)) * 100)}%
                    </Text>
                  </Group>
                  <Progress
                    value={(completedRunCount / Math.max(1, totalRunTracked)) * 100}
                    size="sm"
                    radius="sm"
                    color={failedRunCount > 0 ? "orange" : "nexBlue"}
                    animated={busy}
                  />
                </Card>
              )}

              {checking && !problems ? (
                <EmptyOrStaleState
                  variant="loading"
                  compact
                  title="Checking the apps with the cluster master…"
                  description="Checking every selected app before install."
                />
              ) : (
                <Stack gap="xs">
                  {picked.map((e) => {
                    const issues = problems?.[e.app_id] ?? [];
                    const warns = warnings[e.app_id] ?? [];
                    const run = runStates[e.app_id];
                    const displayedIssues =
                      run?.state === "failed"
                        ? [run.error, ...issues.filter((i) => i !== run.error)]
                        : issues;

                    const badgeProps =
                      run?.state === "sent"
                        ? { status: "running", label: "Install requested" }
                        : run?.state === "installing"
                          ? { status: "in_progress", label: "Sending…" }
                          : run?.state === "failed"
                            ? { status: "failed", label: "Failed" }
                            : issues.length > 0
                              ? { status: "failed", label: "Cannot install yet" }
                              : { status: "healthy", label: "Ready" };

                    return (
                      <Paper
                        key={e.app_id}
                        p="sm"
                        radius="md"
                        className="nex-subtle-box"
                      >
                        <Group justify="space-between" align="center" wrap="nowrap" gap="sm">
                          <Group gap="sm" wrap="nowrap" style={{ minWidth: 0 }}>
                            <AppIconPlate
                              src={entryLogo(e)}
                              name={e.name}
                              id={e.app_id}
                              size={34}
                            />
                            <Box style={{ minWidth: 0 }}>
                              <Text size="sm" fw={700} truncate>
                                {e.name}
                              </Text>
                              <Text size="11px" c="dimmed">
                                {hostPlacement
                                  ? `Host: ${enabledHosts.find((h) => h.id === hostPlacement)?.name ?? hostPlacement}`
                                  : "Automatic host placement"}
                              </Text>
                            </Box>
                          </Group>
                          <StatusBadge
                            status={badgeProps.status}
                            label={badgeProps.label}
                            size="xs"
                          />
                        </Group>

                        {warns.length > 0 && displayedIssues.length === 0 && (
                          <InlineAlert
                            tone="warn"
                            mt="xs"
                            radius="sm"
                            p="xs"
                          >
                            <Stack gap={2}>
                              {warns.map((w, i) => (
                                <Text key={i} size="11px">
                                  {w}
                                </Text>
                              ))}
                            </Stack>
                          </InlineAlert>
                        )}

                        {displayedIssues.length > 0 && run?.state !== "sent" && (
                          <InlineAlert
                            tone="error"
                            mt="xs"
                            radius="sm"
                            p="xs"
                          >
                            <Stack gap={6}>
                              <Stack gap={2}>
                                {displayedIssues.map((issue, idx) => (
                                  <Text key={idx} size="xs">
                                    {issue}
                                  </Text>
                                ))}
                              </Stack>
                              {onInstallSingle && (
                                <Group>
                                  <Button
                                    size="compact-xs"
                                    variant="default"
                                    disabled={busy}
                                    leftSection={<IconPlus size={12} aria-hidden="true" />}
                                    onClick={() => {
                                      onClose();
                                      onInstallSingle(cluster.id, e);
                                    }}
                                  >
                                    Install {e.name} on its own…
                                  </Button>
                                </Group>
                              )}
                            </Stack>
                          </InlineAlert>
                        )}
                      </Paper>
                    );
                  })}
                </Stack>
              )}
            </Stack>
          )}

          {/* Footer Action Bar */}
          <Divider style={{ borderColor: "var(--nex-border-subtle)" }} />
          <Group justify="space-between" align="center" wrap="wrap" gap="xs">
            <Group gap="xs">
              {step > 0 && (
                <Button
                  size="xs"
                  variant="default"
                  disabled={busy}
                  leftSection={<IconArrowLeft size={13} />}
                  onClick={() => {
                    setStep(0);
                    setProblems(null);
                    setSubmitError("");
                  }}
                >
                  Back
                </Button>
              )}
            </Group>

            <Group gap="xs">
              <Button size="xs" variant="default" disabled={busy} onClick={onClose}>
                Cancel
              </Button>

              {step === 0 ? (
                <Button
                  size="xs"
                  color="nexBlue"
                  disabled={!step0Ready}
                  rightSection={<IconArrowRight size={13} />}
                  onClick={() => {
                    setProblems(null);
                    setSubmitError("");
                    setStep(1);
                  }}
                >
                  Review {picked.length} {picked.length === 1 ? "app" : "apps"}
                </Button>
              ) : (
                <Button
                  size="xs"
                  color="nexBlue"
                  loading={busy}
                  disabled={!canSubmit}
                  leftSection={
                    failedRunCount > 0 ? <IconRefresh size={14} /> : <IconDownload size={14} />
                  }
                  onClick={() => void handleInstall()}
                >
                  {busy
                    ? "Installing…"
                    : failedRunCount > 0
                      ? `Retry ${remainingToInstall.length} failed ${remainingToInstall.length === 1 ? "app" : "apps"}`
                      : `Install ${remainingToInstall.length} ${remainingToInstall.length === 1 ? "app" : "apps"}`}
                </Button>
              )}
            </Group>
          </Group>
        </Stack>
      )}
    </Modal>
  );
}
