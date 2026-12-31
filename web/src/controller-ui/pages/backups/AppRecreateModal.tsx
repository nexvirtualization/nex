// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useRef, useState } from "react";
import { Button, Checkbox, Code, Group, Modal, Select, SimpleGrid, Stack, Table, Text, TextInput } from "@mantine/core";
import { EmptyOrStaleState, InlineAlert } from "../..";
import { allows, clusterPlace, refusal } from "../../../access";
import { appsBase, type AppsReport } from "../../../apps-model";
import { heldFor, sendHeld } from "../../../backup-held";
import {
  backupOpID, folderLocation, keptDataChoices, loadRecoveryPoints, recreateRequest, recoveryPointKey, restoreActionText,
  type AppBackupPoint, type AppRecreateRequest, type BackupRecoveryPoint, type BackupRepository,
} from "../../../backup-types";
import type { ShellContext } from "../../../shell-types";
import type { ToastMessage } from "../../page-types";
import { ConfirmModal } from "../../ConfirmModal";
import { errorMessage, formatDate } from "../../format";

export type AppRecreateTarget = {
  appID: string;
  name: string;
  point?: BackupRecoveryPoint;
  repositoryID?: string;
};
type Request = AppRecreateRequest & {
  request_id: string;
  confirm_replace_data?: boolean;
  confirm_foreign_cluster?: boolean;
};
type Choices = {
  hostID: string;
  name: string;
  storage: Record<string, { target: string; path?: string }>;
  swarmNetworks: Record<string, string>;
  keep: string[];
};

export function AppRecreateModal({ ctx, clusterID, target, repos, onClose, onNotify }: {
  ctx: ShellContext;
  clusterID: string;
  target: AppRecreateTarget;
  repos: BackupRepository[];
  onClose: () => void;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
}) {
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;
  const [report, setReport] = useState<AppsReport | null>(null);
  const [points, setPoints] = useState<BackupRecoveryPoint[] | null>(target.point ? [target.point] : null);
  const [pointKey, setPointKey] = useState(target.point ? recoveryPointKey(target.point) : "");
  const [choices, setChoices] = useState<Choices | null>(null);
  const [original, setOriginal] = useState<AppBackupPoint["application"]["settings"] | null>(null);
  const [preview, setPreview] = useState<{ key: string; value: AppBackupPoint } | null>(null);
  const [reviewKey, setReviewKey] = useState("");
  const [confirmData, setConfirmData] = useState(false);
  const [confirmForeign, setConfirmForeign] = useState(false);
  const [error, setError] = useState("");
  const [loadError, setLoadError] = useState("");
  const [busy, setBusy] = useState(false);
  const lock = useRef(false);

  const place = clusterPlace(ctx.data, clusterID);
  const canRecreate = allows(ctx.access, "restore.new", place) && allows(ctx.access, "app.read", place);
  const canOverwrite = allows(ctx.access, "restore.overwrite", place);
  const available = canRecreate && !ctx.unavailable && !ctx.busy;
  const point = points?.find((item) => recoveryPointKey(item) === pointKey);
  const held = heldFor(clusterID);
  const heldKey = point ? `app-recreate-${pointKey}` : "";
  const pending = held.bodies[heldKey] as Request | undefined;
  const live = report?.applications?.some((app) => app.application.id === target.appID);
  const request = point && original && choices ? recreateRequest(point, original, choices) : null;
  const previewKey = point && JSON.stringify({
    repository_id: point.repository_id,
    recovery_point_id: point.id,
    recreate: request ?? { repository_id: point.repository_id, recovery_point_id: point.id },
  });
  const plan = preview?.value;
  const ready = Boolean(plan && preview?.key === previewKey && request && available);
  const replacesKept = keptDataChoices(plan?.restore).filter((key) => !choices?.keep.includes(key));
  const hostName = (id: string) => ctx.data.hosts.find((host) => host.id === id)?.hostname || id;
  const enabled = report?.hosts.filter((host) => host.enabled) ?? [];
  const shares = ctx.data.storage.filter((s) => s.cluster_id === clusterID && !s.tombstone && (s.kind === "nfs" || s.kind === "smb"));
  const availableSwarmNetworks = (report?.swarm_networks ?? []).filter((n) => n.state !== "removing");

  useEffect(() => {
    if (!canRecreate) return;
    const controller = new AbortController();
    const api = apiRef.current;
    const signal = controller.signal;
    void Promise.all([
      api<AppsReport>(appsBase(clusterID), "GET", undefined, undefined, undefined, signal),
      target.point ? Promise.resolve([target.point]) :
        loadRecoveryPoints(api, clusterID, { repository_id: target.repositoryID }, signal),
    ]).then(([inventory, listed]) => {
      if (signal.aborted) return;
      const matching = listed.filter((p) => p.source_kind === "app" && p.source_app_id === target.appID &&
        (!target.repositoryID || (p.repository_id === target.repositoryID && p.cluster_id === clusterID)))
        .sort((a, b) => b.captured_at.localeCompare(a.captured_at));
      setPoints(matching);
      setPointKey((current) => current || (matching[0] ? recoveryPointKey(matching[0]) : ""));
      if (inventory.stale) {
        setLoadError("The cluster master must report current application inventory before recreating this application.");
      } else {
        setReport(inventory);
        setLoadError("");
      }
    }, (failure) => {
      if (!signal.aborted) setLoadError(errorMessage(failure));
    });
    return () => controller.abort();
  }, [canRecreate, clusterID, target]);

  useEffect(() => {
    if (!previewKey || !report || live || !canRecreate || pending || ctx.unavailable) return;
    const controller = new AbortController();
    const signal = controller.signal;
    setError("");
    const timer = window.setTimeout(() => {
      void apiRef.current<AppBackupPoint>(`${appsBase(clusterID)}/backup-point`, "POST", JSON.parse(previewKey),
        undefined, undefined, signal).then((answer) => {
        if (signal.aborted) return;
        if (answer.application.id !== target.appID) throw new Error("Core reported a different application for this point.");
        setPreview({ key: previewKey, value: answer });
        if (!original) {
          const settings = answer.application.settings;
          setOriginal(settings);
          const swarmIDs = [...new Set((settings.swarm_networks ?? []).map((att) => att.network_id))];
          setChoices({
            hostID: report.hosts.find((h) => h.enabled && settings.host_ids?.includes(h.host_id))?.host_id || "",
            name: settings.name,
            storage: Object.fromEntries([...settings.storage ?? [], ...(settings.advanced?.mounts ?? []).map((m) => m.storage)]
              .filter((item) => item.target !== "host").map(({ variable, target, path }) => [variable, { target, path }])),
            swarmNetworks: Object.fromEntries(swarmIDs.map((id) => [id, id])),
            keep: [],
          });
        }
      }).catch((failure) => {
        if (!signal.aborted) {
          setPreview(null);
          setError(errorMessage(failure));
        }
      });
    }, original ? 400 : 0);
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [previewKey, report, live, canRecreate, pending, original, ctx.unavailable, clusterID, target.appID]);

  function changeChoices(next: Choices) {
    setChoices(next);
    setReviewKey("");
    setConfirmData(false);
    setConfirmForeign(false);
  }

  async function submit() {
    if (!available || !point || lock.current) return;
    if (pending ? pending.confirm_replace_data && !canOverwrite :
      !ready || !request || !choices?.name.trim() || reviewKey !== previewKey || plan?.refusal ||
      (replacesKept.length > 0 && (!canOverwrite || !confirmData)) || (plan?.foreign_cluster && !confirmForeign)) return;
    lock.current = true;
    setBusy(true);
    setError("");
    try {
      const outcome = await sendHeld<Request, { operation?: { id?: string }; id?: string }>(
        held, heldKey, "barecreate",
        (request_id) => ({
          ...request!, request_id,
          ...(replacesKept.length ? { confirm_replace_data: true } : {}),
          ...(plan?.foreign_cluster ? { confirm_foreign_cluster: true } : {}),
        }),
        (body) => apiRef.current(`clusters/${encodeURIComponent(clusterID)}/app-restore-recreate`, "POST", body),
      );
      if ("error" in outcome) {
        setError(errorMessage(outcome.error));
        if (outcome.definitive) setReviewKey("");
        return;
      }
      onNotify(`Recreate requested for ${outcome.body.name || target.name}.`, {
        tone: "success",
        operationID: backupOpID(outcome.reply) || undefined,
        action: { label: "Open Activity", href: "#/activity" },
      });
      onClose();
      await ctx.reload();
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }

  return (
    <>
      <Modal opened={!reviewKey || Boolean(pending)} onClose={busy ? () => {} : onClose}
        title={`Recreate ${target.name}`} size="lg" centered closeOnEscape={!busy} closeOnClickOutside={!busy} withCloseButton={!busy}>
        <Stack>
          {!canRecreate && <InlineAlert tone="warn">{refusal("restore applications")}</InlineAlert>}
          {!pending && loadError && <InlineAlert tone="error">{loadError}</InlineAlert>}
          {error && <InlineAlert tone="error">{error}</InlineAlert>}
          {canRecreate && points && points.length > 0 && (
            <Select label="Recovery point" value={pointKey} allowDeselect={false} disabled={busy || Boolean(target.point)}
              data={points.map((p) => ({ value: recoveryPointKey(p), label: `${formatDate(p.captured_at)} · ${repos.find((r) => r.id === p.repository_id)?.name || p.repository_id} · ${p.consistency}` }))}
              onChange={(id) => {
                if (!id) return;
                setPointKey(id);
                setOriginal(null);
                setPreview(null);
                setChoices(null);
                setReviewKey("");
                setConfirmData(false);
                setConfirmForeign(false);
                setError("");
              }} />
          )}
          {pending ? (
            <>
              <InlineAlert tone="warn">The result of this recreate request is unknown. Resend the request with its original choices.</InlineAlert>
              <Text size="xs">Request <Code>{pending.request_id}</Code></Text>
              <Button onClick={() => void submit()} loading={busy}
                disabled={!available || Boolean(pending.confirm_replace_data && !canOverwrite)}>Resend same request</Button>
            </>
          ) : live ? (
            <InlineAlert tone="warn">The application is already registered in this cluster. Open its Backups tab to review an overwrite restore.</InlineAlert>
          ) : (
            <>
              {!points && !loadError && canRecreate && (
                <EmptyOrStaleState
                  variant="loading"
                  compact
                  title="Reading application backups…"
                  description="Loading available recovery points from the cluster master."
                />
              )}
              {points?.length === 0 && (
                <EmptyOrStaleState
                  variant="empty"
                  compact
                  title="No backups listed"
                  description="No recovery points for this application were found in the selected backup repository."
                  actionLabel="Close"
                  onAction={onClose}
                />
              )}
              {choices && canRecreate && (
                <>
                  <TextInput label="Name" value={choices.name} maxLength={63} required
                    onChange={(e) => changeChoices({ ...choices, name: e.currentTarget.value })} />
                  <Select label="Host for local folders" value={choices.hostID}
                    data={[{ value: "", label: "Let the cluster master choose" }, ...enabled.map((h) => ({
                      value: h.host_id, label: hostName(h.host_id),
                    }))]} allowDeselect={false}
                    onChange={(id) => changeChoices({ ...choices, hostID: id ?? "" })} />
                  {Object.entries(choices.storage).map(([variable, st]) => (
                    <SimpleGrid key={variable} cols={{ base: 1, sm: 2 }} spacing="sm" style={{ alignItems: "end" }}>
                      <Select label={`Share for ${plan?.restore?.find((f) => f.variable === variable)?.label || variable}`}
                        value={st.target} allowDeselect={false}
                        data={[...shares.map((s) => ({ value: s.id, label: s.name })),
                          ...(!shares.some((s) => s.id === st.target) ? [{ value: st.target, label: `${st.target} · not registered here` }] : [])]}
                        onChange={(id) => id && changeChoices({ ...choices, storage: { ...choices.storage, [variable]: { target: id } } })} />
                      <TextInput label="Existing folder on share" placeholder="New folder made by Nex"
                        value={st.path ?? ""}
                        onChange={(e) => changeChoices({ ...choices, storage: { ...choices.storage, [variable]: { ...st, path: e.currentTarget.value } } })} />
                    </SimpleGrid>
                  ))}
                  {Object.entries(choices.swarmNetworks).map(([srcID, dstID]) => (
                    <Select
                      key={srcID}
                      label={`App network (${srcID.slice(0, 8)}…${original?.primary_network === srcID ? ", primary" : ""})`}
                      value={dstID}
                      allowDeselect={false}
                      data={[
                        { value: "host", label: "Detach (use default app network)" },
                        ...availableSwarmNetworks.map((n) => ({
                          value: n.id,
                          label: `${n.name}${n.internal ? " · internal" : ""}`,
                        })),
                        ...(!availableSwarmNetworks.some((n) => n.id === srcID)
                          ? [{ value: srcID, label: `${srcID} · not in this cluster` }]
                          : []),
                      ]}
                      onChange={(id) =>
                        id !== null &&
                        changeChoices({
                          ...choices,
                          swarmNetworks: { ...choices.swarmNetworks, [srcID]: id },
                        })
                      }
                    />
                  ))}
                  {keptDataChoices(plan?.restore).map((variable) => (
                    <Checkbox key={variable} label={`Keep existing data for ${plan?.restore?.find((f) => f.variable === variable)?.label || variable}`}
                      checked={choices.keep.includes(variable)}
                      onChange={(e) => changeChoices({ ...choices, keep: e.currentTarget.checked ? [...choices.keep, variable] : choices.keep.filter((v) => v !== variable) })} />
                  ))}
                </>
              )}
              {point && report && !ready && !error && <Text size="sm" role="status">Checking restore placement with the cluster master…</Text>}
              {ready && plan?.refusal && <InlineAlert tone="warn">{plan.refusal}</InlineAlert>}
              {ready && replacesKept.length > 0 && !canOverwrite && <InlineAlert tone="warn">{refusal("replace data kept when the application was removed")}</InlineAlert>}
              {choices && (
                <Group justify="flex-end">
                  <Button variant="default" onClick={onClose}>Cancel</Button>
                  <Button disabled={!ready || !choices.name.trim() || Boolean(plan?.refusal) || (replacesKept.length > 0 && !canOverwrite)}
                    onClick={() => setReviewKey(previewKey || "")}>Review recreate</Button>
                </Group>
              )}
            </>
          )}
        </Stack>
      </Modal>
      {choices && point && plan && !pending && (
        <ConfirmModal
          opened={Boolean(reviewKey)}
          onClose={() => { setReviewKey(""); setConfirmData(false); setConfirmForeign(false); }}
          onConfirm={submit}
          title={`Recreate ${choices.name.trim()}?`}
          targetName={choices.name.trim()}
          targetNoun="application"
          confirmLabel="Recreate application"
          disabled={!ready || reviewKey !== previewKey || Boolean(plan.refusal) ||
            (replacesKept.length > 0 && (!canOverwrite || !confirmData)) || (Boolean(plan.foreign_cluster) && !confirmForeign)}
          busy={busy}
          error={error}
        >
          <Text size="sm">Restore the backup captured {formatDate(point.captured_at)}. The application keeps its original ID. Hardware mappings must be configured again.</Text>
          <Text size="sm">Host {choices.hostID ? hostName(choices.hostID) : "chosen by the cluster master"}</Text>
          {plan.restore?.length ? (
            <Table.ScrollContainer minWidth={360}>
              <Table>
                <Table.Thead><Table.Tr><Table.Th>Folder</Table.Th><Table.Th>Location and action</Table.Th></Table.Tr></Table.Thead>
                <Table.Tbody>{plan.restore.map((f) => (
                  <Table.Tr key={f.variable}><Table.Td>{f.label || f.variable}</Table.Td>
                    <Table.Td>{folderLocation(f, hostName)} · {restoreActionText(f)}
                      {f.kept_on?.length ? <Text size="xs">Data kept on {f.kept_on.map(hostName).join(", ")} stays there.</Text> : null}
                      {f.kept_on_unknown?.length ? <Text size="xs">Kept data is unknown on {f.kept_on_unknown.map(hostName).join(", ")}.</Text> : null}
                    </Table.Td></Table.Tr>
                ))}</Table.Tbody>
              </Table>
            </Table.ScrollContainer>
          ) : <Text size="sm">This restore maps no folders.</Text>}
          {plan.skipped?.length ? <Text size="sm">Folders skipped in the backup: {plan.skipped.map((f) => f.label || f.variable).join(", ")}</Text> : null}
          {replacesKept.length > 0 && <Checkbox checked={confirmData} disabled={busy}
            onChange={(e) => setConfirmData(e.currentTarget.checked)}
            label={`Replace kept data in ${replacesKept.map((v) => plan.restore?.find((f) => f.variable === v)?.label || v).join(", ")}`} />}
          {plan.foreign_cluster && <Checkbox checked={confirmForeign} disabled={busy}
            onChange={(e) => setConfirmForeign(e.currentTarget.checked)}
            label={`The cluster that made this backup no longer runs ${target.name}.`} />}
        </ConfirmModal>
      )}
    </>
  );
}
