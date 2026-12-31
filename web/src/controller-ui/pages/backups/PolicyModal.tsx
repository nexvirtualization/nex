// SPDX-License-Identifier: AGPL-3.0-only
// Create or edit a Core backup policy: four numbered steps beside the open one.
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { Button, Modal, Popover, SegmentedControl, TextInput } from "@mantine/core";
import { IconError, IconSuccess } from "../../../icons";
import { InlineAlert } from "../..";
import type { AppsReport } from "../../../apps-model";
import { heldFor, sendHeld } from "../../../backup-held";
import { backupOpID, type BackupOpReply, type BackupPolicy, type BackupRepository } from "../../../backup-types";
import type { API, Cluster, Data } from "../../../types";
import { formatBytes } from "../../format";
import type { ToastMessage } from "../../page-types";
import { useBackupFolders } from "./AppBackupFields";
import {
  addKeys,
  appsEdited,
  chooseRepository,
  destinationWords,
  editApps,
  editedSteps,
  goTo,
  heldForm,
  nextRuns,
  plural,
  policyApps,
  policyBody,
  policyForm,
  policyIssues,
  policyMembership,
  policyRule,
  policyStatus,
  policyWorkloads,
  primaryAction,
  progressText,
  protectedSize,
  removeKeys,
  removedWorkload,
  retentionWords,
  scheduleIssue,
  scheduleWords,
  selectionChanges,
  selectionKeys,
  settle,
  startProgress,
  statusPatch,
  stepLabel,
  steps,
  stepState,
  workloadsSummary,
  type PolicyForm,
  type PolicyStatus,
  type StepID,
  type StepState,
} from "./policy-model";
import { DestinationStep, RetentionStep, ScheduleStep } from "./PolicySteps";
import { PolicyWorkloads } from "./PolicyWorkloads";
import { errorMessage } from "./RestoreModal";
import "../workloads/workloads.css";
import "./PolicyModal.css";

export type BackupPolicyModalProps = {
  opened: boolean;
  onClose: () => void;
  api: API;
  cluster: Cluster;
  data: Data;
  repos: BackupRepository[];
  // Every policy of the cluster, or null while they could not be read.
  policies: BackupPolicy[] | null;
  editing: BackupPolicy | null;
  // The repository a new policy starts with.
  repository?: string;
  appReport?: AppsReport;
  busy: boolean;
  unavailable: boolean;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
  onSaved: () => Promise<void>;
};

const stateWords: Record<StepState, string> = { unchecked: "not checked", current: "current step", checked: "checked", fix: "needs fixing" };

export function BackupPolicyModal({
  opened, onClose, api, cluster, data, repos, policies, editing, repository, appReport, busy, unavailable, onNotify, onSaved,
}: BackupPolicyModalProps) {
  const apiRef = useRef(api);
  apiRef.current = api;
  const held = heldFor(cluster.id);
  const heldKey = editing ? `policy-edit-${editing.id}` : "policy-create";
  const canSelectApps = Boolean(appReport && !appReport.stale);

  const base = useMemo(() => policyForm(editing), [editing]);
  const [form, setForm] = useState<PolicyForm>(base);
  const [progress, setProgress] = useState(() => startProgress(Boolean(editing), policyIssues(base)));
  const [submitting, setSubmitting] = useState(false);
  const [uncertain, setUncertain] = useState(false);
  const [error, setError] = useState("");
  const [changesOpen, setChangesOpen] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const focusStep = useRef(false);
  const locked = submitting || uncertain;

  useEffect(() => {
    if (!opened) return;
    const unsettled = held.bodies[heldKey] as unknown as BackupPolicy | undefined;
    const start = unsettled ? heldForm(unsettled) : policyForm(editing);
    if (repository && !unsettled && !editing) Object.assign(start, chooseRepository(start, repository, repos));
    setForm(start);
    setProgress(startProgress(Boolean(editing), policyIssues(start)));
    setUncertain(Boolean(unsettled));
    setError("");
    setChangesOpen(false);
  }, [opened, editing?.id]);

  function change(next: (form: PolicyForm) => Partial<PolicyForm>) {
    if (locked) return;
    delete held.bodies[heldKey];
    setForm((f) => ({ ...f, ...next(f) }));
  }
  const patch = (next: Partial<PolicyForm>) => change(() => next);

  // Applications: folder lists, choices, and what stands in the way of saving them.
  const known = useMemo(() => new Map((appReport?.applications ?? []).map((a) => [a.application.id, a.application.settings.name])), [appReport]);
  const folders = useBackupFolders(api, cluster.id, opened && canSelectApps ? form.app_ids.filter((id) => known.has(id)) : []);
  const apps = useMemo(() => policyApps(form, editing, folders.lists), [form, editing, folders.lists]);
  const baseApps = useMemo(() => policyApps(base, editing, {}), [base, editing]);
  const savedApps = new Set(base.app_ids);
  const newApps = form.app_ids.filter((id) => !savedApps.has(id));
  // Without a report applications are saved as they were, so a change to them would be lost.
  const lostApps = !appReport && appsEdited(apps, baseApps);
  const unreadable = newApps.find((id) => folders.errors[id]);
  const appIssue = lostApps ? "Applications can no longer be read. Close this and try again"
    : !appReport?.stale && newApps.some((id) => !known.has(id)) ? "A selected application is no longer available"
    : unreadable ? `The folders of ${known.get(unreadable)} could not be read. Try again or remove it` : "";
  const waiting = unavailable ? "Controller inventory could not be loaded"
    : busy ? "Another task is already in progress"
    : form.app_ids.length && appReport?.stale ? "Wait for the cluster master to report applications"
    // A saved application keeps its saved folders, so only a new one waits for its list.
    : newApps.some((id) => !folders.lists[id]) ? "Loading application folders…" : "";

  const drive = repos.find((r) => r.id === form.repository_id)?.kind === "gdrive";
  const issues = useMemo(() => policyIssues(form, appIssue, drive), [form, appIssue, drive]);
  useEffect(() => setProgress((p) => settle(p, issues)), [issues, progress]);
  const states = steps.map((s) => stepState(progress, issues, s.id));
  const edited = editing ? editedSteps(form, apps, base, baseApps) : [];
  const action = primaryAction({
    editing: Boolean(editing), uncertain, progress, issues, name: form.name, waiting,
  });
  const nameMissing = !form.name.trim() && (Boolean(editing) || progress.visited.length > 0);

  // Workloads: everything in the cluster, split by the selection.
  const membership = useMemo(() => policyMembership(policies, editing?.id), [policies, editing?.id]);
  const workloads = useMemo(() => policyWorkloads(data, cluster.id, appReport, membership), [data, cluster.id, appReport, membership]);
  const { available, selected } = useMemo(() => {
    const chosen = new Set(selectionKeys(form));
    const listed = new Set(workloads.map((w) => w.key));
    // Without an application report the saved applications cannot be named, so a note stands in for them.
    const missing = [...chosen].filter((key) => !listed.has(key) && (appReport || key.startsWith("vm:")));
    return {
      available: workloads.filter((w) => !chosen.has(w.key) && (canSelectApps || w.kind === "vm")),
      selected: [...workloads.filter((w) => chosen.has(w.key)), ...missing.map(removedWorkload)],
    };
  }, [workloads, form.vm_ids, form.app_ids, appReport, canSelectApps]);
  const names = new Map(workloads.map((w) => [w.key, w.name]));
  const changes = editing ? selectionChanges(form, base) : { added: [], removed: [] };
  const changed = [
    ...changes.added.map((key) => ({ key, word: "Added", undo: () => change((f) => removeKeys(f, [key])) })),
    ...changes.removed.map((key) => ({ key, word: "Removed", undo: () => change((f) => addKeys(f, [key])) })),
  ];

  const size = protectedSize(selected, apps, folders.lists);
  const total = form.vm_ids.length + form.app_ids.length;
  const appsHidden = !appReport && form.app_ids.length > 0;
  const loadingSizes = canSelectApps && form.app_ids.some((id) => known.has(id) && !folders.lists[id] && !folders.errors[id]);
  const sizeWords = !total ? "" : loadingSizes ? "adding up sizes…"
    : appsHidden || size.unknown ? `total size unknown${size.unknown ? ` (${size.unknown} not reported)` : ""}`
    : `${formatBytes(size.bytes)} to protect`;

  const runs = useMemo(
    () => (opened && !scheduleIssue(form) ? nextRuns(policyRule(form), form.time_zone, 3) : []),
    [opened, form],
  );
  const summaries: Record<StepID, string[]> = {
    workloads: workloadsSummary(form, apps, folders.lists),
    schedule: scheduleWords(form, runs[0]),
    retention: issues.retention ? [] : retentionWords(form),
    destination: destinationWords(form, repos),
  };

  function open(id: StepID) {
    setProgress((p) => goTo(p, issues, id));
  }
  const section = progress.step;
  // After Next, once the heading names the new step.
  useEffect(() => {
    if (focusStep.current) heading.current?.focus();
    focusStep.current = false;
  }, [section]);

  // The undone row disappears, so focus moves on first: to the next Undo, or to the step when none is left.
  function undoChange(row: Element | null, undo: () => void) {
    const next = row?.nextElementSibling ?? row?.previousElementSibling;
    if (next) next.querySelector("button")?.focus();
    else {
      setChangesOpen(false);
      heading.current?.focus();
    }
    undo();
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (action.kind === "next" || action.disabled || submitting) return;
    setSubmitting(true);
    setError("");
    const path = `clusters/${encodeURIComponent(cluster.id)}/backup-policies${editing ? `/${encodeURIComponent(editing.id)}` : ""}`;
    try {
      const outcome = await sendHeld(
        held, heldKey, "bpol",
        (request_id) => ({ request_id, ...policyBody(form, editing, apps, Boolean(appReport)) }),
        (body) => apiRef.current<BackupOpReply>(path, editing ? "PUT" : "POST", body),
      );
      if ("error" in outcome) {
        setUncertain(!outcome.definitive);
        setError(errorMessage(outcome.error));
        return;
      }
      setUncertain(false);
      onNotify(`${outcome.body.name}: backup policy ${editing ? "update" : "create"} requested`, {
        tone: "success",
        operationID: backupOpID(outcome.reply) || undefined,
      });
      onClose();
      await onSaved();
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal.Root
      opened={opened}
      onClose={locked ? () => {} : onClose}
      size={1180}
      centered
      closeOnClickOutside={!locked}
      closeOnEscape={!locked && !changesOpen}
      classNames={{ content: "bp-modal" }}
    >
      <Modal.Overlay />
      <Modal.Content>
        <form onSubmit={handleSubmit} noValidate className="bp-form">
          <header className="bp-head">
            <Modal.Title className="bp-title">{editing ? "Edit backup policy" : "New backup policy"}</Modal.Title>
            <TextInput
              className="bp-policy-name"
              aria-label="Policy name"
              placeholder="Policy name"
              required
              maxLength={100}
              value={form.name}
              disabled={locked}
              error={nameMissing ? "Enter a policy name" : undefined}
              onChange={(e) => patch({ name: e.currentTarget.value })}
            />
            <SegmentedControl
              aria-label="Policy status"
              value={policyStatus(form)}
              disabled={locked}
              onChange={(status) => patch(statusPatch(status as PolicyStatus))}
              data={[{ value: "active", label: "Active" }, { value: "paused", label: "Paused" }, { value: "off", label: "Off" }]}
            />
            <Modal.CloseButton aria-label="Close" disabled={locked} ml={0} />
          </header>

          <div className="bp-body">
            <nav className="bp-rail" aria-label="Policy steps">
              <div className="bp-bars" aria-hidden="true">{states.map((state, i) => <span key={steps[i].id} data-state={state} />)}</div>
              <p className="bp-progress" role="status">{progressText(states)}</p>
              <ol>
                {steps.map(({ id, label }, i) => {
                  const state = states[i];
                  return (
                    <li key={id} data-state={state}>
                      <button type="button" className="bp-step" data-open={section === id || undefined}
                        aria-current={section === id ? "step" : undefined} onClick={() => open(id)}>
                        <span className="bp-number">{i + 1}</span>
                        <span className="bp-step-text">
                          <span className="bp-step-name">
                            {label}
                            <span className="rw-sr">, {stateWords[state]}</span>
                            {edited.includes(id) && <span className="bp-edited">Edited</span>}
                          </span>
                          {summaries[id].map((line) => <span key={line} className="bp-summary">{line}</span>)}
                          {state === "fix" && <span className="bp-reason">{issues[id]}</span>}
                        </span>
                        <span className="bp-mark" aria-hidden="true">
                          {state === "checked" ? <IconSuccess size={16} /> : state === "fix" ? <IconError size={16} /> : null}
                        </span>
                      </button>
                    </li>
                  );
                })}
              </ol>
            </nav>

            <section className="bp-section" data-step={section} aria-labelledby="bp-section-title">
              <h3 id="bp-section-title" ref={heading} tabIndex={-1}>{stepLabel(section)}</h3>
              {uncertain && (
                <InlineAlert tone="warn">It is not known whether the save arrived. Retrying is safe; it is applied only once.</InlineAlert>
              )}
              {error && <InlineAlert tone="error">{error}</InlineAlert>}
              {section === "workloads" && (
                <PolicyWorkloads
                  data={data} clusterID={cluster.id} report={appReport} unavailable={unavailable}
                  available={available} selected={selected} membershipKnown={Boolean(membership)}
                  apps={apps} folders={folders} repositoryKind={repos.find((r) => r.id === form.repository_id)?.kind}
                  disabled={locked} appsLocked={!canSelectApps}
                  appNote={lostApps ? "" : appsHidden ? "Existing application settings will be preserved."
                    : appReport?.stale ? "Applications can be changed once the cluster master reports them." : ""}
                  onAdd={(keys) => change((f) => addKeys(f, keys))}
                  onRemove={(keys) => change((f) => removeKeys(f, keys))}
                  onApps={(ids, choice) => change((f) => editApps(f, ids, choice))}
                />
              )}
              {section === "schedule" && <ScheduleStep form={form} disabled={locked} onChange={patch} runs={runs} drive={drive} />}
              {section === "retention" && <RetentionStep form={form} disabled={locked} onChange={patch} />}
              {section === "destination" && (
                <DestinationStep form={form} disabled={locked} onChange={patch} repos={repos}
                  ownCapture={editing?.overrides?.filter((o) => o.capture_mode && form.vm_ids.includes(o.vm_id)).length ?? 0} />
              )}
            </section>
          </div>

          <footer className="bp-foot">
            <div className="bp-totals">
              <span>{[plural(total, "workload"), sizeWords].filter(Boolean).join(", ")}</span>
              {changed.length > 0 && (
                <Popover opened={changesOpen} onChange={setChangesOpen} position="top-start" withinPortal={false} trapFocus returnFocus>
                  <Popover.Target>
                    <button type="button" className="bp-link" onClick={() => setChangesOpen((o) => !o)}>
                      {[changes.added.length ? `${changes.added.length} added` : "", changes.removed.length ? `${changes.removed.length} removed` : ""].filter(Boolean).join(", ")}
                    </button>
                  </Popover.Target>
                  <Popover.Dropdown className="bp-changes" aria-label="Changes to workloads">
                    <ul>
                      {changed.map(({ key, word, undo }) => (
                        <li key={key}>
                          <span className="bp-name">{names.get(key) ?? removedWorkload(key).name}</span>
                          <span className="bp-meta">{word}</span>
                          <Button size="compact-xs" variant="subtle" disabled={locked} aria-label={`Undo: ${word} ${names.get(key) ?? "workload"}`} onClick={(e) => undoChange(e.currentTarget.closest("li"), undo)}>Undo</Button>
                        </li>
                      ))}
                    </ul>
                  </Popover.Dropdown>
                </Popover>
              )}
            </div>
            <span className="bp-why" role="status">{action.reason}</span>
            <Button variant="default" onClick={onClose} disabled={locked}>Cancel</Button>
            {action.kind === "next" ? (
              <Button key="next" type="button" disabled={action.disabled}
                onClick={() => {
                  focusStep.current = true;
                  open(action.target!);
                }}>
                {action.label}
              </Button>
            ) : (
              <Button key="save" type="submit" color={action.kind === "create" ? "teal" : undefined} loading={submitting} disabled={action.disabled || submitting}>
                {action.label}
              </Button>
            )}
          </footer>
        </form>
      </Modal.Content>
    </Modal.Root>
  );
}
