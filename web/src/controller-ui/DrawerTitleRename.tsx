// SPDX-License-Identifier: AGPL-3.0-only
// Inline click-or-F2 title rename control for inspector drawer headers.
import { Fragment, useEffect, useRef, useState, type KeyboardEvent } from "react";
import { Loader, Tooltip } from "@mantine/core";
import { IconEdit } from "../icons";

export type DrawerRenameBase = {
  name: string;
  revision?: number;
};

export type DrawerTitleRenameProps = {
  objectKey: string;
  value: string;
  revision?: number;
  disabledReason?: string;
  validate: (next: string) => string;
  onSave: (next: string, base: DrawerRenameBase) => Promise<void>;
};

export function DrawerTitleRename({
  objectKey,
  value,
  revision,
  disabledReason,
  validate,
  onSave,
}: DrawerTitleRenameProps) {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(value);
  const [serverError, setServerError] = useState("");
  const [saving, setSaving] = useState(false);

  const btnRef = useRef<HTMLButtonElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const wasEditingRef = useRef(false);
  const actionRef = useRef<"idle" | "commit" | "cancel">("idle");
  const baseRef = useRef<DrawerRenameBase>({ name: value, revision });
  const mountedRef = useRef(true);
  const objectKeyRef = useRef(objectKey);
  objectKeyRef.current = objectKey;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    setEditing(false);
    setDraft(value);
    setServerError("");
    setSaving(false);
    actionRef.current = "idle";
  }, [objectKey]);

  useEffect(() => {
    if (!editing) setDraft(value);
  }, [value, editing]);

  useEffect(() => {
    if (editing && !wasEditingRef.current) {
      inputRef.current?.focus();
      inputRef.current?.select();
    } else if (!editing && wasEditingRef.current) {
      btnRef.current?.focus();
    }
    wasEditingRef.current = editing;
  }, [editing]);

  const trimmed = draft.trim();
  const unchanged = trimmed === value.trim();
  const validationError = editing && !unchanged ? validate(draft) : "";
  const error = serverError || validationError;

  function startEdit() {
    if (disabledReason) return;
    actionRef.current = "idle";
    baseRef.current = { name: value, revision };
    setDraft(value);
    setServerError("");
    setEditing(true);
  }

  function cancel() {
    if (saving) return;
    actionRef.current = "cancel";
    setDraft(value);
    setServerError("");
    setEditing(false);
  }

  async function commit() {
    if (saving) return;
    const next = draft.trim();
    if (next === baseRef.current.name.trim()) {
      actionRef.current = "cancel";
      setDraft(value);
      setServerError("");
      setEditing(false);
      return;
    }
    const issue = validate(next);
    if (issue) return;
    const key = objectKey;
    const base = baseRef.current;
    actionRef.current = "commit";
    setSaving(true);
    setServerError("");
    try {
      await onSave(next, base);
      if (!mountedRef.current || objectKeyRef.current !== key) return;
      setEditing(false);
    } catch (err) {
      if (!mountedRef.current || objectKeyRef.current !== key) return;
      setServerError(err instanceof Error ? err.message : String(err));
      actionRef.current = "idle";
      if (typeof requestAnimationFrame === "function") {
        requestAnimationFrame(() => inputRef.current?.focus());
      }
    } finally {
      if (mountedRef.current && objectKeyRef.current === key) setSaving(false);
    }
  }

  function onButtonKeyDown(e: KeyboardEvent<HTMLButtonElement>) {
    if (e.key === "F2") {
      e.preventDefault();
      e.stopPropagation();
      startEdit();
    }
  }

  function onInputKeyDown(e: KeyboardEvent<HTMLInputElement>) {
    e.stopPropagation();
    if (e.key === "Enter") {
      e.preventDefault();
      if (!validationError) void commit();
    } else if (e.key === "Escape") {
      e.preventDefault();
      cancel();
    }
  }

  function onInputBlur() {
    if (saving || actionRef.current !== "idle") return;
    const next = draft.trim();
    if (serverError || next === value.trim() || validate(next)) {
      cancel();
    } else {
      void commit();
    }
  }

  if (!editing) {
    const labelText = disabledReason || "Click or press F2 to rename";
    return (
      <Tooltip label={labelText} withArrow openDelay={250}>
        <button
          ref={btnRef}
          type="button"
          className="nex-title-rename-btn"
          aria-keyshortcuts={!disabledReason ? "F2" : undefined}
          aria-disabled={Boolean(disabledReason) || undefined}
          data-disabled={Boolean(disabledReason) || undefined}
          onClick={startEdit}
          onKeyDown={onButtonKeyDown}
        >
          <span className="nex-title-rename-label">
            {value.split(/(?<=\.)/).map((part, i) => (
              <Fragment key={i}>
                {part}
                <wbr />
              </Fragment>
            ))}
          </span>
          {!disabledReason && (
            <span className="nex-title-rename-pencil" aria-hidden="true">
              <IconEdit size={14} />
            </span>
          )}
        </button>
      </Tooltip>
    );
  }

  return (
    <span className="nex-title-rename-row">
      <span className="nex-title-rename-sizer">
        <span className="nex-title-rename-mirror" aria-hidden="true">
          {draft || " "}
        </span>
        <input
          ref={inputRef}
          type="text"
          className={error ? "nex-title-rename-input is-invalid" : "nex-title-rename-input"}
          value={draft}
          readOnly={saving}
          aria-label={`Rename ${value}`}
          aria-invalid={Boolean(error) || undefined}
          onChange={(e) => {
            setDraft(e.target.value);
            if (serverError) setServerError("");
          }}
          onKeyDown={onInputKeyDown}
          onBlur={onInputBlur}
        />
      </span>
      {saving ? (
        <span className="nex-title-rename-hint" role="status">
          <Loader size={11} />
          Saving…
        </span>
      ) : error ? (
        <span className="nex-title-rename-hint is-error" role="alert">
          {error}
        </span>
      ) : (
        <span className="nex-title-rename-hint">
          <kbd>Enter</kbd> save · <kbd>Esc</kbd> cancel
        </span>
      )}
    </span>
  );
}
