// SPDX-License-Identifier: AGPL-3.0-only
// Confirmation modal for clearing a removed application with kept data:
// forgets the kept record (leaving folders untouched on disk) or, when opted in
// with exact-name confirmation, also deletes Nex-created data folders.
import { useEffect, useRef, useState } from "react";
import { Checkbox } from "@mantine/core";
import type { ToastMessage } from "../..";
import { ConfirmModal } from "../../ConfirmModal";
import { appBase, errorText, sendApps, type Application } from "../../../apps-model";
import type { ShellContext } from "../../../shell-types";

export type ClearKeptAppTarget = {
  clusterID: string;
  clusterName?: string;
  application: Application;
  removedAt: string;
};

type NotifyFn = (message: string, options?: Omit<ToastMessage, "message">) => void;

export function ClearKeptAppModal({
  target,
  ctx,
  onClose,
  onNotify,
}: {
  target: ClearKeptAppTarget | null;
  ctx: ShellContext;
  onClose: () => void;
  onNotify: NotifyFn;
}) {
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;
  const appsRef = useRef(ctx.apps);
  appsRef.current = ctx.apps;
  const lastTargetRef = useRef<ClearKeptAppTarget | null>(target);
  if (target) lastTargetRef.current = target;

  const submittingRef = useRef(false);
  const requestTokenRef = useRef(0);

  const opened = Boolean(target);
  const displayTarget = target ?? lastTargetRef.current;
  const name = displayTarget?.application.settings.name ?? "";
  const where = displayTarget?.clusterName ? ` on ${displayTarget.clusterName}` : "";
  const targetKey = target ? `${target.clusterID}:${target.application.id}:${target.removedAt}` : "";

  const [deleteData, setDeleteData] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    requestTokenRef.current += 1;
    submittingRef.current = false;
    setBusy(false);
    if (!opened) return;
    setDeleteData(false);
    setError("");
  }, [opened, targetKey]);

  useEffect(() => () => {
    requestTokenRef.current += 1;
    submittingRef.current = false;
  }, []);

  const handleConfirm = async () => {
    if (!target?.removedAt || submittingRef.current) return;
    submittingRef.current = true;
    const token = ++requestTokenRef.current;
    const activeTarget = target;
    const activeName = activeTarget.application.settings.name;
    const deleting = deleteData;
    setBusy(true);
    setError("");
    try {
      const body = {
        expected_removed_at: activeTarget.removedAt,
        delete_data: deleting,
        ...(deleting ? { confirmation: activeName } : {}),
      };
      const op = await sendApps(
        apiRef.current,
        appBase(activeTarget.clusterID, activeTarget.application.id),
        "DELETE",
        body,
      );
      if (requestTokenRef.current !== token) return;
      appsRef.current?.soon();
      onNotify(
        deleting
          ? `Deleting kept data for ${activeName}.`
          : `Clearing ${activeName} from removed applications.`,
        { tone: "info", operationID: op || undefined },
      );
      onClose();
    } catch (e) {
      if (requestTokenRef.current !== token) return;
      setError(errorText(e));
    } finally {
      if (requestTokenRef.current === token) {
        submittingRef.current = false;
        setBusy(false);
      }
    }
  };

  return (
    <ConfirmModal
      opened={opened}
      onClose={onClose}
      onConfirm={handleConfirm}
      title={deleteData ? `Clear ${name} and delete kept data?` : `Clear ${name}?`}
      description={
        deleteData
          ? `Removes ${name}${where} from this list and permanently deletes folders Nex created for it. Share folders that existed before are kept.`
          : `Removes ${name}${where} from this list so it no longer appears under removed applications. Its data folders stay on disk untouched.`
      }
      targetName={name}
      targetNoun="application"
      requireTypedConfirmation={deleteData}
      confirmLabel={deleteData ? "Clear & delete data" : "Clear from list"}
      confirmColor={deleteData ? "red" : "nexBlue"}
      busy={busy}
      disabled={!target?.removedAt}
      error={error}
    >
      <Checkbox
        size="sm"
        color="red"
        checked={deleteData}
        disabled={busy}
        onChange={(e) => {
          setDeleteData(e.currentTarget.checked);
          setError("");
        }}
        label="Also permanently delete Nex-created application data folders"
      />
    </ConfirmModal>
  );
}
