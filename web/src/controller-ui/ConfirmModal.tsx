// SPDX-License-Identifier: AGPL-3.0-only
// Destructive actions require confirmation of the exact target name.
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import {
  ActionIcon,
  Alert,
  Button,
  Code,
  CopyButton,
  Group,
  Modal,
  Stack,
  Text,
  TextInput,
  Tooltip,
} from "@mantine/core";
import { IconCopy, IconSuccess, IconWarning } from "../icons";
import { confirmMatches } from "../labels";
import { useReturnFocus } from "./use-return-focus";

export type ConfirmModalProps = {
  opened: boolean;
  onClose: () => void;
  onConfirm: () => void | Promise<void>;
  title: string;
  description?: ReactNode;
  children?: ReactNode;
  targetName: string;
  targetNoun?: string;
  requireTypedConfirmation?: boolean;
  confirmLabel?: string;
  cancelLabel?: string;
  confirmColor?: string;
  busy?: boolean;
  disabled?: boolean;
  error?: string;
};

export function ConfirmModal({
  opened,
  onClose,
  onConfirm,
  title,
  description,
  children,
  targetName,
  targetNoun,
  requireTypedConfirmation = true,
  confirmLabel = "Confirm",
  cancelLabel = "Cancel",
  confirmColor = "red",
  busy = false,
  disabled = false,
  error,
}: ConfirmModalProps) {
  const [typed, setTyped] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const submittingRef = useRef(false);
  const submitTokenRef = useRef(0);
  useReturnFocus(opened);

  useEffect(() => {
    setTyped("");
  }, [opened, targetName, requireTypedConfirmation]);

  useEffect(() => {
    submitTokenRef.current += 1;
    submittingRef.current = false;
    setSubmitting(false);
  }, [opened, targetName]);

  const isBusy = busy || submitting;
  const matched = !requireTypedConfirmation || confirmMatches(typed, targetName);
  const canConfirm = matched && !isBusy && !disabled;

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!canConfirm || submittingRef.current) return;
    submittingRef.current = true;
    const token = ++submitTokenRef.current;
    setSubmitting(true);
    try {
      await onConfirm();
    } finally {
      if (submitTokenRef.current === token) {
        submittingRef.current = false;
        setSubmitting(false);
      }
    }
  };

  const nounPhrase = targetNoun ? `the ${targetNoun} name` : "the exact name";

  return (
    <Modal
      opened={opened}
      onClose={isBusy ? () => {} : onClose}
      title={title}
      centered
      radius="md"
      closeOnClickOutside={!isBusy}
      closeOnEscape={!isBusy}
      withCloseButton={!isBusy}
    >
      <form onSubmit={handleSubmit}>
        <Stack gap="md">
          {description && (
            <Text component="div" size="sm" c="dimmed">
              {description}
            </Text>
          )}

          {children}

          {requireTypedConfirmation && (
            <Stack gap={6}>
              <Group gap="xs" align="center" wrap="wrap">
                <Text size="xs" fw={600}>
                  Type {nounPhrase} to confirm:
                </Text>
                <Group gap={4} align="center" wrap="nowrap">
                  <Code fz="xs">{targetName}</Code>
                  <CopyButton value={targetName} timeout={1800}>
                    {({ copied, copy }) => (
                      <Tooltip label={copied ? "Copied" : "Copy name"} withArrow>
                        <ActionIcon
                          type="button"
                          variant="subtle"
                          color={copied ? "teal" : "gray"}
                          size="sm"
                          aria-label={copied ? "Copied target name" : "Copy target name"}
                          onClick={copy}
                        >
                          {copied ? <IconSuccess size={14} aria-hidden="true" /> : <IconCopy size={14} aria-hidden="true" />}
                        </ActionIcon>
                      </Tooltip>
                    )}
                  </CopyButton>
                </Group>
              </Group>

              <TextInput
                value={typed}
                onChange={(event) => setTyped(event.currentTarget.value)}
                placeholder={targetName}
                aria-label={`Type ${targetName} to confirm`}
                autoComplete="off"
                spellCheck={false}
                disabled={isBusy || disabled}
                data-autofocus
              />
            </Stack>
          )}

          {error && (
            <Alert
              color="red"
              variant="light"
              radius="md"
              role="alert"
              icon={<IconWarning size={16} aria-hidden="true" />}
            >
              {error}
            </Alert>
          )}

          <Group justify="flex-end" gap="sm" mt={4}>
            <Button
              type="button"
              variant="default"
              onClick={onClose}
              disabled={isBusy}
            >
              {cancelLabel}
            </Button>
            <Button
              type="submit"
              color={confirmColor}
              loading={isBusy}
              disabled={!canConfirm}
            >
              {confirmLabel}
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}
