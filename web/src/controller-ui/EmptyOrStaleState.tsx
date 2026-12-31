// SPDX-License-Identifier: AGPL-3.0-only
import type { ReactNode } from "react";
import {
  Alert,
  Button,
  Card,
  Group,
  Loader,
  Stack,
  Text,
} from "@mantine/core";
import { IconEmpty, IconError, IconRefresh, IconWarning } from "../icons";

export type EmptyOrStaleStateProps = {
  variant: "loading" | "empty" | "stale" | "error";
  title: string;
  description?: ReactNode;
  actionLabel?: string;
  onAction?: () => void;
  busy?: boolean;
  compact?: boolean;
};

export function EmptyOrStaleState({
  variant,
  title,
  description,
  actionLabel,
  onAction,
  busy = false,
  compact = false,
}: EmptyOrStaleStateProps) {
  if (variant === "stale" || variant === "error") {
    const isError = variant === "error";
    const color = isError ? "red" : "orange";

    return (
      <Alert
        color={color}
        variant="light"
        radius="md"
        p={compact ? "sm" : "md"}
        role={isError ? "alert" : "status"}
        title={title}
        icon={
          isError ? (
            <IconError size={compact ? 16 : 18} aria-hidden="true" />
          ) : (
            <IconWarning size={compact ? 16 : 18} aria-hidden="true" />
          )
        }
      >
        <Stack gap={compact ? "xs" : "sm"}>
          {description && (
            <Text size={compact ? "xs" : "sm"}>{description}</Text>
          )}
          {actionLabel && onAction && (
            <Group>
              <Button
                type="button"
                size="xs"
                variant="light"
                color={color}
                loading={busy}
                leftSection={<IconRefresh size={14} aria-hidden="true" />}
                onClick={onAction}
              >
                {actionLabel}
              </Button>
            </Group>
          )}
        </Stack>
      </Alert>
    );
  }

  return (
    <Card
      className="nex-card"
      radius="md"
      padding={compact ? "md" : "xl"}
      role={variant === "loading" ? "status" : undefined}
      aria-live={variant === "loading" ? "polite" : undefined}
    >
      <Stack align="center" gap={compact ? "xs" : "sm"} ta="center">
        {variant === "loading" ? (
          <Loader color="nexBlue" size={compact ? "sm" : "md"} />
        ) : (
          <IconEmpty size={compact ? 34 : 44} aria-hidden="true" />
        )}

        <Text
          size={compact ? "sm" : "md"}
          fw={600}
          style={{ color: "var(--nex-text)" }}
        >
          {title}
        </Text>

        {description && (
          <Text
            size={compact ? "xs" : "sm"}
            maw={480}
            style={{ color: "var(--nex-text-muted)" }}
          >
            {description}
          </Text>
        )}

        {actionLabel && onAction && (
          <Button
            type="button"
            size={compact ? "xs" : "sm"}
            variant="light"
            color="nexBlue"
            loading={busy}
            mt={4}
            onClick={onAction}
          >
            {actionLabel}
          </Button>
        )}
      </Stack>
    </Card>
  );
}
